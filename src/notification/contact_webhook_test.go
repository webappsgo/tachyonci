package notification

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type contactWebhookRoundTrip func(*http.Request) (*http.Response, error)

func (roundTrip contactWebhookRoundTrip) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func TestSendContactWebhookSignsTransportPayload(t *testing.T) {
	event := ContactWebhookEvent{
		Role: "security", Event: "security.report_received", Subject: "Security report received",
		Body: "Tracking ID: sec_0123456789abcdef\nComponent: authentication", Severity: "high",
		Timestamp: "2026-12-21T00:00:00Z", ProjectName: "tachyonci", ProjectVersion: "1.2.3",
		TrackingID: "sec_0123456789abcdef",
	}
	for _, test := range []struct {
		transport string
		endpoint  string
	}{
		{transport: "generic", endpoint: "https://hooks.example.test/report"},
		{transport: "discord", endpoint: "https://hooks.example.test/discord"},
		{transport: "slack", endpoint: "https://hooks.example.test/slack"},
		{transport: "telegram", endpoint: "https://hooks.example.test/bot/sendMessage?chat_id=123"},
	} {
		t.Run(test.transport, func(t *testing.T) {
			var gotBody string
			var gotURL *url.URL
			var gotHeaders http.Header
			client := &http.Client{Transport: contactWebhookRoundTrip(func(request *http.Request) (*http.Response, error) {
				if request.Method != http.MethodPost {
					t.Errorf("method = %q, want POST", request.Method)
				}
				gotURL = request.URL
				gotHeaders = request.Header.Clone()
				body, err := io.ReadAll(request.Body)
				if err != nil {
					return nil, err
				}
				gotBody = string(body)
				return &http.Response{StatusCode: http.StatusAccepted, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
			})}
			if err := SendContactWebhook(context.Background(), test.transport, test.endpoint, "webhook-test-secret", event, client); err != nil {
				t.Fatalf("SendContactWebhook() error = %v", err)
			}
			mac := hmac.New(sha256.New, []byte("webhook-test-secret"))
			_, _ = mac.Write([]byte(gotBody))
			if got := gotHeaders.Get("X-Webhook-Signature"); got != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
				t.Errorf("signature = %q, want HMAC of exact request body", got)
			}
			if gotHeaders.Get("X-Webhook-Event") != event.Event || gotHeaders.Get("User-Agent") != "tachyonci/1.2.3" {
				t.Errorf("event/user-agent headers = %q/%q", gotHeaders.Get("X-Webhook-Event"), gotHeaders.Get("User-Agent"))
			}
			if _, err := strconv.ParseInt(gotHeaders.Get("X-Webhook-Timestamp"), 10, 64); err != nil {
				t.Errorf("timestamp header is not Unix seconds: %q", gotHeaders.Get("X-Webhook-Timestamp"))
			}
			if !strings.Contains(gotHeaders.Get("X-Webhook-ID"), "-") {
				t.Errorf("delivery ID is not a UUID: %q", gotHeaders.Get("X-Webhook-ID"))
			}
			switch test.transport {
			case "generic":
				var got ContactWebhookEvent
				if err := json.Unmarshal([]byte(gotBody), &got); err != nil || got.TrackingID != event.TrackingID || got.Body != event.Body {
					t.Errorf("generic payload = %+v, %v", got, err)
				}
			case "discord":
				var got map[string]string
				if err := json.Unmarshal([]byte(gotBody), &got); err != nil || got["username"] != event.ProjectName || !strings.Contains(got["content"], event.TrackingID) {
					t.Errorf("Discord payload = %#v, %v", got, err)
				}
			case "slack":
				var got map[string]string
				if err := json.Unmarshal([]byte(gotBody), &got); err != nil || !strings.Contains(got["text"], event.TrackingID) {
					t.Errorf("Slack payload = %#v, %v", got, err)
				}
			case "telegram":
				if gotBody != "" || gotURL.Query().Get("chat_id") != "123" || !strings.Contains(gotURL.Query().Get("text"), event.TrackingID) {
					t.Errorf("Telegram request URL/body = %s/%q", gotURL, gotBody)
				}
			}
		})
	}
}

func TestSendContactWebhookRejectsNonSuccessStatus(t *testing.T) {
	client := &http.Client{Transport: contactWebhookRoundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("sensitive response body"))}, nil
	})}
	event := ContactWebhookEvent{Role: "security", Event: "security.report_received", Subject: "received", Severity: "high", Timestamp: "2026-12-21T00:00:00Z", ProjectName: "tachyonci", ProjectVersion: "1.2.3"}
	err := SendContactWebhook(context.Background(), "generic", "https://hooks.example.test/report", "secret", event, client)
	if err == nil || strings.Contains(err.Error(), "sensitive response body") {
		t.Fatalf("SendContactWebhook() error = %v, want status-only failure", err)
	}
}

func TestContactWebhookDeliveryErrorClassificationAndRetryAfter(t *testing.T) {
	if got := parseContactWebhookRetryAfter("9223372036854775807", time.Now()); got != time.Duration(1<<63-1) {
		t.Fatalf("oversized Retry-After = %s, want maximum duration", got)
	}
	for _, test := range []struct {
		status    int
		retryable bool
	}{
		{status: http.StatusRequestTimeout, retryable: true},
		{status: http.StatusTooManyRequests, retryable: true},
		{status: http.StatusInternalServerError, retryable: true},
		{status: http.StatusBadRequest, retryable: false},
		{status: http.StatusNotFound, retryable: false},
		{status: http.StatusMultipleChoices, retryable: false},
	} {
		t.Run(strconv.Itoa(test.status), func(t *testing.T) {
			client := &http.Client{Transport: contactWebhookRoundTrip(func(*http.Request) (*http.Response, error) {
				header := make(http.Header)
				header.Set("Retry-After", "120")
				return &http.Response{StatusCode: test.status, Header: header, Body: io.NopCloser(strings.NewReader(""))}, nil
			})}
			event := ContactWebhookEvent{Role: "security", Event: "security.report_received", Subject: "received", Severity: "high", Timestamp: "2026-12-21T00:00:00Z", ProjectName: "tachyonci", ProjectVersion: "1.2.3"}
			err := SendContactWebhook(context.Background(), "generic", "https://hooks.example.test/report", "secret", event, client)
			var deliveryErr *ContactWebhookDeliveryError
			if !errors.As(err, &deliveryErr) || deliveryErr.Retryable != test.retryable {
				t.Fatalf("delivery error = %#v, want retryable=%t", err, test.retryable)
			}
			if deliveryErr.RetryAfter != 2*time.Minute {
				t.Fatalf("Retry-After = %s, want 2m", deliveryErr.RetryAfter)
			}
		})
	}
}

func TestContactWebhookRetryQueueReusesDeliveryIDAndHonorsRetryAfter(t *testing.T) {
	event := ContactWebhookEvent{
		Role: "security", Event: "security.report_received", Subject: "received", Severity: "high",
		Timestamp: "2026-12-21T00:00:00Z", ProjectName: "tachyonci", ProjectVersion: "1.2.3", DeliveryID: "018f3b2c-1234-7abc-8def-0123456789ab",
	}
	type attempt struct {
		id string
		at time.Time
	}
	attemptsSeen := make(chan attempt, 3)
	failure := make(chan struct{}, 1)
	var attempts atomic.Int32
	client := &http.Client{Transport: contactWebhookRoundTrip(func(request *http.Request) (*http.Response, error) {
		count := attempts.Add(1)
		attemptsSeen <- attempt{id: request.Header.Get("X-Webhook-ID"), at: time.Now()}
		header := make(http.Header)
		if count == 2 {
			header.Set("Retry-After", "1")
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: header, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		if count == 1 {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: header, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		return &http.Response{StatusCode: http.StatusAccepted, Header: header, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	queue := NewContactWebhookRetryQueue(context.Background(), 1, 1, func(ContactWebhookRetry) { failure <- struct{}{} })
	queue.delays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	if !queue.Enqueue(ContactWebhookRetry{Transport: "generic", Endpoint: "https://hooks.example.test/report", Secret: "secret", Event: event, Client: client}) {
		t.Fatal("retry queue rejected an available slot")
	}
	first := <-attemptsSeen
	second := <-attemptsSeen
	third := <-attemptsSeen
	if first.id != event.DeliveryID || second.id != event.DeliveryID || third.id != event.DeliveryID {
		t.Fatalf("delivery IDs across attempts = %q, %q, %q; want %q", first.id, second.id, third.id, event.DeliveryID)
	}
	if third.at.Sub(second.at) < 900*time.Millisecond {
		t.Fatalf("Retry-After delay = %s, want at least 900ms", third.at.Sub(second.at))
	}
	select {
	case <-failure:
		t.Fatal("successful retry reported a permanent failure")
	case <-time.After(time.Second):
	}
	queue.Close()
}

func TestContactWebhookRetryQueueIsBounded(t *testing.T) {
	queue := NewContactWebhookRetryQueue(context.Background(), 1, 1, nil)
	queue.delays = []time.Duration{time.Hour}
	job := ContactWebhookRetry{Transport: "generic", Endpoint: "https://hooks.example.test/report", Secret: "secret", Event: ContactWebhookEvent{DeliveryID: "018f3b2c-1234-7abc-8def-0123456789ab"}}
	if !queue.Enqueue(job) || queue.Enqueue(job) {
		t.Fatal("retry queue did not enforce its capacity")
	}
	queue.Close()
}
