package notification

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type ContactWebhookEvent struct {
	Role           string `json:"role"`
	Event          string `json:"event"`
	Subject        string `json:"subject"`
	Body           string `json:"body"`
	Severity       string `json:"severity"`
	Timestamp      string `json:"timestamp"`
	ProjectName    string `json:"project_name"`
	ProjectVersion string `json:"project_version"`
	TrackingID     string `json:"tracking_id,omitempty"`
	DeliveryID     string `json:"-"`
}

type ContactWebhookDeliveryError struct {
	StatusCode int
	Retryable  bool
	RetryAfter time.Duration
	Reason     string
}

func (err *ContactWebhookDeliveryError) Error() string {
	if err.StatusCode != 0 {
		return fmt.Sprintf("contact webhook returned status %d", err.StatusCode)
	}
	return "contact webhook delivery failed: " + err.Reason
}

func SendContactWebhook(ctx context.Context, transport, endpoint, secret string, event ContactWebhookEvent, client *http.Client) error {
	if strings.TrimSpace(secret) == "" {
		return errors.New("contact webhook secret is empty")
	}
	if event.Role == "" || event.Event == "" || event.Subject == "" || event.Severity == "" || event.Timestamp == "" {
		return errors.New("contact webhook event is incomplete")
	}
	target, err := url.Parse(endpoint)
	if err != nil {
		return errors.New("contact webhook URL is invalid")
	}
	var body []byte
	switch transport {
	case "generic":
		body, err = json.Marshal(event)
	case "discord":
		body, err = json.Marshal(struct {
			Content  string `json:"content"`
			Username string `json:"username"`
		}{Content: event.Subject + "\n" + event.Body, Username: event.ProjectName})
	case "slack":
		body, err = json.Marshal(struct {
			Text string `json:"text"`
		}{Text: event.Subject + "\n" + event.Body})
	case "telegram":
		query := target.Query()
		if query.Get("chat_id") == "" {
			return errors.New("telegram webhook URL is missing chat_id")
		}
		query.Set("text", event.Subject+"\n"+event.Body)
		target.RawQuery = query.Encode()
	case "":
		return errors.New("contact webhook transport is empty")
	default:
		return fmt.Errorf("unsupported contact webhook transport %q", transport)
	}
	if err != nil {
		return errors.New("encode contact webhook payload")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("create contact webhook request")
	}
	if transport != "telegram" {
		request.Header.Set("Content-Type", "application/json")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	request.Header.Set("X-Webhook-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	request.Header.Set("X-Webhook-Timestamp", fmt.Sprint(time.Now().UTC().Unix()))
	webhookID := event.DeliveryID
	if webhookID == "" {
		webhookID, err = newContactWebhookID(time.Now().UTC())
		if err != nil {
			return errors.New("generate contact webhook delivery ID")
		}
	}
	request.Header.Set("X-Webhook-ID", webhookID)
	request.Header.Set("X-Webhook-Event", event.Event)
	request.Header.Set("User-Agent", event.ProjectName+"/"+event.ProjectVersion)
	client, err = webhookHTTPClient(target.String(), 10*time.Second, client)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return &ContactWebhookDeliveryError{Reason: "request canceled"}
		}
		return &ContactWebhookDeliveryError{Retryable: true, Reason: "connection failure"}
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		retryable := response.StatusCode == http.StatusRequestTimeout || response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= http.StatusInternalServerError
		return &ContactWebhookDeliveryError{
			StatusCode: response.StatusCode, Retryable: retryable,
			RetryAfter: parseContactWebhookRetryAfter(response.Header.Get("Retry-After"), time.Now()),
			Reason:     "http status",
		}
	}
	return nil
}

func parseContactWebhookRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds <= 0 {
			return 0
		}
		maxSeconds := int64((1<<63 - 1) / int64(time.Second))
		if seconds > maxSeconds {
			return time.Duration(1<<63 - 1)
		}
		return time.Duration(seconds) * time.Second
	}
	when, err := http.ParseTime(value)
	if err != nil || !when.After(now) {
		return 0
	}
	return when.Sub(now)
}

func NewContactWebhookID(now time.Time) (string, error) {
	return newContactWebhookID(now)
}

func newContactWebhookID(now time.Time) (string, error) {
	var id [16]byte
	if _, err := io.ReadFull(rand.Reader, id[6:]); err != nil {
		return "", err
	}
	millis := uint64(now.UnixMilli())
	for index := 5; index >= 0; index-- {
		id[index] = byte(millis)
		millis >>= 8
	}
	id[6] = id[6]&0x0f | 0x70
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16]), nil
}
