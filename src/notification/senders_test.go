package notification

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const testWebhookURL = "https://hooks.example.com/webhook"

type webhookTestTransport struct {
	target    *url.URL
	transport *http.Transport
}

type webhookErrorTransport struct {
	err error
}

func (transport webhookErrorTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, transport.err
}

func (transport *webhookTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	copy := request.Clone(request.Context())
	copyURL := *transport.target
	copyURL.Path = request.URL.Path
	copyURL.RawQuery = request.URL.RawQuery
	copy.URL = &copyURL
	copy.Host = transport.target.Host
	copy.RequestURI = ""
	return transport.transport.RoundTrip(copy)
}

func (transport *webhookTestTransport) CloseIdleConnections() {
	transport.transport.CloseIdleConnections()
}

func webhookTestClient(server *httptest.Server) *http.Client {
	target, err := url.Parse(server.URL)
	if err != nil {
		panic(err)
	}
	return &http.Client{Transport: &webhookTestTransport{
		target:    target,
		transport: &http.Transport{Proxy: nil},
	}}
}

// Webhook tests exercise the actual HTTP boundary: payload serialization,
// configurable request metadata, successful response handling, and failures.
func TestWebhookSenderSendsConfiguredRequestAndHandlesStatus(t *testing.T) {
	data := &NotificationData{Event: EventBuildFailure, BuildID: 12, ProjectName: "site"}
	t.Run("custom method headers and successful response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPut || r.Header.Get("Content-Type") != "application/vnd.tachyonci+json" || r.Header.Get("X-Token") != "secret" {
				t.Errorf("request metadata = %s %v", r.Method, r.Header)
			}
			var received NotificationData
			if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
				t.Errorf("decode webhook body: %v", err)
			} else if received.Event != data.Event || received.BuildID != data.BuildID || received.ProjectName != data.ProjectName {
				t.Errorf("webhook body = %+v", received)
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer server.Close()
		config := &NotificationConfig{Config: map[string]string{"url": testWebhookURL, "method": http.MethodPut, "content_type": "application/vnd.tachyonci+json", "X-Token": "secret"}}
		sender := NewWebhookSender()
		sender.client = webhookTestClient(server)
		if err := sender.Send(context.Background(), config, data); err != nil {
			t.Fatalf("Send() error = %v", err)
		}
	})

	t.Run("missing URL", func(t *testing.T) {
		if err := NewWebhookSender().Send(context.Background(), &NotificationConfig{}, data); err == nil || !strings.Contains(err.Error(), "url not configured") {
			t.Fatalf("Send() error = %v, want missing URL error", err)
		}
	})

	t.Run("non-success response includes status without remote body", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream unavailable"))
		}))
		defer server.Close()
		sender := NewWebhookSender()
		sender.client = webhookTestClient(server)
		err := sender.Send(context.Background(), &NotificationConfig{Config: map[string]string{"url": testWebhookURL}}, data)
		if err == nil || !strings.Contains(err.Error(), "webhook returned status 502") || strings.Contains(err.Error(), "upstream unavailable") {
			t.Fatalf("Send() error = %v", err)
		}
	})

	t.Run("canceled context does not deliver request", func(t *testing.T) {
		called := make(chan struct{}, 1)
		server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called <- struct{}{} }))
		defer server.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		sender := NewWebhookSender()
		sender.client = webhookTestClient(server)
		err := sender.Send(ctx, &NotificationConfig{Config: map[string]string{"url": testWebhookURL}}, data)
		if err == nil {
			t.Fatalf("Send() error = nil, want canceled request error")
		}
		select {
		case <-called:
			t.Fatal("canceled request reached webhook handler")
		default:
		}
	})
}

func TestSlackSenderResponseAndMessageFields(t *testing.T) {
	finished := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	data := &NotificationData{Status: "failure", ProjectName: "site", Branch: "main", CommitShort: "abc1234", Author: "Dev", Duration: "1m", URL: "https://example.test/build/2", BuildNumber: 2, FinishedAt: finished, Error: "tests failed"}
	t.Run("posts failure details and optional settings", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("request = %s, content-type=%q", r.Method, r.Header.Get("Content-Type"))
			}
			var payload map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode Slack payload: %v", err)
				return
			}
			if payload["channel"] != "#builds" || payload["username"] != "CI" || payload["icon_emoji"] != ":robot:" || !strings.Contains(payload["text"].(string), "failure") {
				t.Errorf("Slack payload = %#v", payload)
			}
			attachments := payload["attachments"].([]interface{})
			attachment := attachments[0].(map[string]interface{})
			if attachment["color"] != "danger" || len(attachment["fields"].([]interface{})) != 6 {
				t.Errorf("Slack attachment = %#v", attachment)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()
		config := &NotificationConfig{Config: map[string]string{"webhook_url": testWebhookURL, "channel": "#builds", "username": "CI", "icon_emoji": ":robot:"}}
		sender := NewSlackSender()
		sender.client = webhookTestClient(server)
		if err := sender.Send(context.Background(), config, data); err != nil {
			t.Fatalf("Send() error = %v", err)
		}
	})

	t.Run("missing URL and rejected response", func(t *testing.T) {
		if err := NewSlackSender().Send(context.Background(), &NotificationConfig{}, data); err == nil {
			t.Fatal("Send() succeeded without webhook_url")
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden"))
		}))
		defer server.Close()
		sender := NewSlackSender()
		sender.client = webhookTestClient(server)
		err := sender.Send(context.Background(), &NotificationConfig{Config: map[string]string{"webhook_url": testWebhookURL}}, data)
		if err == nil || !strings.Contains(err.Error(), "slack returned status 403") || strings.Contains(err.Error(), "forbidden") {
			t.Fatalf("Send() error = %v", err)
		}
	})
}

func TestDiscordSenderAcceptsOnlyDocumentedSuccessStatuses(t *testing.T) {
	data := &NotificationData{Status: "success", ProjectName: "site", Branch: "main", BuildNumber: 3, FinishedAt: time.Now(), URL: "https://example.test/build/3"}
	for _, status := range []int{http.StatusNoContent, http.StatusOK} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload map[string]interface{}
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Errorf("decode Discord payload: %v", err)
				}
				if payload["username"] != "deploy bot" || len(payload["embeds"].([]interface{})) != 1 {
					t.Errorf("Discord payload = %#v", payload)
				}
				w.WriteHeader(status)
			}))
			defer server.Close()
			config := &NotificationConfig{Config: map[string]string{"webhook_url": testWebhookURL, "username": "deploy bot"}}
			sender := NewDiscordSender()
			sender.client = webhookTestClient(server)
			if err := sender.Send(context.Background(), config, data); err != nil {
				t.Fatalf("Send() error = %v", err)
			}
		})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("discord down"))
	}))
	defer server.Close()
	sender := NewDiscordSender()
	sender.client = webhookTestClient(server)
	if err := sender.Send(context.Background(), &NotificationConfig{Config: map[string]string{"webhook_url": testWebhookURL}}, data); err == nil || !strings.Contains(err.Error(), "discord returned status 500") || strings.Contains(err.Error(), "discord down") {
		t.Fatalf("Send() error = %v", err)
	}
}

func TestWebhookTransportErrorsDoNotExposeConfiguredURL(t *testing.T) {
	secretURL := "https://hooks.example.com/secret-token?sig=secret-query"
	sender := NewWebhookSender()
	sender.client = &http.Client{Transport: webhookErrorTransport{err: errors.New("request to " + secretURL + " failed")}}
	err := sender.Send(context.Background(), &NotificationConfig{Config: map[string]string{"url": secretURL}}, &NotificationData{})
	if err == nil || strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "secret-query") {
		t.Fatalf("webhook transport error = %v; must not expose URL credentials", err)
	}
}
