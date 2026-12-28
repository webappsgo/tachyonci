package notification

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
	"time"
)

func TestValidateWebhookURLRequiresPublicHTTPS(t *testing.T) {
	tests := []struct {
		name string
		url  string
	}{
		{name: "http", url: "http://hooks.example.com/webhook"},
		{name: "localhost", url: "https://localhost/webhook"},
		{name: "local suffix", url: "https://hooks.local/webhook"},
		{name: "internal suffix", url: "https://metadata.internal/webhook"},
		{name: "private IPv4", url: "https://10.0.0.4/webhook"},
		{name: "loopback IPv4", url: "https://127.0.0.1/webhook"},
		{name: "link local IPv4", url: "https://169.254.169.254/webhook"},
		{name: "documentation IPv4", url: "https://192.0.2.4/webhook"},
		{name: "private IPv6", url: "https://[fc00::1]/webhook"},
		{name: "loopback IPv6", url: "https://[::1]/webhook"},
		// trufflehog:ignore
		{name: "credentials", url: "https://user:secret@hooks.example.com/webhook"}, // trufflehog:ignore
		{name: "fragment", url: "https://hooks.example.com/webhook#target"},
		{name: "nonstandard port", url: "https://hooks.example.com:8443/webhook"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := validateWebhookURL(test.url); err == nil {
				t.Fatalf("validateWebhookURL(%q) succeeded", test.url)
			}
		})
	}
	if _, err := validateWebhookURL("https://hooks.example.com/webhook"); err != nil {
		t.Fatalf("validate public HTTPS URL: %v", err)
	}
}

func TestWebhookSendersRejectInternalURLs(t *testing.T) {
	configurations := []struct {
		name   string
		sender Sender
		config *NotificationConfig
	}{
		{
			name:   "generic webhook",
			sender: NewWebhookSender(),
			config: &NotificationConfig{Config: map[string]string{"url": "https://127.0.0.1/admin"}},
		},
		{
			name:   "Slack webhook",
			sender: NewSlackSender(),
			config: &NotificationConfig{Config: map[string]string{"webhook_url": "https://metadata.internal/"}},
		},
		{
			name:   "Discord webhook",
			sender: NewDiscordSender(),
			config: &NotificationConfig{Config: map[string]string{"webhook_url": "https://[::1]/"}},
		},
	}
	for _, test := range configurations {
		t.Run(test.name, func(t *testing.T) {
			if err := test.sender.Send(context.Background(), test.config, &NotificationData{Status: "success"}); err == nil {
				t.Fatal("Send() accepted an internal webhook destination")
			}
		})
	}
}

func TestWebhookRedirectMustKeepPublicHTTPSOrigin(t *testing.T) {
	client, err := webhookHTTPClient("https://hooks.example.com/start", time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	initial, _ := url.Parse("https://hooks.example.com/start")
	redirects := []struct {
		name string
		url  string
		want bool
	}{
		{name: "same origin", url: "https://hooks.example.com/next", want: true},
		{name: "different public host", url: "https://attacker.example/next"},
		{name: "private host", url: "https://127.0.0.1/next"},
		{name: "HTTP downgrade", url: "http://hooks.example.com/next"},
		{name: "different port", url: "https://hooks.example.com:8443/next"},
	}
	for _, test := range redirects {
		t.Run(test.name, func(t *testing.T) {
			redirect, _ := url.Parse(test.url)
			err := client.CheckRedirect(&http.Request{URL: redirect}, []*http.Request{{URL: initial}})
			if (err == nil) != test.want {
				t.Fatalf("CheckRedirect() error = %v, want allowed=%t", err, test.want)
			}
		})
	}
}

func TestWebhookDialPinsPublicDNSAndRejectsRebinding(t *testing.T) {
	lookups := 0
	var dialed []string
	client := newPublicWebhookHTTPClient(
		&url.URL{Scheme: "https", Host: "hooks.example.com"},
		time.Second,
		func(_ context.Context, network, host string) ([]netip.Addr, error) {
			if network != "ip" || host != "hooks.example.com" {
				t.Fatalf("lookup target = %q %q", network, host)
			}
			lookups++
			if lookups == 1 {
				return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		func(_ context.Context, _, address string) (net.Conn, error) {
			dialed = append(dialed, address)
			return nil, errors.New("stop before network access")
		},
	)
	defer client.CloseIdleConnections()
	transport := client.Transport.(*http.Transport)

	if _, err := transport.DialContext(context.Background(), "tcp", "hooks.example.com:443"); err == nil {
		t.Fatal("first test dial unexpectedly succeeded")
	}
	if len(dialed) != 1 || dialed[0] != "8.8.8.8:443" {
		t.Fatalf("pinned destinations = %v, want [8.8.8.8:443]", dialed)
	}
	if _, err := transport.DialContext(context.Background(), "tcp", "hooks.example.com:443"); err == nil {
		t.Fatal("rebinding to loopback was allowed")
	}
	if lookups != 2 || len(dialed) != 1 {
		t.Fatalf("lookups=%d dialed=%v, want two lookups and one public dial", lookups, dialed)
	}
}

func TestWebhookDialRejectsMixedPublicAndPrivateDNS(t *testing.T) {
	dialed := false
	client := newPublicWebhookHTTPClient(
		&url.URL{Scheme: "https", Host: "hooks.example.com"},
		time.Second,
		func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.0.0.5")}, nil
		},
		func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("unexpected dial")
		},
	)
	defer client.CloseIdleConnections()
	transport := client.Transport.(*http.Transport)
	if _, err := transport.DialContext(context.Background(), "tcp", "hooks.example.com:443"); err == nil {
		t.Fatal("mixed public and private DNS records were accepted")
	}
	if dialed {
		t.Fatal("mixed DNS records were dialed")
	}
}
