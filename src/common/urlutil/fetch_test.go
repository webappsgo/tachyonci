package urlutil

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestValidateRemoteURLRejectsUnsafeTargets(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	for _, target := range []string{
		"http://images.example.test/logo.png",
		"https://localhost/logo.png",
		"https://service.local/logo.png",
		"https://service.internal/logo.png",
		"https://127.0.0.1/logo.png",
		"https://[::1]/logo.png",
		// trufflehog:ignore
		"https://user:password@images.example.test/logo.png", // trufflehog:ignore
		"https://images.example.test/logo.png#fragment",
	} {
		if err := ValidateRemoteURL(target, cfg); err == nil {
			t.Errorf("ValidateRemoteURL(%q) succeeded", target)
		}
	}
	if err := ValidateRemoteURL("https://cdn.example.test/logo.png", cfg); err != nil {
		t.Fatalf("public HTTPS URL rejected: %v", err)
	}
}

func TestBlockedRemoteIP(t *testing.T) {
	for _, raw := range []string{"0.0.0.0", "10.0.0.1", "127.0.0.1", "169.254.1.2", "::", "::1", "fc00::1", "fe80::1", "ff02::1"} {
		ip := netip.MustParseAddr(raw)
		if !blockedRemoteIP(ip) {
			t.Errorf("blockedRemoteIP(%q) = false", raw)
		}
	}
	if blockedRemoteIP(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("blockedRemoteIP(8.8.8.8) = true")
	}
}

func TestFetchRemoteImageChecksResponseTypeAndSize(t *testing.T) {
	contentType := "image/png"
	body := "image-bytes"
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	cfg := DefaultFetchRemoteImageConfig()
	cfg.AllowedSchemes = []string{"http"}
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", strings.TrimPrefix(server.URL, "http://"))
	}
	data, mediaType, err := fetchRemoteImage(context.Background(), "http://image.example.test/image", cfg, lookup, dial)
	if err != nil || string(data) != body || mediaType != "image/png" {
		t.Fatalf("fetch result = %q, %q, %v", data, mediaType, err)
	}
	cfg.MaxSize = 2
	if _, _, err := fetchRemoteImage(context.Background(), "http://image.example.test/image", cfg, lookup, dial); err == nil {
		t.Fatal("oversized remote image was accepted")
	}
	cfg.MaxSize = 100
	contentType = "text/html"
	if _, _, err := fetchRemoteImage(context.Background(), "http://image.example.test/image", cfg, lookup, dial); err == nil {
		t.Fatal("non-image response was accepted")
	}
	contentType = "image/png"
	status = http.StatusFound
	if _, _, err := fetchRemoteImage(context.Background(), "http://image.example.test/image", cfg, lookup, dial); err == nil {
		t.Fatal("unexpected remote response status was accepted")
	}
}
