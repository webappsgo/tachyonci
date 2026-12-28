package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestTrackingRequiresExplicitAnalyticsConsentAndServesGeneratedScript(t *testing.T) {
	server := &Server{config: &config.Config{
		Server:  config.ServerSettings{Tracking: config.TrackingConfig{Type: "google", ID: "G-ABC123"}},
		Privacy: config.PrivacyConfig{CookieAnalytics: config.PrivacyCookieCategory{Enabled: true}},
	}}
	withoutConsent := httptest.NewRequest(http.MethodGet, "/server/tracking.js", nil)
	response := httptest.NewRecorder()
	server.handleTrackingScript(response, withoutConsent)
	if response.Code != http.StatusNotFound || response.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("script without consent status=%d headers=%v", response.Code, response.Header())
	}

	state := url.QueryEscape(`{"essential":true,"analytics":true}`)
	withConsent := httptest.NewRequest(http.MethodGet, "/server/tracking.js", nil)
	withConsent.AddCookie(&http.Cookie{Name: "cookie_consent", Value: state})
	response = httptest.NewRecorder()
	server.handleTrackingScript(response, withConsent)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/javascript; charset=utf-8" || !strings.Contains(response.Body.String(), "G-ABC123") {
		t.Fatalf("script with consent status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
	withConsent.Header.Set("Sec-GPC", "1")
	response = httptest.NewRecorder()
	server.handleTrackingScript(response, withConsent)
	if response.Code != http.StatusNotFound {
		t.Fatalf("script with GPC opt-out status=%d, want 404", response.Code)
	}
}

func TestTrackingCSPAddsOnlyConfiguredProviderAfterConsent(t *testing.T) {
	server := &Server{config: &config.Config{
		Server:  config.ServerSettings{Tracking: config.TrackingConfig{Type: "plausible", ID: "example.test", URL: "https://analytics.example.test/base"}},
		Privacy: config.PrivacyConfig{CookieAnalytics: config.PrivacyCookieCategory{Enabled: true}},
	}}
	request := httptest.NewRequest(http.MethodGet, "https://site.example/", nil)
	withoutConsent := server.buildCSP("", request)
	if strings.Contains(withoutConsent, "analytics.example.test") {
		t.Fatalf("tracking host appeared in CSP before consent: %s", withoutConsent)
	}
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"analytics":true}`)})
	withConsent := server.buildCSP("", request)
	if !strings.Contains(withConsent, "script-src 'self' https://analytics.example.test") || !strings.Contains(withConsent, "connect-src 'self' https://analytics.example.test") || strings.Contains(strings.Split(withConsent, ";")[1], "unsafe-inline") {
		t.Fatalf("consented tracking CSP is incorrect: %s", withConsent)
	}
}

func TestProbeTrackingURLRejectsUnsafeDestinations(t *testing.T) {
	for _, value := range []string{
		"http://analytics.example.test",
		"https://127.0.0.1/",
		"https://[::1]/",
		// trufflehog:ignore
		"https://user:pass@analytics.example.test/", // trufflehog:ignore
		"https://analytics.example.test/?token=value",
	} {
		if err := probeTrackingURL(t.Context(), value); err == nil {
			t.Errorf("probeTrackingURL(%q) accepted unsafe URL", value)
		}
	}
}
