package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestTorCircuitIDUsesOnlyLow32Bits(t *testing.T) {
	remote := net.JoinHostPort("fc00:dead:beef:1234::1234:5678", "80")
	if got := torCircuitID(remote); got != "305419896" {
		t.Fatalf("torCircuitID(%q) = %q, want 305419896", remote, got)
	}
	for _, remote := range []string{"127.0.0.1:80", "invalid"} {
		if got := torCircuitID(remote); got != "" {
			t.Errorf("torCircuitID(%q) = %q, want empty", remote, got)
		}
	}
	if got := torCircuitID("[::1]:80"); got != "1" {
		t.Errorf("torCircuitID([::1]:80) = %q, want low 32-bit circuit ID 1", got)
	}
}

func TestOverlayIdentityIgnoresForwardedClientHeaders(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{TrustedProxies: config.TrustedProxyConfig{ClientIPHeader: "X-Forwarded-For"}}}}
	request := httptest.NewRequest(http.MethodGet, "http://service.onion/", nil)
	request.RemoteAddr = "[fc00::1234:5678]:80"
	request.Header.Set("X-Forwarded-For", "198.51.100.9")
	info := overlayRequestInfo{kind: overlayRequestTor, circuitID: "305419896"}
	request = request.WithContext(context.WithValue(request.Context(), overlayRequestContextKey{}, info))

	server.TrustedProxyMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if got := loginClientAddress(r); got != "tor:305419896" {
			t.Errorf("loginClientAddress() = %q, want tor circuit identity", got)
		}
		if r.RemoteAddr != "tor:305419896" {
			t.Errorf("RemoteAddr = %q, want Tor circuit identity", r.RemoteAddr)
		}
		if isTrustedPeer(r) {
			t.Error("Tor request was treated as a trusted reverse proxy")
		}
		if got := remoteIP(r.RemoteAddr); got != "tor:305419896" {
			t.Errorf("remoteIP() = %q, want Tor circuit identity", got)
		}
	})).ServeHTTP(httptest.NewRecorder(), request)
}

func TestI2PRequestUsesAnonymousIdentity(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://service.b32.i2p/", nil)
	request = request.WithContext(context.WithValue(request.Context(), overlayRequestContextKey{}, overlayRequestInfo{kind: overlayRequestI2P}))
	if got := loginClientAddress(request); got != "i2p" {
		t.Fatalf("loginClientAddress() = %q, want i2p sentinel", got)
	}
}

func TestOverlayPrivacyHeadersSchemesAndCookieSecurity(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		Domain: "clearnet.example", TLSEnabled: true, APIVersion: "v1",
		Tracking: config.TrackingConfig{Type: "google", ID: "G-ABC123"},
	}}}
	request := httptest.NewRequest(http.MethodGet, "http://service.onion/", nil)
	request = request.WithContext(context.WithValue(request.Context(), overlayRequestContextKey{}, overlayRequestInfo{kind: overlayRequestTor, circuitID: "42", hostname: "service.onion"}))
	if got := server.requestHost(request); got != "service.onion" {
		t.Fatalf("Tor request host = %q, want service.onion", got)
	}
	if got := server.requestScheme(request); got != "http" {
		t.Fatalf("Tor request scheme = %q, want http", got)
	}
	response := httptest.NewRecorder()
	server.SecurityHeadersMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(response, request)
	if response.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("Tor response included HSTS")
	}
	if strings.Contains(response.Header().Get("Content-Security-Policy"), "upgrade-insecure-requests") || strings.Contains(response.Header().Get("Content-Security-Policy"), "www.googletagmanager.com") {
		t.Fatalf("Tor CSP contains HTTPS upgrade or analytics origin: %s", response.Header().Get("Content-Security-Policy"))
	}
	if got := response.Header().Get("Reporting-Endpoints"); !strings.Contains(got, "http://service.onion/") || strings.Contains(got, "clearnet.example") {
		t.Fatalf("Tor reporting endpoint = %q; want onion HTTP endpoint without clearnet host", got)
	}
	if !server.requestCookieSecure(request) {
		t.Fatal("Tor cookies must retain Secure")
	}
	i2p := httptest.NewRequest(http.MethodGet, "http://service.b32.i2p/", nil)
	i2p = i2p.WithContext(context.WithValue(i2p.Context(), overlayRequestContextKey{}, overlayRequestInfo{kind: overlayRequestI2P, hostname: "service.b32.i2p"}))
	if server.requestCookieSecure(i2p) {
		t.Fatal("I2P cookies must not use Secure")
	}
}
