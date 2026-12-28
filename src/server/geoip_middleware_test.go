package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestCountryIsBlockedUsesAllowPrecedence(t *testing.T) {
	for _, test := range []struct {
		country string
		allow   []string
		deny    []string
		blocked bool
	}{
		{country: "CN", deny: []string{"CN"}, blocked: true},
		{country: "US", deny: []string{"CN"}},
		{country: "CA", allow: []string{"US", "CA"}, deny: []string{"CA"}},
		{country: "CN", allow: []string{"US"}, deny: []string{"CN"}, blocked: true},
	} {
		if got := countryIsBlocked(test.country, test.allow, test.deny); got != test.blocked {
			t.Errorf("countryIsBlocked(%q, %v, %v) = %t, want %t", test.country, test.allow, test.deny, got, test.blocked)
		}
	}
}

func TestGeoIPMiddlewareFailsOpenWithoutDatabase(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{GeoIP: config.GeoIPConfig{DenyCountries: []string{"US"}}}}}
	called := false
	handler := server.TrustedProxyMiddleware(server.GeoIPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "8.8.8.8:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !called || response.Code != http.StatusNoContent {
		t.Fatalf("unavailable GeoIP response = %d, next handler called %t", response.Code, called)
	}
}

func TestGeoIPMiddlewareSkipsAllowlistedRequests(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{GeoIP: config.GeoIPConfig{DenyCountries: []string{"US"}}}}}
	called := false
	handler := server.GeoIPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = IsAllowlisted(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request = request.WithContext(context.WithValue(request.Context(), allowlistContextKey{}, true))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !called || response.Code != http.StatusNoContent {
		t.Fatalf("allowlisted GeoIP response = %d, next handler marked allowlisted %t", response.Code, called)
	}
}

func TestGeoIPMiddlewareAppliesUnknownBehaviorAndMarksUnknownRequests(t *testing.T) {
	blocked := &Server{config: &config.Config{Server: config.ServerSettings{GeoIP: config.GeoIPConfig{UnknownBehavior: "block"}}}}
	called := false
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "invalid-address"
	response := httptest.NewRecorder()
	blocked.GeoIPMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	})).ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || called {
		t.Fatalf("unknown location block = status %d, next handler called %t", response.Code, called)
	}

	allowed := &Server{config: &config.Config{Server: config.ServerSettings{GeoIP: config.GeoIPConfig{UnknownBehavior: "allow"}}}}
	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "invalid-address"
	response = httptest.NewRecorder()
	allowed.GeoIPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record, ok := GeoIPRecordFromRequest(r)
		if !ok || record.CountryCode != "UNKNOWN" {
			t.Errorf("unknown request GeoIP record = %+v, present %t", record, ok)
		}
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("unknown location allow status = %d, want 204", response.Code)
	}
}

func TestGeoIPMiddlewareUnknownBlockUsesAPIEnvelope(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{GeoIP: config.GeoIPConfig{UnknownBehavior: "block"}}}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	request.RemoteAddr = "invalid-address"
	response := httptest.NewRecorder()
	server.GeoIPMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("blocked API request reached the next handler")
	})).ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), `"error"`) {
		t.Fatalf("unknown API block = %d %s", response.Code, response.Body.String())
	}
}

func TestGeoIPMiddlewareFailsOpenAndLogsUnavailableDatabaseOnce(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{GeoIP: config.GeoIPConfig{DenyCountries: []string{"US"}}}}}
	for range 2 {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = "8.8.8.8:1234"
		response := httptest.NewRecorder()
		called := false
		server.GeoIPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusNoContent)
		})).ServeHTTP(response, request)
		if !called || response.Code != http.StatusNoContent {
			t.Fatalf("database-unavailable response = %d, next handler called %t", response.Code, called)
		}
	}
	if !server.geoIPWarningLogged.Load() {
		t.Fatal("missing GeoIP database warning was not recorded")
	}
}

func TestGeoIPMiddlewareNilServerAndConfigPassThrough(t *testing.T) {
	for _, server := range []*Server{nil, &Server{}} {
		called := false
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		server.GeoIPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusNoContent)
		})).ServeHTTP(response, request)
		if !called || response.Code != http.StatusNoContent {
			t.Fatalf("nil server/config response = %d, next handler called %t", response.Code, called)
		}
	}
}

func TestGeoIPRecordFromRequestNil(t *testing.T) {
	if record, ok := GeoIPRecordFromRequest(nil); ok || record.CountryCode != "" {
		t.Fatalf("nil request GeoIP record = %+v, present %t", record, ok)
	}
}
