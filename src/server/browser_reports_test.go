package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBrowserReportErrorUsesRequestedLocale(t *testing.T) {
	server := &Server{}
	request := httptest.NewRequest(http.MethodPost, "/report/csp?lang=fr", strings.NewReader("{}"))
	request.Header.Set("Content-Type", "text/plain")
	response := httptest.NewRecorder()
	server.handleBrowserReport(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid browser report status = %d, want %d", response.Code, http.StatusBadRequest)
	}
	if !strings.Contains(response.Body.String(), "Le rapport du navigateur est invalide.") {
		t.Fatalf("invalid browser report error is not localized: %s", response.Body.String())
	}
}

func TestBrowserReportRouteUsesRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]struct{}{
		"/api/v1/server/reports/{name}":       {},
		"/api/v1/server/reports/csp":          {},
		"/api/v1/server/reports/nel":          {},
		"/api/v1/server/reports/deprecation":  {},
		"/api/v1/server/reports/intervention": {},
		"/api/v1/server/reports/crash":        {},
		"/api/v1/server/reports/error":        {},
		"/api/v1/server/reports/default":      {},
	}
	registered := make(map[string]struct{}, len(want))
	for _, route := range srv.routeRegistry.Routes() {
		if !strings.HasPrefix(route.Path, "/api/v1/server/reports/") {
			continue
		}
		registered[route.Path] = struct{}{}
		if route.Method != http.MethodPost || route.Kind != string(RouteClassAPI) || route.Auth != "none" || !route.Listed {
			t.Errorf("browser report route metadata = %+v", route)
		}
	}
	if len(registered) != len(want) {
		t.Fatalf("browser report route paths = %v, want %v", registered, want)
	}
	for path := range want {
		if _, ok := registered[path]; !ok {
			t.Errorf("browser report route %q is absent from RouteRegistry", path)
		}
	}
}

func TestSanitizeBrowserCSPReport(t *testing.T) {
	value := map[string]any{"csp-report": map[string]any{
		"document-uri":       "https://example.test/path?token=private&email=user@example.test",
		"script-sample":      strings.Repeat("x", 250),
		"violated-directive": "script-src",
		"attacker-secret":    "should not be recorded",
	}}
	entries, ok := sanitizeBrowserReport("csp", value)
	if !ok || len(entries) != 1 {
		t.Fatalf("sanitizeBrowserReport() = (%#v, %t), want one entry", entries, ok)
	}
	report := entries[0]
	if got := report["document-uri"]; got != "https://example.test/path" {
		t.Errorf("document-uri = %v, want query-free URL", got)
	}
	if got := report["script-sample"].(string); len(got) != 200 {
		t.Errorf("script-sample length = %d, want 200", len(got))
	}
	if _, ok := report["attacker-secret"]; ok {
		t.Error("unknown report field survived the allow-list")
	}
}

func TestSanitizeBrowserReportingArray(t *testing.T) {
	value := []any{map[string]any{
		"type":       "deprecation",
		"age":        json.Number("123"),
		"url":        "https://example.test/page?access_token=hidden",
		"user_agent": "Example Browser/1.0",
		"body": map[string]any{
			"message":    strings.Repeat("m", 225),
			"sourceFile": "https://example.test/script.js?secret=hidden",
			"unknown":    "discard",
		},
		"user_id": "should not be correlated",
	}}
	entries, ok := sanitizeBrowserReport("deprecation", value)
	if !ok || len(entries) != 1 {
		t.Fatalf("sanitizeBrowserReport() = (%#v, %t), want one entry", entries, ok)
	}
	entry := entries[0]
	if entry["url"] != "https://example.test/page" {
		t.Errorf("url = %v, want query-free URL", entry["url"])
	}
	if entry["user_agent"] != "Example Browser/1.0" {
		t.Errorf("user_agent = %v, want original value", entry["user_agent"])
	}
	body := entry["body"].(map[string]any)
	if got := body["message"].(string); len(got) != 200 {
		t.Errorf("message length = %d, want 200", len(got))
	}
	if body["sourceFile"] != "https://example.test/script.js" {
		t.Errorf("sourceFile = %v, want query-free URL", body["sourceFile"])
	}
	if _, ok := body["unknown"]; ok {
		t.Error("unknown body field survived the allow-list")
	}
	if _, ok := entry["user_id"]; ok {
		t.Error("user identifier was correlated with report")
	}
}

func TestSanitizeBrowserErrorStack(t *testing.T) {
	entries, ok := sanitizeBrowserReport("error", map[string]any{
		"message": strings.Repeat("m", 210),
		"stack":   "Error\n    at run (/home/private/app.js:10:4)",
		"secret":  "discard",
	})
	if !ok || len(entries) != 1 {
		t.Fatalf("sanitizeBrowserReport() = (%#v, %t), want one entry", entries, ok)
	}
	if got := entries[0]["message"].(string); len(got) != 200 {
		t.Errorf("message length = %d, want 200", len(got))
	}
	stack := entries[0]["stack"].(string)
	if strings.Contains(stack, "/home/private/") || !strings.Contains(stack, "app.js:10:4") {
		t.Errorf("stack path was not reduced to basename: %q", stack)
	}
	if _, ok := entries[0]["secret"]; ok {
		t.Error("unknown error field survived the allow-list")
	}
}

func TestBrowserReportRateLimit(t *testing.T) {
	limiter := &browserReportRateLimiter{clients: make(map[string]browserReportWindow)}
	start := time.Date(2026, time.November, 27, 12, 0, 0, 0, time.UTC)
	for index := 0; index < browserReportLimit; index++ {
		if !limiter.allow("192.0.2.1", start, browserReportLimit, browserReportLimit) {
			t.Fatalf("request %d was limited before the configured maximum", index+1)
		}
	}
	if limiter.allow("192.0.2.1", start, browserReportLimit, browserReportLimit) {
		t.Fatal("request above the configured maximum was allowed")
	}
	if !limiter.allow("192.0.2.2", start, browserReportLimit, browserReportLimit) {
		t.Fatal("rate limit was not scoped by source IP")
	}
	if !limiter.allow("192.0.2.1", start.Add(browserReportInterval), browserReportLimit, browserReportLimit) {
		t.Fatal("rate limit did not reset after its interval")
	}
}
