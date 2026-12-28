package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestAdminSecuritySettingsAPIPatchesValidatesAndPersists(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := &Server{config: &config.Config{Server: config.ServerSettings{
		AdminPath: "administration",
		RateLimit: config.RateLimitConfig{
			Read:   config.RateLimitClassConfig{Requests: 120, Window: time.Minute},
			Write:  config.RateLimitClassConfig{Requests: 10, Window: time.Minute},
			Health: config.RateLimitClassConfig{Requests: 120, Window: time.Minute}, GlobalBurst: 240,
		},
		AccountLockout: config.AccountLockoutConfig{
			SoftAttempts: 5, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute,
			HardAttempts: 10, HardWindow: time.Hour, HardDuration: time.Hour,
			PermanentAttempts: 15, PermanentWindow: 24 * time.Hour,
		},
		IPBlock: config.IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: time.Hour, MaxDuration: 7 * 24 * time.Hour},
		CORS:    "*", CSP: config.WebCSPConfig{Enabled: true},
		HSTS: config.WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63_072_000, IncludeSubdomains: true, Preload: true},
	}}}

	call := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/security/settings", strings.NewReader(body))
		req = req.WithContext(admin.WithContext(req.Context(), &admin.Account{ID: 1, Username: "operator"}))
		rec := httptest.NewRecorder()
		srv.handleAdminSecuritySettingsAPI(rec, req)
		return rec
	}

	updated := call(`{"limit":{"read":{"requests":240},"auth_failures":{"prefix_requests":25}},"web":{"csp":{"enabled":false}}}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"requests":240`) || !strings.Contains(updated.Body.String(), `"prefix_requests":25`) || !strings.Contains(updated.Body.String(), `"enabled":false`) {
		t.Fatalf("PATCH status/body = %d %s", updated.Code, updated.Body.String())
	}
	if srv.config.Server.RateLimit.Read.Requests != 240 || srv.config.Server.RateLimit.AuthFailures.PrefixRequests != 25 || srv.config.Server.CSP.Enabled {
		t.Fatalf("runtime settings were not updated: %+v", srv.config.Server)
	}
	loaded, err := config.LoadRuntime()
	if err != nil {
		t.Fatalf("LoadRuntime() error = %v", err)
	}
	if loaded.Server.RateLimit.Read.Requests != 240 || loaded.Server.RateLimit.AuthFailures.PrefixRequests != 25 || loaded.Server.CSP.Enabled {
		t.Fatalf("persisted settings did not reload: rate=%+v CSP=%t", loaded.Server.RateLimit, loaded.Server.CSP.Enabled)
	}

	if got := call(`{"limit":{"read":{"unknown":1}}}`).Code; got != http.StatusBadRequest {
		t.Fatalf("unknown setting status = %d, want 400", got)
	}
	if got := call(`{"web":{"csp":{"enabled":null}}}`).Code; got != http.StatusBadRequest {
		t.Fatalf("null setting status = %d, want 400", got)
	}
	if got := call(`{"limit":{"read":{"requests":0}}}`).Code; got != http.StatusUnprocessableEntity {
		t.Fatalf("invalid setting status = %d, want 422", got)
	}
}

func TestAdminRateLimitSettingsAPIUsesCanonicalLimitFields(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := &Server{config: &config.Config{Server: config.ServerSettings{AdminPath: "administration", CSPConfigured: true}}, loginLimiter: newLoginRateLimiter()}
	call := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/security/ratelimit", strings.NewReader(body))
		req = req.WithContext(admin.WithContext(req.Context(), &admin.Account{ID: 1, Username: "operator"}))
		rec := httptest.NewRecorder()
		srv.handleAdminRateLimitSettingsAPI(rec, req)
		return rec
	}
	updated := call(`{"limit":{"strict":{"requests":7},"auth_failures":{"requests":2,"window":60,"prefix_requests":24,"global_requests":900}}}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"strict"`) || !strings.Contains(updated.Body.String(), `"prefix_requests":24`) || !strings.Contains(updated.Body.String(), `"global_requests":900`) {
		t.Fatalf("rate-limit PATCH = %d %s", updated.Code, updated.Body.String())
	}
	if srv.config.Server.RateLimit.Strict.Requests != 7 || srv.config.Server.RateLimit.AuthFailures.Requests != 2 || srv.config.Server.RateLimit.AuthFailures.Window != time.Minute || srv.config.Server.RateLimit.AuthFailures.PrefixRequests != 24 || srv.config.Server.RateLimit.AuthFailures.GlobalRequests != 900 || srv.loginLimiter.failureLimit != 2 || srv.loginLimiter.failureWindow != time.Minute {
		t.Fatalf("runtime rate limits = %+v", srv.config.Server.RateLimit)
	}
	loaded, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.RateLimit.Strict.Requests != 7 || loaded.Server.RateLimit.AuthFailures.Requests != 2 || loaded.Server.RateLimit.AuthFailures.Window != time.Minute || loaded.Server.RateLimit.AuthFailures.PrefixRequests != 24 || loaded.Server.RateLimit.AuthFailures.GlobalRequests != 900 {
		t.Fatalf("persisted rate limits = %+v", loaded.Server.RateLimit)
	}
	if got := call(`{"limit":{"file_upload":{"window":0}}}`).Code; got != http.StatusUnprocessableEntity {
		t.Fatalf("invalid rate-limit value status = %d, want 422", got)
	}
	if got := call(`{"server":{"rate_limit":{"read":{"requests":1}}}}`).Code; got != http.StatusBadRequest {
		t.Fatalf("legacy rate-limit payload status = %d, want 400", got)
	}
}

func TestAdminSecuritySettingsPageRendersAndAcceptsCSRFForm(t *testing.T) {
	server := newRouterIntegrationServer(t)
	setupToken := server.TakeSetupTokenForConsole()
	account, err := server.adminService.CreatePrimary(context.Background(), setupToken, admin.CreateRequest{Username: "security-settings-admin", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	session, err := server.adminSessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/settings", nil)
	request.Header.Set("Accept", "text/html")
	request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	_, matchedPattern := server.router.(*patternMux).Handler(request)
	if matchedPattern != "GET /server/administration/security/settings" {
		t.Fatalf("security settings route matched %q", matchedPattern)
	}
	recorder := httptest.NewRecorder()
	server.server.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "Save security settings") || !strings.Contains(recorder.Body.String(), "HSTS max age (seconds)") {
		t.Fatalf("settings page response = %d: %s", recorder.Code, recorder.Body.String())
	}
	var csrf *http.Cookie
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			csrf = cookie
		}
	}
	if csrf == nil {
		t.Fatal("settings page did not set a CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf.Value}}
	for key, value := range securitySettingsFormValues(securitySettingsFromConfig(server.config)) {
		form.Set(key, value)
	}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/security/settings", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Accept", "text/html")
	post.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	post.AddCookie(csrf)
	response := httptest.NewRecorder()
	server.server.Handler.ServeHTTP(response, post)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Security settings saved") {
		t.Fatalf("settings form response = %d: %s", response.Code, response.Body.String())
	}
	form.Set("limit.read.window", "0")
	invalidPost := httptest.NewRequest(http.MethodPost, "/server/administration/security/settings", strings.NewReader(form.Encode()))
	invalidPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidPost.Header.Set("Accept", "text/html")
	invalidPost.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	invalidPost.AddCookie(csrf)
	invalidResponse := httptest.NewRecorder()
	server.server.Handler.ServeHTTP(invalidResponse, invalidPost)
	if invalidResponse.Code != http.StatusBadRequest || !strings.Contains(invalidResponse.Body.String(), `id="rate-read-window-error"`) || !strings.Contains(invalidResponse.Body.String(), `aria-describedby="rate-read-window-error" aria-invalid="true"`) || !strings.Contains(invalidResponse.Body.String(), `value="0"`) {
		t.Fatalf("invalid window response = %d: %s", invalidResponse.Code, invalidResponse.Body.String())
	}
}

func TestAdminRateLimitSettingsPageRendersCanonicalClasses(t *testing.T) {
	server := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/ratelimit", nil)
	request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "operator"}))
	recorder := httptest.NewRecorder()
	server.handleAdminRateLimitSettingsPage(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("rate-limit page status = %d: %s", recorder.Code, recorder.Body.String())
	}
	for _, fragment := range []string{"limit.read.requests", "limit.strict.requests", "limit.auth_failures.prefix_requests", "limit.auth_failures.global_requests", "limit.file_upload.window", "limit.global_burst"} {
		if !strings.Contains(recorder.Body.String(), fragment) {
			t.Errorf("rate-limit page is missing %q", fragment)
		}
	}
}

func TestSecurityHeadersHonorConfiguredCSPAndHSTS(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		TLSEnabled: true, CSP: config.WebCSPConfig{Enabled: true},
		HSTS: config.WebHSTSConfig{Enabled: true, MaxAgeSeconds: 31536000, IncludeSubdomains: true, Preload: true},
	}}}
	serve := func() http.Header {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "https://site.example/", nil)
		server.SecurityHeadersMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(recorder, request)
		return recorder.Header()
	}
	if headers := serve(); headers.Get("Content-Security-Policy") == "" || headers.Get("Strict-Transport-Security") != "max-age=31536000; includeSubDomains; preload" {
		t.Fatalf("enabled security headers = CSP %q, HSTS %q", headers.Get("Content-Security-Policy"), headers.Get("Strict-Transport-Security"))
	}
	server.config.Server.CSP.Enabled = false
	server.config.Server.HSTS.MaxAgeSeconds = 0
	if headers := serve(); headers.Get("Content-Security-Policy") != "" || headers.Get("Strict-Transport-Security") != "" {
		t.Fatalf("disabled security headers were emitted: CSP %q, HSTS %q", headers.Get("Content-Security-Policy"), headers.Get("Strict-Transport-Security"))
	}
}
