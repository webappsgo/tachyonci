package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestRequireServerAdminRedirectsGuestAndRegularUser(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	userService := users.NewService(db)
	tokenStore := admin.NewSetupTokenStore(serverTempDir(t))
	setupToken, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	adminService := admin.NewService(db, userService, tokenStore)
	account, err := adminService.CreatePrimary(ctx, setupToken, admin.CreateRequest{Username: "route-admin", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := admin.NewSessionManager("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{config: &config.Config{}, adminMiddleware: admin.NewMiddleware(adminService, sessions)}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := server.requireServerAdmin(next)

	for _, tc := range []struct {
		name     string
		user     *users.User
		location string
	}{
		{name: "guest", location: "/server/auth/login"},
		{name: "regular user", user: &users.User{ID: 7}, location: "/users"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
			if tc.user != nil {
				req = req.WithContext(context.WithValue(req.Context(), users.UserContextKey, tc.user))
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != tc.location {
				t.Fatalf("response = %d, Location %q; want 303 to %q", rec.Code, rec.Header().Get("Location"), tc.location)
			}
		})
	}
	token, err := sessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	req.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: token})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("valid administrator session response = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

func TestCORSMiddlewareAllowsConfiguredOriginsAndHandlesPreflight(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{CORS: "https://one.example, https://two.example"}}}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) })
	handler := server.CORSMiddleware(next)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req.Header.Set("Origin", "https://two.example")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted || rec.Header().Get("Access-Control-Allow-Origin") != "https://two.example" || rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("allowed-origin response = status %d, headers %v", rec.Code, rec.Header())
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Origin") {
		t.Fatalf("Vary header = %q, want Origin", rec.Header().Get("Vary"))
	}
	if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS" {
		t.Fatalf("allowed methods = %q", got)
	}
	for _, header := range []string{"Accept", "X-Requested-With", "X-XSRF-Token", "MCP-Protocol-Version", "Mcp-Method", "Mcp-Name"} {
		if !strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), header) {
			t.Errorf("allowed headers %q omit %q", rec.Header().Get("Access-Control-Allow-Headers"), header)
		}
	}

	req = httptest.NewRequest(http.MethodOptions, "/api/v1/builds", nil)
	req.Header.Set("Origin", "https://foreign.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("foreign preflight response = status %d, headers %v", rec.Code, rec.Header())
	}
}

func TestCORSWildcardFallbackNarrowsToDomainsAndTrustedProxy(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{CORS: "*", Domain: "reference.example", URLDomains: []string{"site.example", "docs.example"}}}}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) })
	request := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	request.Header.Set("Origin", "HTTPS://SITE.EXAMPLE")
	recorder := httptest.NewRecorder()
	server.CORSMiddleware(next).ServeHTTP(recorder, request)
	if recorder.Header().Get("Access-Control-Allow-Origin") != "HTTPS://SITE.EXAMPLE" || recorder.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("configured-domain CORS headers = %v", recorder.Header())
	}

	request.Header.Set("Origin", "https://reference.example")
	recorder = httptest.NewRecorder()
	server.CORSMiddleware(next).ServeHTTP(recorder, request)
	if recorder.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("reference-only server.fqdn was allowed by CORS: %v", recorder.Header())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	request.Header.Set("Origin", "https://foreign.example")
	recorder = httptest.NewRecorder()
	server.CORSMiddleware(next).ServeHTTP(recorder, request)
	if recorder.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("domain-narrowed CORS allowed foreign origin: %v", recorder.Header())
	}

	server.config.Server.URLDomains = nil
	request = httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	request.Header.Set("Origin", "https://proxy.example")
	request.Header.Set("X-Forwarded-Host", "proxy.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	recorder = httptest.NewRecorder()
	trusted := config.TrustedProxyConfig{Additional: []string{"192.0.2.0/24"}}
	server.config.Server.TrustedProxies = trusted
	server.TrustedProxyMiddleware(server.CORSMiddleware(next)).ServeHTTP(recorder, request)
	if recorder.Header().Get("Access-Control-Allow-Origin") != "https://proxy.example" || recorder.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("trusted-proxy CORS headers = %v", recorder.Header())
	}

	server.config.Server.CORS = ""
	recorder = httptest.NewRecorder()
	server.CORSMiddleware(next).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, header := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Methods", "Access-Control-Allow-Headers", "Access-Control-Max-Age", "Vary"} {
		if recorder.Header().Get(header) != "" {
			t.Fatalf("disabled CORS emitted %s: %v", header, recorder.Header())
		}
	}
}

func TestTorCORSAllowsOnlyItsOnionOrigin(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{CORS: "*", Domain: "clearnet.example"}}}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) })

	for _, tc := range []struct {
		origin string
		allow  string
	}{
		{origin: "http://service.onion", allow: "http://service.onion"},
		{origin: "https://clearnet.example"},
	} {
		request := httptest.NewRequest(http.MethodGet, "http://service.onion/api", nil)
		request.Header.Set("Origin", tc.origin)
		request = request.WithContext(context.WithValue(request.Context(), overlayRequestContextKey{}, overlayRequestInfo{kind: overlayRequestTor, hostname: "service.onion"}))
		response := httptest.NewRecorder()
		server.CORSMiddleware(next).ServeHTTP(response, request)
		if got := response.Header().Get("Access-Control-Allow-Origin"); got != tc.allow {
			t.Errorf("Tor CORS origin %q allowed as %q, want %q", tc.origin, got, tc.allow)
		}
	}
}

func TestTrustedForwardedHostValidationAndCSPResolution(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"EXAMPLE.COM:443", "example.com"},
		{"example.com:8443", "example.com:8443"},
		{"192.0.2.1", ""},
		{"bad host", ""},
	} {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.Header.Set("X-Forwarded-Host", tc.input)
		got := trustedForwardedHost(request)
		if got != tc.want {
			t.Errorf("host normalization for %q = %q, want %q", tc.input, got, tc.want)
		}
	}
	server := &Server{config: &config.Config{Server: config.ServerSettings{CORS: "*", Domain: "reference.example", URLDomains: []string{"site.example"}}}}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	if got := server.buildCSP("", request); !strings.Contains(got, "connect-src 'self' https://site.example") {
		t.Fatalf("CSP connect-src did not include resolved domain origin: %s", got)
	}
}

func TestLearnedOriginIsPersistedAndReadBack(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	server := &Server{
		db: db,
		config: &config.Config{Server: config.ServerSettings{URLDomains: []string{"example.test"}, URLDetection: config.URLDetectionSettings{
			Learning: true, MinSamples: 3, SampleWindow: 5 * time.Minute, LogChanges: true,
		}}},
	}
	for range 2 {
		if err := server.rememberLearnedOrigin(ctx, "builder.example.test", "https"); err != nil {
			t.Fatalf("sample trusted origin: %v", err)
		}
	}
	var sampleCount int
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM learned_origins WHERE host = ?", "builder.example.test").Scan(&sampleCount); err != nil || sampleCount != 0 {
		t.Fatalf("learned-origin rows before minimum samples = %d, error = %v", sampleCount, err)
	}
	if err := server.rememberLearnedOrigin(ctx, "builder.example.test", "https"); err != nil {
		t.Fatalf("remember learned origin: %v", err)
	}
	origins := server.learnedOriginList(ctx)
	if !containsOrigin(origins, "https://builder.example.test") {
		t.Fatalf("learned origins = %v, want persisted HTTPS origin", origins)
	}
	var source, scheme string
	if err := db.QueryRow(ctx, "SELECT source, scheme FROM learned_origins WHERE host = ?", "builder.example.test").Scan(&source, &scheme); err != nil || source != "trusted_proxy" || scheme != "https" {
		t.Fatalf("stored source/scheme = %q/%q, error = %v", source, scheme, err)
	}
	if !server.hostAllowedForRequest(nil, "release.example.test") {
		t.Fatal("learned hostname did not enable its inferred wildcard")
	}
}

func TestURLDetectionLiveReloadControlsSharedLearnedOriginRefresh(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	server := &Server{db: db, config: &config.Config{Server: config.ServerSettings{
		URLDetection: config.URLDetectionSettings{Learning: true, MinSamples: 1, SampleWindow: 5 * time.Minute},
	}}}
	server.initializeURLResolver()
	if err := server.rememberLearnedOrigin(ctx, "first.example.test", "https"); err != nil {
		t.Fatal(err)
	}
	if origins := server.learnedOriginList(ctx); containsOrigin(origins, "https://first.example.test") {
		t.Fatalf("live_reload=false exposed a newly learned origin: %v", origins)
	}

	server.config.Server.URLDetection.LiveReload = true
	server.refreshURLResolver()
	if origins := server.learnedOriginList(ctx); !containsOrigin(origins, "https://first.example.test") {
		t.Fatalf("live_reload settings refresh did not publish existing shared origins: %v", origins)
	}
	if err := server.rememberLearnedOrigin(ctx, "second.example.test", "http"); err != nil {
		t.Fatal(err)
	}
	if origins := server.learnedOriginList(ctx); !containsOrigin(origins, "http://second.example.test") {
		t.Fatalf("live_reload=true did not expose a newly learned shared origin: %v", origins)
	}
}

func TestCSRFMiddlewareRejectsCookieRequestsAndAllowsExemptCredentials(t *testing.T) {
	server := &Server{csrfManager: NewCSRFManager()}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := server.CSRFMiddleware(next)

	req := httptest.NewRequest(http.MethodPost, "/server/action", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cookie-authenticated mutation without CSRF token status = %d, want forbidden", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/server/action", nil)
	req.Header.Set("Authorization", "Bearer opaque-test-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("bearer-authenticated mutation status = %d, want next handler", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/server/action", nil)
	req.Header.Set("X-API-Token", "legacy-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-Bearer token mutation status = %d, want forbidden", rec.Code)
	}

	for _, auth := range []string{"Basic dXNlcjpwYXNz", "Bearer", "Bearer token with-space"} {
		req = httptest.NewRequest(http.MethodPost, "/server/action", nil)
		req.Header.Set("Authorization", auth)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("malformed/non-Bearer authorization %q status = %d, want forbidden", auth, rec.Code)
		}
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("backend mutation status = %d, want next handler without CSRF", rec.Code)
	}

	for _, path := range []string{"/api/v1/webhooks/github", "/api/custom/auth/login", "/api/custom/nodes/register", "/api/custom/nodes/12/heartbeat", "/api/json", "/mcp"} {
		req = httptest.NewRequest(http.MethodPost, path, nil)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Errorf("CSRF-exempt path %q status = %d, want next handler", path, rec.Code)
		}
	}
}

func TestCSRFTokenMustMatchSignedCookieValue(t *testing.T) {
	manager := NewCSRFManager()
	token, err := manager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{csrfManager: manager, config: &config.Config{}}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := server.CSRFMiddleware(next)

	for _, tc := range []struct {
		name      string
		cookie    string
		session   string
		token     string
		formToken string
		want      int
	}{
		{"valid administrator token", admin.AdminCookieName, "session-1", token, token, http.StatusNoContent},
		{"valid user token", users.AuthCookieName, "session-1", token, token, http.StatusNoContent},
		{"valid signed token is not session-bound", admin.AdminCookieName, "session-2", token, token, http.StatusNoContent},
		{"form token differs from cookie", admin.AdminCookieName, "session-1", token, "other", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/server/action", strings.NewReader("csrf_token="+tc.formToken))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: tc.token})
			req.AddCookie(&http.Cookie{Name: tc.cookie, Value: tc.session})
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestCSRFManagerTokenLifecycleAndCookieRefresh(t *testing.T) {
	manager := NewCSRFManager()
	server := &Server{csrfManager: manager, config: &config.Config{}}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "session-A"})
	token := server.GetCSRFToken(req)
	if token == "" || !manager.ValidateToken("admin:session-A", token) {
		t.Fatalf("GetCSRFToken() generated unusable token %q", token)
	}
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	if again := server.GetCSRFToken(req); again != token {
		t.Fatalf("GetCSRFToken() replaced valid cookie token: %q != %q", again, token)
	}
	otherSession := httptest.NewRequest(http.MethodGet, "/", nil)
	otherSession.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "session-B"})
	otherSession.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	if reused := server.GetCSRFToken(otherSession); reused != token || !manager.ValidateToken("admin:session-B", reused) {
		t.Fatalf("GetCSRFToken() rejected a valid signed token for another session")
	}
	if manager.ValidateToken("admin:session-B", "") || manager.ValidateToken("admin:session-B", token+"0") {
		t.Fatal("ValidateToken() accepted an empty or modified token")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || len(parts[0]) != 43 || len(parts[1]) != 64 {
		t.Fatalf("CSRF token format = %q, want 32-byte base64url nonce and hex HMAC", token)
	}
	rec := httptest.NewRecorder()
	server.SetCSRFCookie(rec, token)
	cookie := rec.Result().Cookies()[0]
	if cookie.Name != csrfCookieName || cookie.Value != token || cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("SetCSRFCookie() = %+v", cookie)
	}
}

func TestCSRFManagerAcceptsPreviousApplicationKeyDuringGrace(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.InitializeGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	manager := NewCSRFManager()
	if err := manager.SetDatabase(db); err != nil {
		t.Fatal(err)
	}
	oldToken, err := manager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	record, found, err := db.GetAppSecretRecord(ctx, "csrf_token_secret")
	if err != nil || !found {
		t.Fatalf("GetAppSecretRecord(csrf_token_secret) = (%t, %v)", found, err)
	}
	if _, err := db.RotateAppSecret(ctx, "csrf_token_secret", 32, record.Version, time.Hour, "password change", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if !manager.ValidateToken("", oldToken) {
		t.Fatal("CSRF token signed by the previous key failed during its grace period")
	}
	newToken, err := manager.GenerateToken("")
	if err != nil || newToken == oldToken || !manager.ValidateToken("", newToken) {
		t.Fatalf("new CSRF token = (%q, %v), want a distinct valid token", newToken, err)
	}
	record, found, err = db.GetAppSecretRecord(ctx, "csrf_token_secret")
	if err != nil || !found {
		t.Fatalf("GetAppSecretRecord(csrf_token_secret) before second rotation = (%t, %v)", found, err)
	}
	if _, err := db.RotateAppSecret(ctx, "csrf_token_secret", 32, record.Version, time.Hour, "second password change", time.Now().UTC().Add(time.Second)); err != nil {
		t.Fatalf("second CSRF key rotation: %v", err)
	}
	if manager.ValidateToken("", oldToken) || !manager.ValidateToken("", newToken) {
		t.Fatal("second CSRF key rotation did not replace the previous key as specified")
	}
}
