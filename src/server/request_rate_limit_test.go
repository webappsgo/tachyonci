package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/cache"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestRequestRateLimiterEnforcesSlidingWindowsAndSeparatesIdentities(t *testing.T) {
	limiter := newRequestRateLimiter()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }
	for attempt := 0; attempt < 2; attempt++ {
		if allowed, _ := limiter.allow("ip:192.0.2.1", "read", 2, time.Minute); !allowed {
			t.Fatalf("request %d was rejected before the limit", attempt+1)
		}
	}
	if allowed, retry := limiter.allow("ip:192.0.2.1", "read", 2, time.Minute); allowed || retry < time.Minute {
		t.Fatalf("third request = allowed %v, retry %s; want false and at least 1m", allowed, retry)
	}
	if allowed, _ := limiter.allow("ip:192.0.2.2", "read", 2, time.Minute); !allowed {
		t.Fatal("a different client identity shared the first client's limit")
	}
	now = now.Add(15 * time.Second)
	window := requestRateWindow{prevCount: 2, windowStart: now.Add(-15 * time.Second), duration: time.Minute}
	if got := weightedRateCount(window, now); got != 1.5 {
		t.Fatalf("half-window weighted count = %v, want 1.5", got)
	}
}

func TestRequestRateLimiterRestoresUnexpiredCounters(t *testing.T) {
	limiter := newRequestRateLimiter()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }
	limiter.allow("ip:192.0.2.9", "read", 2, time.Minute)
	limiter.allow("ip:192.0.2.9", "read", 2, time.Minute)
	state := limiter.persistedCounters(now)
	restored := newRequestRateLimiter()
	restoredNow := now.Add(30 * time.Second)
	restored.now = func() time.Time { return restoredNow }
	restored.restoreCounters(state, restoredNow)
	if allowed, retry := restored.allow("ip:192.0.2.9", "read", 2, time.Minute); allowed || retry <= 0 {
		t.Fatalf("restored counter allowed=%v retry=%s; want false and a positive retry", allowed, retry)
	}
}

func TestRateLimitCountersFlushAndReloadFromDatabase(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 1, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()

	limiter := newRequestRateLimiter()
	limiter.allow("ip:192.0.2.19", "read", 2, time.Minute)
	limiter.allow("ip:192.0.2.19", "read", 2, time.Minute)
	loginLimiter := newLoginRateLimiterWithPolicy(config.IPBlockConfig{Enabled: false}, config.AuthFailuresRateLimitConfig{Requests: 10, Window: time.Hour})
	for attempt := 0; attempt < loginAttemptLimit; attempt++ {
		if loginLimiter.attemptForLogin("192.0.2.19", "alice@example.test") {
			t.Fatalf("login attempt %d was rejected before the request budget", attempt+1)
		}
	}
	loginLimiter.failure("192.0.2.19")
	if err := persistRateLimitCounters(context.Background(), db, limiter, loginLimiter); err != nil {
		t.Fatalf("persist rate-limit counters: %v", err)
	}
	restored := newRequestRateLimiter()
	restoredLoginLimiter := newLoginRateLimiterWithPolicy(config.IPBlockConfig{Enabled: false}, config.AuthFailuresRateLimitConfig{Requests: 10, Window: time.Hour})
	if err := loadRateLimitCounters(context.Background(), db, restored, restoredLoginLimiter); err != nil {
		t.Fatalf("load rate-limit counters: %v", err)
	}
	if allowed, retry := restored.allow("ip:192.0.2.19", "read", 2, time.Minute); allowed || retry <= 0 {
		t.Fatalf("restored counter allowed=%v retry=%s; want a positive retry", allowed, retry)
	}
	if !restoredLoginLimiter.attemptForLogin("192.0.2.19", "ALICE@example.test") {
		t.Fatal("restored per-IP login request limit was not retained")
	}
	if !restoredLoginLimiter.attemptForLogin("192.0.2.20", "alice@example.test") {
		t.Fatal("restored per-identifier request budget was not retained across client IPs")
	}
	if restoredLoginLimiter.failure("192.0.2.19") {
		t.Fatal("restored failed-authentication budget blocked before its configured limit")
	}
	rows, err := db.LoadRateLimitCounters(context.Background())
	if err != nil || len(rows) == 0 {
		t.Fatalf("rate-limit table rows=%d error=%v", len(rows), err)
	}
	for _, row := range rows {
		if len(row.Key) != 64 || strings.Contains(row.Key, "192.0.2.19") || row.WindowStart == 0 {
			t.Fatalf("persisted counter exposed identity or missed schema fields: %+v", row)
		}
	}
}

func TestRateLimitCountersPersistPrefixAndGlobalFailureBudgets(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 1, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer func() { _ = db.Close() }()
	settings := config.AuthFailuresRateLimitConfig{Requests: 100, Window: time.Minute, PrefixRequests: 2, GlobalRequests: 3}
	limiter := newLoginRateLimiterWithPolicy(config.IPBlockConfig{}, settings)
	limiter.failureWithPrefix("192.0.2.60", "usr_aaaa")
	limiter.failureWithPrefix("192.0.2.61", "usr_aaaa")
	limiter.failureWithPrefix("192.0.2.62", "usr_bbbb")
	if err := persistRateLimitCounters(context.Background(), db, nil, limiter); err != nil {
		t.Fatalf("persist failure budgets: %v", err)
	}
	restored := newLoginRateLimiterWithPolicy(config.IPBlockConfig{}, settings)
	if err := loadRateLimitCounters(context.Background(), db, nil, restored); err != nil {
		t.Fatalf("restore failure budgets: %v", err)
	}
	if !restored.failureWithPrefix("192.0.2.63", "usr_aaaa") {
		t.Fatal("restored existing-prefix budget accepted an additional failure")
	}
	if !restored.failureWithPrefix("192.0.2.64", "usr_cccc") {
		t.Fatal("restored server-wide budget accepted an additional failure")
	}
}

func TestRateLimitMiddlewareAppliesExistingPrefixBudgetAcrossIPs(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(context.Background(), `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,created_at) VALUES('user',1,'test','hash','usr_abcd','global',1)`); err != nil {
		t.Fatalf("seed existing token prefix: %v", err)
	}
	server := &Server{
		db: db, requestLimiter: newRequestRateLimiter(),
		loginLimiter: newLoginRateLimiterWithPolicy(config.IPBlockConfig{}, config.AuthFailuresRateLimitConfig{
			Requests: 100, Window: time.Minute, PrefixRequests: 1, GlobalRequests: 100,
		}),
	}
	token := "usr_abcd" + strings.Repeat("x", 28)
	for attempt, address := range []string{"192.0.2.50:8080", "192.0.2.51:8080"} {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
		request.RemoteAddr = address
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		called := false
		server.RateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusUnauthorized)
		})).ServeHTTP(response, request)
		if attempt == 0 && (!called || response.Code != http.StatusUnauthorized) {
			t.Fatalf("first prefix failure called=%v status=%d", called, response.Code)
		}
		if attempt == 1 && (called || response.Code != http.StatusTooManyRequests) {
			t.Fatalf("second prefix failure called=%v status=%d", called, response.Code)
		}
	}
	valid := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	valid.RemoteAddr = "192.0.2.52:8080"
	valid.Header.Set("Authorization", "Bearer usr_abcd"+strings.Repeat("y", 28))
	valid = valid.WithContext(context.WithValue(valid.Context(), users.UserContextKey, &users.User{ID: 4}))
	called := false
	response := httptest.NewRecorder()
	server.RateLimitMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(response, valid)
	if !called || response.Code != http.StatusOK {
		t.Fatalf("valid token sharing a spent prefix was blocked: called=%v status=%d", called, response.Code)
	}
}

func TestRateLimitIdentityUsesBearerTokensAndAccountSessions(t *testing.T) {
	bearer := httptest.NewRequest(http.MethodGet, "/", nil)
	bearer.Header.Set("Authorization", "Bearer sensitive-token")
	bearer = bearer.WithContext(context.WithValue(bearer.Context(), users.UserContextKey, &users.User{ID: 1}))
	if identity := rateLimitIdentity(bearer); strings.Contains(identity, "sensitive-token") || !strings.HasPrefix(identity, "token:") {
		t.Fatalf("bearer identity exposed credential or had wrong prefix: %q", identity)
	}
	otherIP := bearer.Clone(bearer.Context())
	otherIP.RemoteAddr = "192.0.2.99:1234"
	if rateLimitIdentity(otherIP) != rateLimitIdentity(bearer) {
		t.Fatal("valid bearer token did not keep the same budget across client IPs")
	}
	invalidBearer := httptest.NewRequest(http.MethodGet, "/", nil)
	invalidBearer.Header.Set("Authorization", "Bearer fabricated-token")
	if identity := rateLimitIdentity(invalidBearer); !strings.HasPrefix(identity, "ip:") {
		t.Fatalf("invalid bearer identity = %q, want IP-scoped budget", identity)
	}
	userContext := context.WithValue(context.Background(), users.UserContextKey, &users.User{ID: 17})
	firstSession := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(userContext)
	firstSession.RemoteAddr = "192.0.2.10:1234"
	firstSession.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: "first-session-secret"})
	secondSession := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(userContext)
	secondSession.RemoteAddr = "192.0.2.11:1234"
	secondSession.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: "second-session-secret"})
	identity := rateLimitIdentity(firstSession)
	if strings.Contains(identity, "session-secret") || identity != "account:user:17" || rateLimitIdentity(secondSession) != identity {
		t.Fatalf("browser session identity = %q, want shared account bucket across sessions", identity)
	}
	if got := strictRateLimitIdentity("token:hashed", firstSession); got != "strict:user:17" {
		t.Fatalf("strict account identity = %q, want strict:user:17", got)
	}
	adminRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	adminRequest = adminRequest.WithContext(admin.WithContext(adminRequest.Context(), &admin.Account{ID: 9}))
	if got := rateLimitIdentity(adminRequest); got != "account:admin:9" {
		t.Fatalf("administrator cookie identity = %q, want account:admin:9", got)
	}
	if got := strictRateLimitIdentity("token:hashed", adminRequest); got != "strict:admin:9" {
		t.Fatalf("administrator strict identity = %q, want strict:admin:9", got)
	}
}

func TestRateLimitMiddlewareReturnsCanonical429(t *testing.T) {
	server := &Server{requestLimiter: newRequestRateLimiter()}
	server.requestLimiter.now = func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) }
	windowStart := server.requestLimiter.now()
	readKey := rateLimitHMAC(server.requestLimiter.key, "request|ip:192.0.2.1|read")
	globalKey := rateLimitHMAC(server.requestLimiter.key, "request|ip:192.0.2.1|global")
	server.requestLimiter.clients[readKey] = requestRateWindow{count: 120, windowStart: windowStart, duration: time.Minute}
	server.requestLimiter.clients[globalKey] = requestRateWindow{count: 240, windowStart: windowStart, duration: time.Minute}
	called := false
	handler := server.RateLimitMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	request.RemoteAddr = "192.0.2.1:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if called || response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("handler called=%v status=%d retry=%q", called, response.Code, response.Header().Get("Retry-After"))
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["ok"] != false || body["error"] != "RATE_LIMITED" || body["message"] != "Too many requests." {
		t.Fatalf("unexpected rate limit envelope: %#v", body)
	}
}

func TestRateLimitFallbackKeepsLocalLimitsWhenCacheIsUnavailable(t *testing.T) {
	client, err := cache.New(config.CacheConfig{Type: "valkey", URL: "valkey://127.0.0.1:1/0", Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("create cache client: %v", err)
	}
	defer func() { _ = client.Close() }()
	server := &Server{
		config:         &config.Config{Cache: config.CacheConfig{Timeout: 100 * time.Millisecond}},
		requestLimiter: newRequestRateLimiter(),
		cacheRuntime:   &cacheRuntime{client: client},
		healthState:    newRuntimeHealthState(),
	}
	if allowed, _ := server.allowRateLimit(context.Background(), "ip:192.0.2.88", "read", 1, time.Minute); !allowed {
		t.Fatal("first local fallback request was rejected")
	}
	if !server.cacheRuntime.fallback.Load() || server.healthState.get().Cache != "error" {
		t.Fatal("cache outage did not report local fallback health")
	}
	if allowed, _ := server.allowRateLimit(context.Background(), "ip:192.0.2.88", "read", 1, time.Minute); allowed {
		t.Fatal("local fallback did not enforce the configured request limit")
	}
}

func TestRateLimitUsesSharedCacheWhenConfigured(t *testing.T) {
	endpoint := os.Getenv("TACHYONCI_CACHE_TEST_URL")
	if endpoint == "" {
		t.Skip("TACHYONCI_CACHE_TEST_URL is not set")
	}
	client, err := cache.New(config.CacheConfig{Type: "valkey", URL: endpoint, Prefix: "tachyonci-test:"})
	if err != nil {
		t.Fatalf("create cache client: %v", err)
	}
	defer func() { _ = client.Close() }()
	key := "cache-shared-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	secret := []byte("shared installation secret")
	first := &Server{
		requestLimiter: newRequestRateLimiter(secret),
		loginLimiter:   newLoginRateLimiterWithPolicy(config.IPBlockConfig{}, config.AuthFailuresRateLimitConfig{}, secret),
		cacheRuntime:   &cacheRuntime{client: client},
		healthState:    newRuntimeHealthState(),
	}
	second := &Server{
		requestLimiter: newRequestRateLimiter(secret),
		loginLimiter:   newLoginRateLimiterWithPolicy(config.IPBlockConfig{}, config.AuthFailuresRateLimitConfig{}, secret),
		cacheRuntime:   &cacheRuntime{client: client},
		healthState:    newRuntimeHealthState(),
	}
	first.configureSharedLoginRateLimits()
	second.configureSharedLoginRateLimits()
	if allowed, _ := first.allowRateLimit(context.Background(), key, "read", 1, time.Minute); !allowed {
		t.Fatal("first shared-cache request was rejected")
	}
	if allowed, _ := second.allowRateLimit(context.Background(), key, "read", 1, time.Minute); allowed {
		t.Fatal("shared-cache request from a second instance bypassed the limit")
	}
	recoveryKey := "cache-recovery-" + key
	if allowed, _ := first.allowRateLimit(context.Background(), recoveryKey, "read", 2, time.Minute); !allowed {
		t.Fatal("initial request before cache outage was rejected")
	}
	first.cacheRuntime.fallback.Store(true)
	if allowed, _ := first.allowRateLimit(context.Background(), recoveryKey, "read", 2, time.Minute); !allowed {
		t.Fatal("local fallback request before cache recovery was rejected")
	}
	if err := first.reconcileCacheRateLimits(context.Background()); err != nil {
		t.Fatalf("reconcile cache rate limits: %v", err)
	}
	if first.cacheRuntime.fallback.Load() {
		t.Fatal("cache fallback remained active after successful counter reconciliation")
	}
	if allowed, _ := second.allowRateLimit(context.Background(), recoveryKey, "read", 2, time.Minute); allowed {
		t.Fatal("cache recovery discarded the locally accumulated request counter")
	}
	recoveryIP := "cache-recovery-auth-" + key
	for attempt := 1; attempt < loginAttemptLimit; attempt++ {
		if first.loginLimiter.failure(recoveryIP) {
			t.Fatalf("shared authentication attempt %d was blocked early", attempt)
		}
	}
	first.cacheRuntime.fallback.Store(true)
	if !first.loginLimiter.failure(recoveryIP) {
		t.Fatal("local authentication lockout did not activate during cache outage")
	}
	if err := first.reconcileCacheRateLimits(context.Background()); err != nil {
		t.Fatalf("reconcile authentication lockout: %v", err)
	}
	if !second.loginLimiter.blocked(recoveryIP) {
		t.Fatal("cache recovery discarded the local authentication lockout")
	}
	clientIP := "shared-auth-" + key
	for attempt := 1; attempt <= loginAttemptLimit; attempt++ {
		if blocked := first.loginLimiter.failure(clientIP); blocked != (attempt == loginAttemptLimit) {
			t.Fatalf("shared failed-auth attempt %d blocked = %t", attempt, blocked)
		}
	}
	if !second.loginLimiter.blocked(clientIP) {
		t.Fatal("failed-authentication lockout was not shared across instances")
	}
	loginIP := "shared-login-" + key
	loginIdentifier := "shared-" + key + "@example.test"
	for attempt := 1; attempt <= loginAttemptLimit; attempt++ {
		if blocked := first.loginLimiter.attemptForLogin(loginIP, loginIdentifier); blocked {
			t.Fatalf("shared login request %d was blocked early", attempt)
		}
	}
	if !second.loginLimiter.attemptForLogin(loginIP, loginIdentifier) {
		t.Fatal("login IP and identifier budgets were not shared across instances")
	}
	for attempt := 1; attempt <= 3; attempt++ {
		allowed, _ := first.allowAuthAbuseRequest(httptest.NewRequest(http.MethodPost, "/server/auth/password/forgot", nil), "password_reset", 3, time.Hour)
		if !allowed {
			t.Fatalf("password-reset request %d was blocked early", attempt)
		}
	}
	if allowed, _ := second.allowAuthAbuseRequest(httptest.NewRequest(http.MethodPost, "/server/auth/password/forgot", nil), "password_reset", 3, time.Hour); allowed {
		t.Fatal("password-reset limit was not shared across instances")
	}
	for attempt := 1; attempt <= 5; attempt++ {
		allowed, _ := first.allowAuthAbuseRequest(httptest.NewRequest(http.MethodPost, "/server/auth/register", nil), "registration", 5, time.Hour)
		if !allowed {
			t.Fatalf("registration request %d was blocked early", attempt)
		}
	}
	if allowed, _ := second.allowAuthAbuseRequest(httptest.NewRequest(http.MethodPost, "/server/auth/register", nil), "registration", 5, time.Hour); allowed {
		t.Fatal("registration limit was not shared across instances")
	}
}

func TestRateLimitMiddlewareCountsFailedBearerCredentialsPerIP(t *testing.T) {
	server := &Server{
		requestLimiter: newRequestRateLimiter(),
		loginLimiter:   newLoginRateLimiterWithPolicy(config.IPBlockConfig{}, config.AuthFailuresRateLimitConfig{Requests: 2, Window: time.Minute}),
	}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	server.loginLimiter.now = func() time.Time { return now }
	for attempt := 1; attempt <= 2; attempt++ {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
		request.RemoteAddr = "192.0.2.30:8080"
		request.Header.Set("Authorization", "Bearer invalid-token")
		response := httptest.NewRecorder()
		called := false
		server.RateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusUnauthorized)
		})).ServeHTTP(response, request)
		if attempt == 1 && (!called || response.Code != http.StatusUnauthorized) {
			t.Fatalf("first invalid credential handler called=%v status=%d", called, response.Code)
		}
		if attempt == 2 && (called || response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "") {
			t.Fatalf("threshold invalid credential handler called=%v status=%d retry=%q", called, response.Code, response.Header().Get("Retry-After"))
		}
	}
}

func TestRegistrationAPILimitReturnsCanonicalRateLimit(t *testing.T) {
	server := newRouterIntegrationServer(t)
	body := `{"username":"rate-limited-user","email":"rate-limited@example.test","password":"correct-horse-battery"}`
	for attempt := 1; attempt <= 5; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.RemoteAddr = "192.0.2.101:8080"
		response := httptest.NewRecorder()
		server.handleUserRegisterAPI(response, request)
		if response.Code == http.StatusTooManyRequests {
			t.Fatalf("registration attempt %d was rate limited early", attempt)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.RemoteAddr = "192.0.2.101:8080"
	response := httptest.NewRecorder()
	server.handleUserRegisterAPI(response, request)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("registration limit response = %d Retry-After=%q", response.Code, response.Header().Get("Retry-After"))
	}
	var envelope map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode registration rate-limit response: %v", err)
	}
	if envelope["error"] != "RATE_LIMITED" {
		t.Fatalf("registration rate-limit error = %#v", envelope["error"])
	}
}

func TestPasswordResetLimitReturnsCanonicalResponseWithoutEmailHint(t *testing.T) {
	server := newRouterIntegrationServer(t)
	body := `{"email":"private-address@example.test"}`
	for attempt := 1; attempt <= 3; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/forgot", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.RemoteAddr = "192.0.2.102:8080"
		response := httptest.NewRecorder()
		server.handleAuthPasswordForgotAPI(response, request)
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("password-reset request %d status = %d, want disabled email response", attempt, response.Code)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/forgot", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.RemoteAddr = "192.0.2.102:8080"
	response := httptest.NewRecorder()
	server.handleAuthPasswordForgotAPI(response, request)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("password-reset limit response = %d Retry-After=%q", response.Code, response.Header().Get("Retry-After"))
	}
	var envelope map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode password-reset rate-limit response: %v", err)
	}
	if envelope["error"] != "RATE_LIMITED" || strings.Contains(response.Body.String(), "private-address@example.test") {
		t.Fatalf("password-reset rate-limit response exposed an unexpected value: %s", response.Body.String())
	}
}

func TestRateLimitMiddlewareAppliesFailedAuthIPLockoutToValidBearer(t *testing.T) {
	server := &Server{
		requestLimiter: newRequestRateLimiter(),
		loginLimiter:   newLoginRateLimiterWithPolicy(config.IPBlockConfig{}, config.AuthFailuresRateLimitConfig{Requests: 1, Window: time.Minute}),
	}
	server.requestLimiter.now = func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) }
	server.loginLimiter.failure("192.0.2.11")
	request := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	request.RemoteAddr = "192.0.2.11:8080"
	request.Header.Set("Authorization", "Bearer valid-token")
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, &users.User{ID: 1}))
	called := false
	response := httptest.NewRecorder()
	server.RateLimitMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(response, request)
	if called || response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("handler called=%v status=%d retry=%q", called, response.Code, response.Header().Get("Retry-After"))
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["error"] != "RATE_LIMITED" {
		t.Fatalf("unexpected lockout error: %#v", body)
	}
}

func TestRateLimitMiddlewareSkipsTrustedAllowlistedRequests(t *testing.T) {
	server := &Server{
		requestLimiter: newRequestRateLimiter(),
		loginLimiter:   newLoginRateLimiterWithPolicy(config.IPBlockConfig{}, config.AuthFailuresRateLimitConfig{Requests: 1, Window: time.Minute}),
	}
	server.requestLimiter.now = func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) }
	globalKey := rateLimitHMAC(server.requestLimiter.key, "request|ip:192.0.2.12|global")
	server.requestLimiter.clients[globalKey] = requestRateWindow{count: 240, windowStart: server.requestLimiter.now(), duration: time.Minute}
	server.loginLimiter.failure("192.0.2.12")
	request := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	request.RemoteAddr = "192.0.2.12:8080"
	request = request.WithContext(context.WithValue(request.Context(), allowlistContextKey{}, true))
	called := false
	response := httptest.NewRecorder()
	server.RateLimitMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(response, request)
	if !called || response.Code != http.StatusOK {
		t.Fatalf("allowlisted handler called=%v status=%d", called, response.Code)
	}
}

func TestRequestRateClassUsesHealthReadAndWriteBudgets(t *testing.T) {
	cases := []struct {
		method string
		path   string
		header string
		class  string
		limit  int
	}{
		{method: http.MethodGet, path: "/server/healthz", class: "health", limit: 120},
		{method: http.MethodHead, path: "/api/v1/projects", class: "read", limit: 120},
		{method: http.MethodPost, path: "/api/v1/projects", class: "write", limit: 10},
		{method: http.MethodPost, path: "/api/v1/server/admin/security/tokens", class: "strict", limit: 10},
		{method: http.MethodPost, path: "/api/v1/artifacts", header: "multipart/form-data; boundary=test", class: "file_upload", limit: 10},
	}
	for _, tc := range cases {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			request := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.header != "" {
				request.Header.Set("Content-Type", tc.header)
			}
			class, limit := requestRateClass(request)
			if class != tc.class || limit != tc.limit {
				t.Fatalf("class/limit = %q/%d, want %q/%d", class, limit, tc.class, tc.limit)
			}
		})
	}
}

func TestRequestRateLimiterBoundsClientStateAndKeepsKnownClientsAvailable(t *testing.T) {
	limiter := newRequestRateLimiter()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }
	for index := 0; index < requestRateMaxIDs; index++ {
		limiter.clients[rateLimitHMAC(limiter.key, "request|ip:"+strconv.Itoa(index)+"|read")] = requestRateWindow{count: 1, windowStart: now, duration: time.Minute}
	}
	if allowed, _ := limiter.allow("ip:0", "read", 2, time.Minute); !allowed {
		t.Fatal("known client was rejected when the state map reached its cap")
	}
	if allowed, _ := limiter.allow("new-client", "read", 1, time.Minute); allowed {
		t.Fatal("new client was admitted after the state map reached its cap")
	}
	if len(limiter.clients) != requestRateMaxIDs {
		t.Fatalf("client state grew to %d entries; limit is %d", len(limiter.clients), requestRateMaxIDs)
	}
}
