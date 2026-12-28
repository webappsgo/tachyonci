package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/ipallowlist"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestAuthCheckRequiresBearerHeader(t *testing.T) {
	server := &Server{config: &config.Config{}, loginLimiter: newLoginRateLimiter()}
	for i, tc := range []struct {
		name      string
		url       string
		auth      string
		challenge string
	}{
		{name: "missing", url: "/api/v1/server/auth/check", challenge: `Bearer realm="tachyonci"`},
		{name: "query parameter is not a credential", url: "/api/v1/server/auth/check?token=secret", challenge: `Bearer realm="tachyonci"`},
		{name: "malformed scheme", url: "/api/v1/server/auth/check", auth: "Basic secret", challenge: `Bearer realm="tachyonci"`},
		{name: "invalid bearer", url: "/api/v1/server/auth/check", auth: "Bearer invalid", challenge: `Bearer realm="tachyonci", error="invalid_token"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, tc.url, nil)
			request.RemoteAddr = []string{"192.0.2.11:1234", "192.0.2.12:1234", "192.0.2.13:1234", "192.0.2.14:1234"}[i]
			request.Header.Set("Authorization", tc.auth)
			recorder := httptest.NewRecorder()
			server.handleAuthCheck(recorder, request)
			if recorder.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d: %s", recorder.Code, http.StatusUnauthorized, recorder.Body.String())
			}
			if strings.Contains(recorder.Body.String(), "secret") {
				t.Fatalf("response echoed credential: %s", recorder.Body.String())
			}
			if got := recorder.Header().Get("WWW-Authenticate"); got != tc.challenge {
				t.Fatalf("WWW-Authenticate = %q, want %q", got, tc.challenge)
			}
		})
	}
}

func TestAuthCheckRejectsNonGet(t *testing.T) {
	server := &Server{}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/check", nil)
	recorder := httptest.NewRecorder()
	server.handleAuthCheck(recorder, request)
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusMethodNotAllowed)
	}
	if got := recorder.Header().Get("Allow"); got != http.MethodGet {
		t.Fatalf("Allow = %q, want GET", got)
	}
}

func TestAllowlistedAddressBypassesRateLimitButStillRequiresAuthentication(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	allowlist, err := ipallowlist.New(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := allowlist.Add(ctx, ipallowlist.Entry{CIDR: "192.0.2.11/32", AddedBy: "operator"}); err != nil {
		t.Fatal(err)
	}
	var middlewareMarkedRequest bool
	middleware := (&Server{ipAllowlist: allowlist}).AllowlistMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		middlewareMarkedRequest = IsAllowlisted(r.Context())
	}))
	trustedRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	trustedRequest.RemoteAddr = "192.0.2.11:1234"
	middleware.ServeHTTP(httptest.NewRecorder(), trustedRequest)
	if !middlewareMarkedRequest {
		t.Fatal("allowlist middleware did not mark a trusted request")
	}
	limiter := newLoginRateLimiter()
	for range loginAttemptLimit {
		limiter.failure("192.0.2.11")
	}
	server := &Server{config: &config.Config{}, loginLimiter: limiter, ipAllowlist: allowlist}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	request.RemoteAddr = "192.0.2.11:1234"
	request.Header.Set("Authorization", "Bearer invalid")
	recorder := httptest.NewRecorder()
	server.handleAuthCheck(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("allowlisted request status = %d, want authentication failure %d", recorder.Code, http.StatusUnauthorized)
	}
}

func TestAuthCheckAcceptsUserSessionBearer(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service := users.NewService(db)
	user, err := service.Register(ctx, &users.CreateUserRequest{Username: "authcheck-user", Email: "authcheck@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := users.NewAuthManager("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	token, err := manager.GenerateToken(user)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		config:         &config.Config{Server: config.ServerSettings{UsersEnabled: true}},
		userService:    service,
		authManager:    manager,
		userMiddleware: users.NewMiddleware(manager, service),
		loginLimiter:   newLoginRateLimiter(),
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	request.RemoteAddr = "192.0.2.12:1234"
	request.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	server.handleAuthCheck(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", recorder.Code, http.StatusOK, recorder.Body.String())
	}
	var response struct {
		Data struct {
			Kind string `json:"kind"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Data.Kind != "user" {
		t.Fatalf("kind = %q, want user", response.Data.Kind)
	}
	if strings.Contains(recorder.Body.String(), token) {
		t.Fatal("response echoed bearer token")
	}
}

func TestAuthCheckAcceptsAdministratorBearer(t *testing.T) {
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
	account, err := adminService.CreatePrimary(ctx, setupToken, admin.CreateRequest{Username: "authcheck-admin", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{config: &config.Config{}, adminService: adminService, loginLimiter: newLoginRateLimiter()}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	request.RemoteAddr = "192.0.2.13:1234"
	request.Header.Set("Authorization", "Bearer "+account.SetupAPIToken)
	recorder := httptest.NewRecorder()
	server.handleAuthCheck(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", recorder.Code, http.StatusOK, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `"kind":"operator"`) {
		t.Fatalf("response did not identify operator token: %s", recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), account.SetupAPIToken) {
		t.Fatal("response echoed bearer token")
	}
}
