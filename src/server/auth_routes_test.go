package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserRegistrationRouteRequiresEnabledOpenMode(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service := users.NewService(db)
	manager, err := users.NewAuthManager("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	body := `{"username":"new-user","email":"new-user@example.test","password":"correct-horse-battery"}`

	for _, tc := range []struct {
		name string
		cfg  config.ServerSettings
		want int
	}{
		{name: "disabled", cfg: config.ServerSettings{RegistrationMode: "open"}, want: http.StatusNotFound},
		{name: "private", cfg: config.ServerSettings{UsersEnabled: true, RegistrationMode: "private"}, want: http.StatusNotFound},
		{name: "enabled open", cfg: config.ServerSettings{UsersEnabled: true, RegistrationMode: "open"}, want: http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &Server{config: &config.Config{Server: tc.cfg}, router: http.NewServeMux(), userHandler: users.NewHandler(service, manager)}
			srv.registerUserAuthRoute("/api/v1")
			registered := false
			for _, route := range srv.routeRegistry.Routes() {
				if route.Method == http.MethodPost && route.Path == "/api/v1/server/auth/register" {
					registered = true
					if route.Kind != string(RouteClassAPI) || route.Auth != "none" || !route.Listed || route.MountedWhen != "auth.register.open" {
						t.Errorf("registration route metadata = %+v", route)
					}
				}
			}
			if !registered {
				t.Fatal("registration route is absent from RouteRegistry")
			}
			mounted := false
			for _, route := range srv.routeRegistry.MountedRoutes() {
				mounted = mounted || route.Method == http.MethodPost && route.Path == "/api/v1/server/auth/register"
			}
			wantMounted := tc.cfg.UsersEnabled && tc.cfg.RegistrationMode == "open"
			if mounted != wantMounted {
				t.Errorf("registration route mounted = %t, want %t", mounted, wantMounted)
			}
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(body))
			srv.router.ServeHTTP(recorder, request)
			if recorder.Code != tc.want {
				t.Fatalf("registration status = %d, want %d: %s", recorder.Code, tc.want, recorder.Body.String())
			}
			if tc.want == http.StatusCreated && !strings.Contains(recorder.Body.String(), `"is_admin":false`) {
				t.Fatalf("registration response grants administrator access: %s", recorder.Body.String())
			}
		})
	}
}

func TestUserRegistrationAPIErrorUsesRequestedLanguage(t *testing.T) {
	server := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(`{"username":"x","email":"invalid","password":"short"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	server.handleUserRegisterAPI(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), i18n.T("fr", "errors.user_details_invalid")) {
		t.Fatalf("localized registration validation error = %d %s", response.Code, response.Body.String())
	}
}

func TestSharedLoginIssuesIsolatedAdministratorAndUserSessions(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	userService := users.NewService(db)
	adminTokenStore := admin.NewSetupTokenStore(serverTempDir(t))
	setupToken, _, err := adminTokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	adminService := admin.NewService(db, userService, adminTokenStore)
	primaryAdmin, err := adminService.CreatePrimary(ctx, setupToken, admin.CreateRequest{Username: "login-admin", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := userService.Register(ctx, &users.CreateUserRequest{Username: "login-user", Email: "login@example.test", Password: "correct-horse-battery"}); err != nil {
		t.Fatal(err)
	}
	secret := "0123456789abcdef0123456789abcdef"
	userSessions, err := users.NewAuthManager(secret)
	if err != nil {
		t.Fatal(err)
	}
	adminSessions, err := admin.NewSessionManager(secret)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		config:          &config.Config{Server: config.ServerSettings{UsersEnabled: true}},
		userService:     userService,
		adminService:    adminService,
		authManager:     userSessions,
		adminSessions:   adminSessions,
		adminMiddleware: admin.NewMiddleware(adminService, adminSessions),
		loginLimiter:    newLoginRateLimiter(),
		auditService:    audit.NewService(audit.NewSQLRepositoryWithDatabase(db), nil),
	}
	failedLoginIP := "198.51.100.40"
	for range loginAttemptLimit - 1 {
		if server.loginLimiter.failure(failedLoginIP) {
			t.Fatal("client was blocked before the fifth failed login")
		}
	}
	invalidLogin := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader("{"))
	invalidLogin.Header.Set("Content-Type", "application/json")
	invalidLogin.Header.Set("Accept-Language", "fr")
	invalidLoginRecorder := httptest.NewRecorder()
	server.handleLoginAPI(invalidLoginRecorder, invalidLogin)
	if invalidLoginRecorder.Code != http.StatusBadRequest || !strings.Contains(invalidLoginRecorder.Body.String(), i18n.T("fr", "errors.request_body_invalid")) {
		t.Fatalf("localized login validation error = %d %s", invalidLoginRecorder.Code, invalidLoginRecorder.Body.String())
	}
	for _, tc := range []struct {
		name       string
		username   string
		remoteAddr string
		wantPrefix string
		wantType   string
	}{
		{name: "administrator", username: "login-admin", remoteAddr: failedLoginIP + ":1234", wantPrefix: "adm_", wantType: "admin"},
		{name: "regular user", username: "login-user", remoteAddr: "198.51.100.41:1234", wantPrefix: "usr_", wantType: "user"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(users.LoginRequest{Username: tc.username, Password: "correct-horse-battery"})
			request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(string(body)))
			request.RemoteAddr = tc.remoteAddr
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("User-Agent", "tachyonci-auth-route-test")
			recorder := httptest.NewRecorder()
			server.handleLoginAPI(recorder, request)
			if recorder.Code != http.StatusOK {
				t.Fatalf("login status = %d body = %s", recorder.Code, recorder.Body.String())
			}
			if tc.wantType == "admin" && !server.loginLimiter.failure(failedLoginIP) {
				t.Error("successful login cleared the address-level failure count")
			}
			if cookies := recorder.Result().Cookies(); len(cookies) != 0 {
				t.Fatalf("API login set browser cookies: %+v", cookies)
			}
			var response struct {
				Data map[string]any `json:"data"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			gotToken, _ := response.Data["token"].(string)
			if response.Data["type"] != tc.wantType || !strings.HasPrefix(gotToken, tc.wantPrefix) {
				t.Fatalf("login payload = %+v; want type %q and token prefix %q", response.Data, tc.wantType, tc.wantPrefix)
			}
			if tc.wantType == "admin" {
				if _, err := adminService.AuthenticateAPIToken(ctx, gotToken); err != nil {
					t.Fatalf("issued administrator API token is invalid: %v", err)
				}
			} else if _, _, err := userService.ResolveAPIToken(ctx, gotToken); err != nil {
				t.Fatalf("issued user API token is invalid: %v", err)
			}
		})
	}
	for action, actorType := range map[string]string{"admin.login": "admin", "user.login": "user"} {
		events, err := server.auditService.Query(ctx, &audit.AuditFilter{Action: action, Limit: 10})
		if err != nil {
			t.Fatalf("query %s audit events: %v", action, err)
		}
		if len(events) != 1 || events[0].IPAddress == "" || events[0].UserAgent == "" || events[0].ActorID == "" || events[0].ActorType != actorType {
			t.Errorf("%s audit events = %+v; want one event with actor and request metadata", action, events)
		}
	}
	adminJWT, err := adminSessions.Generate(primaryAdmin)
	if err != nil {
		t.Fatal(err)
	}
	regularUser, err := userService.Login(ctx, &users.LoginRequest{Username: "login-user", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	userJWT, err := userSessions.GenerateToken(regularUser)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cookie string
		token  string
		action string
	}{
		{cookie: admin.AdminCookieName, token: adminJWT, action: "admin.logout"},
		{cookie: users.AuthCookieName, token: userJWT, action: "user.logout"},
	} {
		request := httptest.NewRequest(http.MethodPost, "/server/auth/logout", nil)
		request.AddCookie(&http.Cookie{Name: tc.cookie, Value: tc.token})
		server.auditLogout(request)
		events, err := server.auditService.Query(ctx, &audit.AuditFilter{Action: tc.action, Limit: 1})
		if err != nil || len(events) != 1 || !strings.Contains(events[0].Details, "session_duration=") {
			t.Errorf("%s audit events = %+v, error = %v", tc.action, events, err)
		}
	}
	apiHandler := server.adminMiddleware.RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for _, tc := range []struct {
		name   string
		token  string
		cookie bool
		want   int
	}{
		{name: "admin API token", token: primaryAdmin.SetupAPIToken, want: http.StatusNoContent},
		{name: "administrator web session", token: adminJWT, want: http.StatusUnauthorized},
		{name: "regular-user session", token: userJWT, want: http.StatusUnauthorized},
		{name: "web cookie is not an API token", token: primaryAdmin.SetupAPIToken, cookie: true, want: http.StatusUnauthorized},
	} {
		t.Run("admin API credentials/"+tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/settings", nil)
			if tc.cookie {
				request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: tc.token})
			} else {
				request.Header.Set("Authorization", "Bearer "+tc.token)
			}
			recorder := httptest.NewRecorder()
			apiHandler.ServeHTTP(recorder, request)
			if recorder.Code != tc.want {
				t.Fatalf("API admin status = %d, want %d", recorder.Code, tc.want)
			}
		})
	}
	for attempt := 1; attempt <= loginAttemptLimit; attempt++ {
		body, _ := json.Marshal(users.LoginRequest{Username: "unknown-user", Password: "incorrect-password"})
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(string(body)))
		request.RemoteAddr = "198.51.100.44:1234"
		request.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		server.handleLoginAPI(recorder, request)
		wantStatus := http.StatusUnauthorized
		if attempt == loginAttemptLimit {
			wantStatus = http.StatusTooManyRequests
		}
		if recorder.Code != wantStatus {
			t.Fatalf("failed login %d status = %d, want %d", attempt, recorder.Code, wantStatus)
		}
	}
	failedEvents, err := server.auditService.Query(ctx, &audit.AuditFilter{Action: "user.login_failed", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(failedEvents) != loginAttemptLimit {
		t.Fatalf("user login failure events = %d, want %d", len(failedEvents), loginAttemptLimit)
	}
	for _, event := range failedEvents {
		if event.Username != "" || event.UserID != 0 {
			t.Errorf("failed user login event contains user identity: %+v", event)
		}
	}
	limitedEvents, err := server.auditService.Query(ctx, &audit.AuditFilter{Action: "security.rate_limit_exceeded", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(limitedEvents) != 1 {
		t.Errorf("rate-limit audit events = %d, want 1", len(limitedEvents))
	}
}

func TestAPILogoutRevokesAdministratorAndUserTokens(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	operator, err := srv.adminService.CreatePrimary(ctx, srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "api-logout-admin", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create API logout administrator: %v", err)
	}
	if err := srv.adminService.CompleteSetup(ctx); err != nil {
		t.Fatalf("complete API logout administrator setup: %v", err)
	}
	adminToken, err := srv.adminService.CreateLoginAPIToken(ctx, operator.ID)
	if err != nil {
		t.Fatalf("create administrator API token: %v", err)
	}
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "api-logout-user", Email: "api-logout@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create API logout user: %v", err)
	}
	userToken, err := srv.userService.CreateLoginAPIToken(ctx, user.ID)
	if err != nil {
		t.Fatalf("create user API token: %v", err)
	}
	for _, token := range []string{adminToken.Token, userToken.Token} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/logout", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		srv.handleAPILogout(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"logged_out":true`) {
			t.Fatalf("API logout for token type %q = %d %s", token[:4], response.Code, response.Body.String())
		}
		response = httptest.NewRecorder()
		srv.handleAPILogout(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("replayed API logout token = %d %s, want 401", response.Code, response.Body.String())
		}
	}
	for _, tc := range []struct {
		method        string
		authorization string
		want          int
	}{
		{method: http.MethodGet, want: http.StatusMethodNotAllowed},
		{method: http.MethodPost, want: http.StatusUnauthorized},
		{method: http.MethodPost, authorization: "Bearer invalid-token", want: http.StatusUnauthorized},
	} {
		request := httptest.NewRequest(tc.method, "/api/v1/server/auth/logout", nil)
		if tc.authorization != "" {
			request.Header.Set("Authorization", tc.authorization)
		}
		response := httptest.NewRecorder()
		srv.handleAPILogout(response, request)
		if response.Code != tc.want {
			t.Errorf("API logout %s %q = %d, want %d", tc.method, tc.authorization, response.Code, tc.want)
		}
	}
}
