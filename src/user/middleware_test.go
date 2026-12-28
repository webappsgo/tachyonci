package user

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthenticationMiddlewareJWTAPIAndAdminPaths(t *testing.T) {
	service, _ := newUserServiceTest(t)
	admin, err := service.Register(httptest.NewRequest(http.MethodGet, "/", nil).Context(), &CreateUserRequest{
		Username: "middleware-admin", Email: "middleware@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	manager, err := NewAuthManager("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	middleware := NewMiddleware(manager, service)
	var seenUser *User
	var seenClaims *Claims
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUser = GetUserFromContext(r.Context())
		seenClaims = GetClaimsFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})

	unauthorized := httptest.NewRecorder()
	middleware.RequireAuth(next).ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("RequireAuth(no token) status = %d", unauthorized.Code)
	}
	api := httptest.NewRequest(http.MethodGet, "/", nil)
	api.Header.Set("Authorization", "Bearer "+admin.APIToken)
	apiRec := httptest.NewRecorder()
	middleware.RequireAuth(next).ServeHTTP(apiRec, api)
	if apiRec.Code != http.StatusNoContent {
		t.Fatalf("RequireAuth(Bearer API token) status = %d", apiRec.Code)
	}
	if seenUser == nil || seenUser.ID != admin.ID || seenClaims != nil {
		t.Fatalf("Bearer API token context = user %+v, claims %+v", seenUser, seenClaims)
	}
	legacyHeader := httptest.NewRequest(http.MethodGet, "/", nil)
	legacyHeader.Header.Set("X-API-Token", admin.APIToken)
	legacyRec := httptest.NewRecorder()
	middleware.RequireAuth(next).ServeHTTP(legacyRec, legacyHeader)
	if legacyRec.Code != http.StatusUnauthorized {
		t.Fatalf("RequireAuth(X-API-Token) status = %d, want unauthorized", legacyRec.Code)
	}
	ctx := httptest.NewRequest(http.MethodGet, "/", nil).Context()
	if err := service.MakeAdmin(ctx, admin.ID); err != nil {
		t.Fatalf("MakeAdmin() error = %v", err)
	}
	admin, err = service.GetByID(ctx, admin.ID)
	if err != nil {
		t.Fatalf("GetByID(admin) error = %v", err)
	}
	token, err := manager.GenerateToken(admin)
	if err != nil {
		t.Fatal(err)
	}
	jwtRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	jwtRequest.Header.Set("Authorization", "Bearer "+token)
	adminRec := httptest.NewRecorder()
	middleware.RequireAdmin(next).ServeHTTP(adminRec, jwtRequest)
	if adminRec.Code != http.StatusNoContent {
		t.Fatalf("RequireAdmin(admin JWT) status = %d", adminRec.Code)
	}
	if seenUser == nil || seenUser.ID != admin.ID || seenClaims == nil || seenClaims.UserID != admin.ID {
		t.Fatalf("JWT request context = user %+v, claims %+v", seenUser, seenClaims)
	}
	cookieRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	cookieRequest.AddCookie(&http.Cookie{Name: AuthCookieName, Value: token})
	cookieRec := httptest.NewRecorder()
	middleware.RequireAdmin(next).ServeHTTP(cookieRec, cookieRequest)
	if cookieRec.Code != http.StatusUnauthorized || cookieRec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("RequireAdmin(auth cookie) status = %d challenge %q, want bearer authentication", cookieRec.Code, cookieRec.Header().Get("WWW-Authenticate"))
	}
	invalidHeaderRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	invalidHeaderRequest.Header.Set("Authorization", "Bearer invalid-token")
	invalidHeaderRequest.AddCookie(&http.Cookie{Name: AuthCookieName, Value: token})
	invalidHeaderRec := httptest.NewRecorder()
	middleware.RequireAuth(next).ServeHTTP(invalidHeaderRec, invalidHeaderRequest)
	if invalidHeaderRec.Code != http.StatusUnauthorized {
		t.Fatalf("RequireAuth(invalid bearer with valid cookie) status = %d, want unauthorized", invalidHeaderRec.Code)
	}

	optional := httptest.NewRecorder()
	middleware.OptionalAuth(next).ServeHTTP(optional, httptest.NewRequest(http.MethodGet, "/", nil))
	if optional.Code != http.StatusNoContent {
		t.Fatalf("OptionalAuth(anonymous) status = %d", optional.Code)
	}
	if seenUser != nil {
		t.Fatalf("OptionalAuth(anonymous) attached user %+v", seenUser)
	}
}

func TestProjectRoutePermissionsUseRoleCatalogue(t *testing.T) {
	service, _ := newUserServiceTest(t)
	account, err := service.Register(context.Background(), &CreateUserRequest{
		Username: "role-reader", Email: "role-reader@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	manager, err := NewAuthManager("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	token, err := manager.GenerateToken(account)
	if err != nil {
		t.Fatal(err)
	}
	middleware := NewMiddleware(manager, service)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for _, test := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/api/v1/projects", http.StatusNoContent},
		{http.MethodPost, "/api/v1/projects", http.StatusForbidden},
		{http.MethodDelete, "/api/v1/projects/7", http.StatusForbidden},
		{http.MethodGet, "/api/v1/infrastructure/connections", http.StatusNoContent},
		{http.MethodPost, "/api/v1/infrastructure/connections", http.StatusForbidden},
		{http.MethodGet, "/api/v1/security/reports", http.StatusNoContent},
		{http.MethodPost, "/api/v1/notifications", http.StatusForbidden},
		{http.MethodDelete, "/api/v1/credentials/user/7", http.StatusForbidden},
		{http.MethodPatch, "/api/v1/users/settings", http.StatusNoContent},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		middleware.RequireAuth(next).ServeHTTP(response, request)
		if response.Code != test.want {
			t.Errorf("%s %s status = %d, want %d", test.method, test.path, response.Code, test.want)
		}
	}
	if _, err := service.repo.CreateRole(context.Background(), RoleRequest{Name: "writer-only", Permissions: []string{"write"}}); err != nil {
		t.Fatalf("create writer-only role: %v", err)
	}
	writer, err := service.Register(context.Background(), &CreateUserRequest{
		Username: "role-writer", Email: "role-writer@example.test", Password: "correct-horse-battery", Role: "writer-only",
	})
	if err != nil {
		t.Fatalf("register writer-only account: %v", err)
	}
	writerToken, err := manager.GenerateToken(writer)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/api/v1/projects", http.StatusForbidden},
		{http.MethodPost, "/api/v1/projects", http.StatusNoContent},
		{http.MethodDelete, "/api/v1/projects/7", http.StatusForbidden},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		request.Header.Set("Authorization", "Bearer "+writerToken)
		response := httptest.NewRecorder()
		middleware.RequireAuth(next).ServeHTTP(response, request)
		if response.Code != test.want {
			t.Errorf("writer-only %s %s status = %d, want %d", test.method, test.path, response.Code, test.want)
		}
	}
}

func TestProjectRoutePermissionMethodMapping(t *testing.T) {
	for _, test := range []struct{ method, path, permission string }{
		{http.MethodGet, "/api/v1/projects/7", "read"},
		{http.MethodPost, "/api/v1/projects/7/builds", "write"},
		{http.MethodPatch, "/api/v1/projects/7", "write"},
		{http.MethodDelete, "/api/v1/projects/7", "delete"},
		{http.MethodGet, "/api/v1/infrastructure/connections", "read"},
		{http.MethodPost, "/api/v1/infrastructure/connections", "write"},
		{http.MethodDelete, "/api/v1/infrastructure/connections/3", "delete"},
		{http.MethodGet, "/api/v1/security/reports/3", "read"},
		{http.MethodPost, "/api/v1/notifications/3/test", "write"},
		{http.MethodDelete, "/api/v1/credentials/project/3/token", "delete"},
		{http.MethodGet, "/api/v1/audit/events", "read"},
		{http.MethodPut, "/api/v1/budgets", "write"},
		{http.MethodGet, "/api/v1/users/settings", ""},
	} {
		if got := projectRoutePermission(test.path, test.method); got != test.permission {
			t.Errorf("projectRoutePermission(%q, %q) = %q, want %q", test.path, test.method, got, test.permission)
		}
	}
}

func TestAuthenticationMiddlewareResolvesAndEnforcesUserTokenScope(t *testing.T) {
	service, db := newUserServiceTest(t)
	user, err := service.Register(context.Background(), &CreateUserRequest{Username: "scoped-token", Email: "scoped@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := service.CreateAPIToken(context.Background(), user.ID, CreateAPITokenRequest{Name: "read-only", Scope: "read"})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewAuthManager("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	middleware := NewMiddleware(manager, service)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if scope, _ := r.Context().Value(APITokenScopeContextKey).(string); scope != "read" {
			t.Errorf("token scope context = %q", scope)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	get := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	get.Header.Set("Authorization", "Bearer "+token.Token)
	got := httptest.NewRecorder()
	middleware.RequireAuth(next).ServeHTTP(got, get)
	if got.Code != http.StatusNoContent {
		t.Fatalf("read token GET status = %d", got.Code)
	}
	post := httptest.NewRequest(http.MethodPost, "/api/v1/projects", nil)
	post.Header.Set("Authorization", "Bearer "+token.Token)
	blocked := httptest.NewRecorder()
	middleware.RequireAuth(next).ServeHTTP(blocked, post)
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("read token POST status = %d, want forbidden", blocked.Code)
	}
	if err := service.FlushAPITokenLastUsed(context.Background()); err != nil {
		t.Fatal(err)
	}
	var lastUsed int64
	if err := db.QueryRow(context.Background(), "SELECT last_used_at FROM tokens WHERE id = ?", token.ID).Scan(&lastUsed); err != nil || lastUsed == 0 {
		t.Fatalf("token last_used_at = %d, err = %v", lastUsed, err)
	}
}
