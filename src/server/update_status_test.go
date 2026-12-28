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
)

func TestUpdateStatusPersistsForAdminPages(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	srv := &Server{db: db, csrfManager: NewCSRFManager(), config: &config.Config{Server: config.ServerSettings{ApplicationName: "TachyonCI", AdminPath: "administration", APIVersion: "v1", Mode: "production"}}}
	want := UpdateStatus{
		CurrentVersion: "1.2.3", AvailableVersion: "1.3.0", Channel: "stable",
		PublishedAt: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC), State: "available",
	}
	if err := srv.StoreUpdateStatus(ctx, want); err != nil {
		t.Fatalf("StoreUpdateStatus() error = %v", err)
	}
	got, found, err := srv.loadUpdateStatus(ctx)
	if err != nil || !found || got != want {
		t.Fatalf("loadUpdateStatus() = (%+v, %t, %v), want (%+v, true, nil)", got, found, err, want)
	}
	request := httptest.NewRequest("GET", "/server/administration", nil)
	request = request.WithContext(admin.WithContext(ctx, &admin.Account{ID: 1, Username: "operator"}))
	var page PageData
	srv.populatePageData(&page, request)
	if page.UpdateNoticeVersion != want.AvailableVersion {
		t.Fatalf("admin update notice = %q, want %q", page.UpdateNoticeVersion, want.AvailableVersion)
	}
}

func TestUpdateStatusCreatesOneAdminNotificationPerVersion(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	srv := &Server{db: db, config: &config.Config{Server: config.ServerSettings{AdminPath: "administration"}}}
	if _, err := db.Exec(ctx, "INSERT INTO admins (username, password, email, role, enabled) VALUES (?, ?, ?, ?, ?)", "update-admin", "hash", "admin@example.test", "admin", true); err != nil {
		t.Fatalf("create administrator: %v", err)
	}
	status := UpdateStatus{CurrentVersion: "1.2.3", AvailableVersion: "1.3.0", Channel: "stable", State: "available"}
	for range 2 {
		if err := srv.StoreUpdateStatus(ctx, status); err != nil {
			t.Fatalf("StoreUpdateStatus() error = %v", err)
		}
	}
	var count int
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM admin_notifications WHERE type = ?", "update_available").Scan(&count); err != nil {
		t.Fatalf("count update notifications: %v", err)
	}
	if count != 1 {
		t.Fatalf("update notifications for first version = %d, want 1", count)
	}
	status.AvailableVersion = "1.4.0"
	if err := srv.StoreUpdateStatus(ctx, status); err != nil {
		t.Fatalf("StoreUpdateStatus(new version) error = %v", err)
	}
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM admin_notifications WHERE type = ?", "update_available").Scan(&count); err != nil {
		t.Fatalf("count update notifications after new version: %v", err)
	}
	if count != 2 {
		t.Fatalf("update notifications after new version = %d, want 2", count)
	}
}

func TestAdminUpdateSettingsAPIValidatesAndPersistsPartialChanges(t *testing.T) {
	t.Setenv("CONFIG_DIR", serverTempDir(t))
	srv := &Server{config: &config.Config{Server: config.ServerSettings{
		AdminPath: "administration", APIVersion: "v1",
		Update: config.UpdateConfig{Branch: "stable", DeferDays: 2},
	}}}
	actor := &admin.Account{ID: 7, Username: "operator", Role: "admin"}
	request := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/updates", strings.NewReader(body))
		r = r.WithContext(admin.WithContext(r.Context(), actor))
		w := httptest.NewRecorder()
		srv.handleAdminUpdatesAPI(w, r)
		return w
	}
	updated := request(`{"update":{"branch":"beta","auto_install":true,"defer_days":12,"cli_min_version":"20261202120000-beta"}}`)
	if updated.Code != http.StatusOK || srv.config.Server.Update.Branch != "beta" || !srv.config.Server.Update.AutoInstall || srv.config.Server.Update.DeferDays != 12 || srv.config.Server.Update.CLIMinVersion != "20261202120000-beta" {
		t.Fatalf("PATCH update settings = %d %s; config=%+v", updated.Code, updated.Body.String(), srv.config.Server.Update)
	}
	if got := request(`{"update":{"unknown":true}}`).Code; got != http.StatusBadRequest {
		t.Fatalf("PATCH unknown setting status = %d, want 400", got)
	}
	if got := request(`{"branch":"beta"}`).Code; got != http.StatusBadRequest {
		t.Fatalf("PATCH flat update setting status = %d, want 400", got)
	}
	if got := request(`{"update":{"defer_days":366}}`).Code; got != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH invalid defer window status = %d, want 422", got)
	}
	if got := request(`{"update":{"cli_min_version":"1.2.3"}}`).Code; got != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH invalid channel minimum version status = %d, want 422", got)
	}
	if got := request(`{"update":{"branch":"daily"}}`).Code; got != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH legacy update channel status = %d, want 422", got)
	}
	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/updates", nil)
	get = get.WithContext(admin.WithContext(get.Context(), actor))
	response := httptest.NewRecorder()
	srv.handleAdminUpdatesAPI(response, get)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"current"`) || !strings.Contains(response.Body.String(), `"channel":"beta"`) || !strings.Contains(response.Body.String(), `"update_pending":false`) || !strings.Contains(response.Body.String(), `"settings":{"update":{"agent_min_version":""`) {
		t.Fatalf("GET update settings = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminUpdateAPIRoutesAreRegistered(t *testing.T) {
	srv := &Server{
		config: &config.Config{Server: config.ServerSettings{AdminPath: "administration", APIVersion: "v1"}},
		router: newRouteMux(),
	}
	srv.registerAdminUpdateRoutes("/api/v1")
	srv.registerAdminUpdatePageRoutes("/server/administration")
	patterns := registeredPatterns(srv.router)
	want := []string{
		"GET /api/v1/server/administration/updates",
		"PATCH /api/v1/server/administration/updates",
		"POST /api/v1/server/administration/updates/check",
		"POST /api/v1/server/administration/updates/apply",
		"POST /api/v1/server/administration/updates/dismiss",
		"POST /api/v1/server/administration/restart",
		"POST /server/administration/updates/check",
		"POST /server/administration/updates/apply",
		"POST /server/administration/updates/dismiss",
		"POST /server/administration/restart",
	}
	for _, expected := range want {
		found := false
		for _, pattern := range patterns {
			if pattern == expected {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("update API route %q was not registered; routes=%v", expected, patterns)
		}
	}
	registryRoutes := make(map[string]Route)
	for _, route := range srv.routeRegistry.MountedRoutes() {
		registryRoutes[route.Method+" "+route.Path] = route
	}
	for _, expected := range want {
		route, found := registryRoutes[expected]
		if !found {
			t.Errorf("update route %q missing from RouteRegistry", expected)
			continue
		}
		wantKind := string(RouteClassAPI)
		if strings.HasPrefix(expected, "POST /server/") {
			wantKind = string(RouteClassPage)
		}
		if route.Kind != wantKind || route.Auth != "operator" || route.Listed || route.OperationID == "" {
			t.Errorf("update route %q metadata = (kind=%q, auth=%q, listed=%t, operationID=%q)", expected, route.Kind, route.Auth, route.Listed, route.OperationID)
		}
	}
}

func TestAdminRestartAPIRequiresConfirmationAndQueuesLifecycleRestart(t *testing.T) {
	restart := make(chan struct{}, 1)
	srv := &Server{
		config:               &config.Config{Server: config.ServerSettings{AdminPath: "administration", APIVersion: "v1"}},
		updateRestartChannel: restart,
	}
	actor := &admin.Account{ID: 7, Username: "operator", Role: "admin"}
	request := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/restart", strings.NewReader(body))
		r = r.WithContext(admin.WithContext(r.Context(), actor))
		w := httptest.NewRecorder()
		srv.handleAdminUpdatesAPI(w, r)
		return w
	}
	if got := request(`{"confirm":"STOP"}`).Code; got != http.StatusUnprocessableEntity {
		t.Fatalf("POST restart with invalid confirmation = %d, want 422", got)
	}
	response := request(`{"confirm":"RESTART"}`)
	if response.Code != http.StatusAccepted {
		t.Fatalf("POST restart = %d %s, want 202", response.Code, response.Body.String())
	}
	select {
	case <-restart:
	default:
		t.Fatal("POST restart did not queue a lifecycle restart")
	}
}

func TestAdminUpdatePrivilegeErrorUsesRequestedLanguage(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{AdminPath: "administration", APIVersion: "v1"}}}
	actor := &admin.Account{ID: 7, Username: "operator", Role: "admin"}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/updates/apply?lang=fr", strings.NewReader(`{"confirm":"UPDATE"}`))
	request = request.WithContext(admin.WithContext(request.Context(), actor))
	response := httptest.NewRecorder()
	srv.handleAdminUpdatesAPI(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "Démarrez le serveur avec des privilèges élevés") {
		t.Fatalf("French update privilege error = %d %s", response.Code, response.Body.String())
	}
}
