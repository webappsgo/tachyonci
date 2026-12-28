package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestPrimaryRecoveryUsesServerRenderedSetupFlow(t *testing.T) {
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
	primary, err := adminService.CreatePrimary(ctx, setupToken, admin.CreateRequest{Username: "primary-admin", Password: "old-primary-password"})
	if err != nil {
		t.Fatal(err)
	}
	recoveryToken, err := adminService.BeginPrimaryRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	adminSessions, err := admin.NewSessionManager("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:       &config.Config{Server: config.ServerSettings{AdminPath: "administration", APIVersion: "v1", Mode: "production", ApplicationName: "TachyonCI"}},
		db:           db,
		adminService: adminService, adminSessions: adminSessions, templateRenderer: renderer, csrfManager: NewCSRFManager(),
	}

	page := httptest.NewRecorder()
	srv.handleAdminSetup(page, httptest.NewRequest(http.MethodGet, "/server/administration/setup", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Administrator recovery") || !strings.Contains(page.Body.String(), "existing primary administrator") || strings.Contains(page.Body.String(), `name="username"`) {
		t.Fatalf("recovery setup page status/body = %d/%q", page.Code, page.Body.String())
	}

	body := `{"password":"new-primary-password"}`
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/recovery", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+recoveryToken)
	srv.handleSetupRecovery(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"token":`) {
		t.Fatalf("recovery completion status/body = %d/%q", recorder.Code, recorder.Body.String())
	}
	if len(recorder.Result().Cookies()) != 0 {
		t.Fatal("recovery unexpectedly issued an administrator session cookie")
	}
	recovered, err := adminService.Login(ctx, primary.Username, "new-primary-password")
	if err != nil || recovered.ID != primary.ID {
		t.Fatalf("recovered administrator login = (%+v, %v), want original account", recovered, err)
	}
}

func TestRestoreVerificationPreservesCredentialsAndRedirectsToLogin(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tokenStore := admin.NewSetupTokenStore(serverTempDir(t))
	setupToken, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	service := admin.NewService(db, users.NewService(db), tokenStore)
	primary, err := service.CreatePrimary(ctx, setupToken, admin.CreateRequest{Username: "primary-admin", Password: "existing-primary-password"})
	if err != nil {
		t.Fatal(err)
	}
	restoreToken, err := tokenStore.RotateForRecovery("restore")
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:       &config.Config{Server: config.ServerSettings{AdminPath: "administration", APIVersion: "v1"}},
		db:           db,
		adminService: service,
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/setup", strings.NewReader("setup_token="+restoreToken))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	srv.handleSetupVerifyWeb(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("restore verification response = %d Location=%q body=%q", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if service.PrimaryRecoveryPending() || tokenStore.Present() {
		t.Fatal("restore verification left the recovery marker active")
	}
	if loggedIn, err := service.Login(ctx, primary.Username, "existing-primary-password"); err != nil || loggedIn.ID != primary.ID {
		t.Fatalf("restore verification changed primary credentials: account=%+v error=%v", loggedIn, err)
	}
}
