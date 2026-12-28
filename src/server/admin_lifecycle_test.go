package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
)

func TestAdminLifecycleAPIValidatesReasonAndDisablesAccount(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	primary, err := srv.adminService.CreatePrimary(ctx, srv.TakeSetupTokenForConsole(), admin.CreateRequest{Username: "lifecycle-primary", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	target, err := srv.adminService.CreateInvitedAccount(ctx, "lifecycle-target", "", "correct-horse-battery", "admin")
	if err != nil {
		t.Fatal(err)
	}
	call := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/admins/"+target.Username+"/disable", strings.NewReader(body))
		req.SetPathValue("username", target.Username)
		req = req.WithContext(admin.WithContext(req.Context(), primary))
		response := httptest.NewRecorder()
		srv.handleAdminLifecycleAPI(response, req)
		return response
	}
	invalid := call(`{"reason":"short"}`)
	if invalid.Code != http.StatusUnprocessableEntity || !strings.Contains(invalid.Body.String(), "VALIDATION_FAILED") {
		t.Fatalf("invalid reason response = %d %s", invalid.Code, invalid.Body.String())
	}
	response := call(`{"reason":"documented policy violation"}`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"disabled"`) || !strings.Contains(response.Body.String(), `"changed":true`) {
		t.Fatalf("disable response = %d %s", response.Code, response.Body.String())
	}
	account, err := srv.adminService.GetByUsername(ctx, target.Username)
	if err != nil || account.Enabled {
		t.Fatalf("target state after disable = %+v, %v", account, err)
	}
}

func TestAdminLifecycleWebRequiresTypedDeleteConfirmation(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	primary, err := srv.adminService.CreatePrimary(ctx, srv.TakeSetupTokenForConsole(), admin.CreateRequest{Username: "lifecycle-web-primary", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	target, err := srv.adminService.CreateInvitedAccount(ctx, "lifecycle-web-target", "", "correct-horse-battery", "admin")
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := srv.csrfManager.GenerateToken("admin:test-session")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/server/administration/admins/manage", strings.NewReader("csrf_token="+csrf+"&username="+target.Username+"&action=delete&confirm=wrong"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "test-session"})
	req = req.WithContext(admin.WithContext(req.Context(), primary))
	response := httptest.NewRecorder()
	srv.handleAdminManagePage(response, req)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "confirmation_invalid") {
		t.Fatalf("delete confirmation response = %d Location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if _, err := srv.adminService.GetByUsername(ctx, target.Username); err != nil {
		t.Fatalf("mismatched confirmation deleted target: %v", err)
	}
}

func TestAdminLifecycleAPIDeleteRequiresTypedUsername(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	primary, err := srv.adminService.CreatePrimary(ctx, srv.TakeSetupTokenForConsole(), admin.CreateRequest{Username: "lifecycle-api-primary", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	target, err := srv.adminService.CreateInvitedAccount(ctx, "lifecycle-api-target", "", "correct-horse-battery", "admin")
	if err != nil {
		t.Fatal(err)
	}
	call := func(confirm string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/admins/"+target.Username, strings.NewReader(`{"confirm":"`+confirm+`"}`))
		req.SetPathValue("username", target.Username)
		req = req.WithContext(admin.WithContext(req.Context(), primary))
		response := httptest.NewRecorder()
		srv.handleAdminLifecycleAPI(response, req)
		return response
	}
	if response := call("wrong"); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched delete confirmation = %d %s", response.Code, response.Body.String())
	}
	if _, err := srv.adminService.GetByUsername(ctx, target.Username); err != nil {
		t.Fatalf("mismatched confirmation deleted target: %v", err)
	}
	if response := call(target.Username); response.Code != http.StatusOK {
		t.Fatalf("matching delete confirmation = %d %s", response.Code, response.Body.String())
	}
}
