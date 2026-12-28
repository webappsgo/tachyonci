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
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestForcedAdminPasswordRotationUsesSeparateSQLiteStores(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account, err := srv.adminService.CreatePrimary(context.Background(), srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "forced-split-admin", Password: "original-password-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	oldToken, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	oldClaims, err := srv.adminSessions.Validate(oldToken)
	if err != nil {
		t.Fatal(err)
	}
	newToken, err := srv.rotateAdminPasswordSession(context.Background(), account, oldClaims.ID, "replacement-password-456", "192.0.2.10", "test client")
	if err != nil {
		t.Fatalf("rotate administrator password across SQLite stores: %v", err)
	}
	if _, err := srv.adminSessions.Validate(oldToken); err == nil {
		t.Fatal("previous administrator session remains valid after password rotation")
	}
	if _, err := srv.adminSessions.Validate(newToken); err != nil {
		t.Fatalf("new administrator session is invalid: %v", err)
	}
	updated, err := srv.adminService.GetByID(context.Background(), account.ID)
	if err != nil || srv.userService.VerifyPassword(updated.PasswordHash, "replacement-password-456") != nil {
		t.Fatalf("new administrator password was not committed to users.db: account=%+v error=%v", updated, err)
	}
}

func TestForcedAdminPasswordRotationRollsBackSharedTransaction(t *testing.T) {
	srv := newRouterIntegrationServerWithOptionsAndDSN(t, true, "open", ":memory:")
	account, err := srv.adminService.CreatePrimary(context.Background(), srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "shared-transaction-admin", Password: "original-password-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	oldToken, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := srv.adminSessions.Validate(oldToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.rotateAdminPasswordSession(context.Background(), account, "missing-previous-session", "replacement-password-456", "192.0.2.10", "test client"); err == nil {
		t.Fatal("rotation succeeded when the shared transaction could not revoke its required old session")
	}
	updated, err := srv.adminService.GetByID(context.Background(), account.ID)
	if err != nil {
		t.Fatalf("read administrator after failed shared transaction: %v", err)
	}
	if err := srv.userService.VerifyPassword(updated.PasswordHash, "original-password-123"); err != nil {
		t.Fatalf("failed shared transaction changed the password: %v", err)
	}
	if err := srv.userService.VerifyPassword(updated.PasswordHash, "replacement-password-456"); err == nil {
		t.Fatal("failed shared transaction retained the replacement password")
	}
	if _, err := srv.adminSessions.Validate(oldToken); err != nil {
		t.Fatalf("failed shared transaction changed the existing session %s: %v", claims.ID, err)
	}
}

func TestForcedAdminPasswordRotationFailsClosedWhenSessionStepFails(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account, err := srv.adminService.CreatePrimary(context.Background(), srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "forced-fail-closed-admin", Password: "original-password-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	oldToken, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := srv.adminSessions.Validate(oldToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.db.Exec(context.Background(), `UPDATE admin_sessions SET created_at = ? WHERE id = ?`, time.Now().UTC().Unix()-60, claims.ID); err != nil {
		t.Fatalf("age old administrator session: %v", err)
	}
	if _, err := srv.rotateAdminPasswordSession(context.Background(), account, "missing-previous-session", "replacement-password-456", "192.0.2.10", "test client"); err == nil {
		t.Fatal("rotation succeeded when the session step could not revoke its required old session")
	}
	if _, err := srv.adminSessions.Validate(oldToken); err == nil {
		t.Fatal("old administrator session remained valid after password commit and session-step failure")
	}
	updated, err := srv.adminService.GetByID(context.Background(), account.ID)
	if err != nil || srv.userService.VerifyPassword(updated.PasswordHash, "replacement-password-456") != nil {
		t.Fatalf("new administrator password was not committed before the failed session step: account=%+v error=%v", updated, err)
	}
}

func TestAdminProfilePasswordChangeKeepsOnlyCurrentSession(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account, err := srv.adminService.CreatePrimary(context.Background(), srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "profile-password-admin", Password: "original-password-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	currentToken, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	otherToken, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	currentClaims, err := srv.adminSessions.Validate(currentToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.adminSessions.Validate(otherToken); err != nil {
		t.Fatal(err)
	}
	changed, err := srv.changeAdminPasswordAndSession(context.Background(), account, currentClaims.ID, "original-password-123", "replacement-password-456")
	if err != nil || !changed {
		t.Fatalf("changeAdminPasswordAndSession() = changed %t, error %v", changed, err)
	}
	if _, err := srv.adminSessions.Validate(currentToken); err != nil {
		t.Fatalf("current administrator session was revoked: %v", err)
	}
	if _, err := srv.adminSessions.Validate(otherToken); err == nil {
		t.Fatal("another administrator session remains valid after password change")
	}
	var createdAt, changedAt int64
	if err := srv.db.QueryRow(context.Background(), `SELECT created_at FROM admin_sessions WHERE id = ?`, currentClaims.ID).Scan(&createdAt); err != nil {
		t.Fatal(err)
	}
	if err := srv.db.QueryRow(context.Background(), `SELECT password_changed_at FROM admins WHERE id = ?`, account.ID).Scan(&changedAt); err != nil {
		t.Fatal(err)
	}
	if createdAt != changedAt {
		t.Fatalf("current session created_at = %d, password_changed_at = %d", createdAt, changedAt)
	}
	if _, err := srv.adminService.GetByID(context.Background(), account.ID); err != nil {
		t.Fatalf("administrator account disappeared after password change: %v", err)
	}
}

func TestAdminProfilePasswordChangeFailsClosedWhenSessionStepFails(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account, err := srv.adminService.CreatePrimary(context.Background(), srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "profile-fail-closed-admin", Password: "original-password-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	oldToken, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := srv.adminSessions.Validate(oldToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.db.Exec(context.Background(), `UPDATE admin_sessions SET created_at = ? WHERE id = ?`, time.Now().UTC().Unix()-60, claims.ID); err != nil {
		t.Fatalf("age previous administrator session: %v", err)
	}
	changed, err := srv.changeAdminPasswordAndSession(context.Background(), account, "missing-current-session", "original-password-123", "replacement-password-456")
	if !changed || err == nil {
		t.Fatalf("changeAdminPasswordAndSession() = changed %t, error %v; want committed password and failed session step", changed, err)
	}
	if _, err := srv.adminSessions.Validate(oldToken); err == nil {
		t.Fatal("older administrator session remained valid after the session step failed")
	}
	updated, err := srv.adminService.GetByID(context.Background(), account.ID)
	if err != nil || srv.userService.VerifyPassword(updated.PasswordHash, "replacement-password-456") != nil {
		t.Fatalf("new password was not committed before the failed session step: account=%+v error=%v", updated, err)
	}
}

func TestForcedUserPasswordChangeRestrictsAndRotatesSession(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{Username: "forced-change", Email: "forced-change@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	account, err = srv.userService.Update(context.Background(), account.ID, &users.UpdateUserRequest{Password: "temporary-password-456", TemporaryPassword: true})
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.authManager.GenerateToken(account)
	if err != nil {
		t.Fatal(err)
	}
	blocked := httptest.NewRequest(http.MethodGet, "/users/settings", nil)
	blocked.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: token})
	blockedResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(blockedResponse, blocked)
	if blockedResponse.Code != http.StatusSeeOther || blockedResponse.Header().Get("Location") != "/server/auth/password/change-required" {
		t.Fatalf("restricted user navigation = %d, location %q", blockedResponse.Code, blockedResponse.Header().Get("Location"))
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/auth/password/change-required?lang=fr", nil)
	pageRequest.Header.Set("Accept", "text/html")
	pageRequest.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: token})
	pageResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(pageResponse, pageRequest)
	for _, expected := range []string{"Changez votre mot de passe", "Vous devez mettre à jour votre mot de passe", "Nouveau mot de passe", "Se déconnecter"} {
		if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), expected) {
			t.Fatalf("forced-password page missing %q (status %d)", expected, pageResponse.Code)
		}
	}
	csrf, err := srv.csrfManager.GenerateToken("user:" + token)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {csrf}, "new_password": {"new-forced-password-123"}}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/password/change-required", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "text/html")
	request.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: token})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("forced password update = %d, location %q, body %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	rotated := ""
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == users.AuthCookieName && cookie.Value != token {
			rotated = cookie.Value
		}
	}
	claims, err := srv.authManager.ValidateToken(rotated)
	if err != nil || claims.MustChangePassword {
		t.Fatalf("rotated session claims = (%+v, %v), want unrestricted session", claims, err)
	}
	if _, err := srv.authManager.ValidateToken(token); err == nil {
		t.Fatal("previous session remains valid after forced password change")
	}
	if _, err := srv.userService.VerifyCurrentPassword(context.Background(), account.ID, "new-forced-password-123"); err != nil {
		t.Fatalf("new password was not saved: %v", err)
	}
}

func TestForcedBearerPasswordChangeKeepsTokenAndClearsRestriction(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{Username: "forced-bearer", Email: "forced-bearer@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	account, err = srv.userService.Update(context.Background(), account.ID, &users.UpdateUserRequest{Password: "temporary-password-789", TemporaryPassword: true})
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.authManager.GenerateToken(account)
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	gate := srv.passwordChangeGate(next)
	blocked := httptest.NewRequest(http.MethodGet, "/api/v1/private", nil)
	blocked.Header.Set("Authorization", "Bearer "+token)
	blockedResponse := httptest.NewRecorder()
	gate.ServeHTTP(blockedResponse, blocked)
	if blockedResponse.Code != http.StatusForbidden {
		t.Fatalf("restricted bearer request = %d, want %d", blockedResponse.Code, http.StatusForbidden)
	}

	change := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", strings.NewReader(`{"new_password":"new-bearer-password-123"}`))
	change.Header.Set("Authorization", "Bearer "+token)
	change.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	srv.passwordChangeGate(http.HandlerFunc(srv.handlePasswordChangeRequiredAPI)).ServeHTTP(response, change)
	if response.Code != http.StatusOK {
		t.Fatalf("forced bearer password update = %d, body %s", response.Code, response.Body.String())
	}
	replay := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", strings.NewReader(`{"new_password":"another-bearer-password-456"}`))
	replay.Header.Set("Authorization", "Bearer "+token)
	replay.Header.Set("Content-Type", "application/json")
	replayResponse := httptest.NewRecorder()
	srv.handlePasswordChangeRequiredAPI(replayResponse, replay)
	if replayResponse.Code != http.StatusForbidden {
		t.Fatalf("replayed password-change request = %d, want %d", replayResponse.Code, http.StatusForbidden)
	}
	if _, err := srv.authManager.ValidateToken(token); err != nil {
		t.Fatalf("original bearer token was revoked: %v", err)
	}
	allowed := httptest.NewRequest(http.MethodGet, "/api/v1/private", nil)
	allowed.Header.Set("Authorization", "Bearer "+token)
	allowedResponse := httptest.NewRecorder()
	gate.ServeHTTP(allowedResponse, allowed)
	if allowedResponse.Code != http.StatusNoContent {
		t.Fatalf("updated bearer request = %d, want %d", allowedResponse.Code, http.StatusNoContent)
	}
}

func TestForcedBearerPasswordChangeRejectsRecentPassword(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{Username: "forced-history", Email: "forced-history@example.test", Password: "original-password-123"})
	if err != nil {
		t.Fatal(err)
	}
	srv.userService.SetPasswordPolicy(users.PasswordPolicy{MinLength: 8, HistoryCount: 1})
	account, err = srv.userService.Update(context.Background(), account.ID, &users.UpdateUserRequest{Password: "temporary-password-456", TemporaryPassword: true})
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.authManager.GenerateToken(account)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", strings.NewReader(`{"new_password":"original-password-123"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	srv.handlePasswordChangeRequiredAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "Password was used recently") {
		t.Fatalf("reused password response = %d %s, want 422 with the history message", response.Code, response.Body.String())
	}
}

func TestForcedPasswordRotationRollsBackWhenSessionRevocationFails(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{Username: "forced-rollback", Email: "forced-rollback@example.test", Password: "original-password-123"})
	if err != nil {
		t.Fatal(err)
	}
	account, err = srv.userService.Update(context.Background(), account.ID, &users.UpdateUserRequest{Password: "temporary-password-456", TemporaryPassword: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.rotateUserPasswordSession(context.Background(), account, "missing-session", "replacement-password-789", "192.0.2.10", "test client"); err == nil {
		t.Fatal("session rotation succeeded without revoking the previous session")
	}
	if _, err := srv.userService.VerifyCurrentPassword(context.Background(), account.ID, "temporary-password-456"); err != nil {
		t.Fatalf("password update was not rolled back: %v", err)
	}
}
