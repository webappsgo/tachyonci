package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/tachyonci/src/admin"
)

func TestAdminProfileAPIAuthenticatesScopesAndUpdatesEmail(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "profile-api", "correct-horse-battery")
	path := "/api/v1/server/administration/" + account.Username + "/profile"
	request := func(method, target, body string, authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if authenticated {
			req = req.WithContext(admin.WithContext(req.Context(), account))
		}
		response := httptest.NewRecorder()
		srv.handleAdminProfileAPI(response, req)
		return response
	}

	if response := request(http.MethodGet, path, "", false); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated profile GET = %d, want 401", response.Code)
	}
	wrongPath := "/api/v1/server/administration/another-admin/profile"
	if response := request(http.MethodGet, wrongPath, "", true); response.Code != http.StatusForbidden {
		t.Fatalf("other administrator profile GET = %d, want 403", response.Code)
	}
	profile := request(http.MethodGet, path, "", true)
	if profile.Code != http.StatusOK || strings.Contains(profile.Body.String(), "password_hash") || strings.Contains(profile.Body.String(), account.SetupAPIToken) {
		t.Fatalf("profile GET = %d %s", profile.Code, profile.Body.String())
	}
	var result struct {
		Data struct {
			Username string `json:"username"`
			Email    string `json:"email"`
		} `json:"data"`
	}
	if err := json.Unmarshal(profile.Body.Bytes(), &result); err != nil || result.Data.Username != account.Username || result.Data.Email != account.Email {
		t.Fatalf("profile response data = %+v, %v", result.Data, err)
	}
	if response := request(http.MethodDelete, path, "", true); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, PATCH" {
		t.Fatalf("unsupported profile method = %d Allow=%q", response.Code, response.Header().Get("Allow"))
	}
	if response := request(http.MethodPatch, path, "{", true); response.Code != http.StatusBadRequest {
		t.Fatalf("malformed profile PATCH = %d, want 400", response.Code)
	}
	if response := request(http.MethodPatch, path, `{"email":"updated@example.test","current_password":"wrong-password"}`, true); response.Code != http.StatusBadRequest {
		t.Fatalf("profile PATCH with wrong password = %d, want 400", response.Code)
	}
	if response := request(http.MethodPatch, path, `{"email":"not-an-email","current_password":"correct-horse-battery"}`, true); response.Code != http.StatusBadRequest {
		t.Fatalf("profile PATCH with invalid email = %d, want 400", response.Code)
	}
	updated := request(http.MethodPatch, path, `{"email":"updated@example.test","current_password":"correct-horse-battery"}`, true)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "updated@example.test") {
		t.Fatalf("profile PATCH = %d %s", updated.Code, updated.Body.String())
	}
	stored, err := srv.adminService.GetByID(context.Background(), account.ID)
	if err != nil || stored.Email != "updated@example.test" {
		t.Fatalf("stored administrator email = %q, %v", stored.Email, err)
	}
}

func TestAdminProfilePasswordAPIValidatesAndChangesPassword(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "profile-password", "correct-horse-battery")
	path := "/api/v1/server/administration/" + account.Username + "/profile/password"
	request := func(method, body string, form bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if form {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req = req.WithContext(admin.WithContext(req.Context(), account))
		response := httptest.NewRecorder()
		srv.handleAdminProfilePasswordAPI(response, req)
		return response
	}

	if response := request(http.MethodGet, "", false); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("password GET = %d Allow=%q", response.Code, response.Header().Get("Allow"))
	}
	if response := request(http.MethodPost, "{", false); response.Code != http.StatusBadRequest {
		t.Fatalf("malformed password request = %d, want 400", response.Code)
	}
	if response := request(http.MethodPost, `{"current_password":"wrong-password","new_password":"replacement-password"}`, false); response.Code != http.StatusBadRequest {
		t.Fatalf("password change with wrong current password = %d, want 400", response.Code)
	}
	if response := request(http.MethodPost, `{"current_password":"correct-horse-battery","new_password":"short"}`, false); response.Code != http.StatusBadRequest {
		t.Fatalf("password change with short replacement = %d, want 400", response.Code)
	}
	changed := request(http.MethodPost, `{"current_password":"correct-horse-battery","new_password":"replacement-password"}`, false)
	if changed.Code != http.StatusOK || strings.Contains(changed.Body.String(), "replacement-password") {
		t.Fatalf("password change response = %d %s", changed.Code, changed.Body.String())
	}
	if _, err := srv.adminService.Login(context.Background(), account.Username, "correct-horse-battery"); err == nil {
		t.Fatal("old administrator password still authenticates")
	}
	if _, err := srv.adminService.Login(context.Background(), account.Username, "replacement-password"); err != nil {
		t.Fatalf("replacement administrator password does not authenticate: %v", err)
	}

	missingCSRF := request(http.MethodPost, "current_password=replacement-password&new_password=another-valid-password", true)
	if missingCSRF.Code != http.StatusForbidden {
		t.Fatalf("form password change without CSRF = %d, want 403", missingCSRF.Code)
	}
	session, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.csrfManager.GenerateToken("admin:" + session)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"current_password": {"replacement-password"},
		"new_password":     {"another-valid-password"},
		"csrf_token":       {token},
	}
	formRequest := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	formRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	formRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	formRequest = formRequest.WithContext(admin.WithContext(formRequest.Context(), account))
	formResponse := httptest.NewRecorder()
	srv.handleAdminProfilePasswordAPI(formResponse, formRequest)
	if formResponse.Code != http.StatusOK || !strings.Contains(formResponse.Body.String(), "password changed") {
		t.Fatalf("CSRF-protected form password change = %d %s", formResponse.Code, formResponse.Body.String())
	}
	if _, err := srv.adminSessions.Validate(session); err != nil {
		t.Fatalf("current administrator session was not updated: %v", err)
	}
}

func TestAdminReauthenticatePasskeyChallengeIsBoundToAuthenticatedAdmin(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.Domain = ""
	account := createAdminProfileTestAccount(t, srv, "profile-passkey", "correct-horse-battery")
	user, err := srv.adminService.PasskeyRegistrationUser(context.Background(), account.ID, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	_, acknowledgementID, err := srv.adminService.SavePasskey(context.Background(), account.ID, "localhost", "Test key", &webauthn.Credential{ID: []byte("profile-passkey-credential"), PublicKey: []byte("test-public-key")}, user.WebAuthnID())
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.adminService.AcknowledgePasskeyRecoveryCodesWithID(context.Background(), account.ID, acknowledgementID); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/server/administration/" + account.Username + "/profile/security/reauthenticate/passkey/challenge"
	webPath := "/server/administration/" + account.Username + "/profile/security/reauthenticate/passkey/challenge"
	request := httptest.NewRequest(http.MethodPost, path, nil)
	request.Host = "localhost"
	request.Header.Set("Authorization", "Bearer session-bound-test-token")
	request = request.WithContext(admin.WithContext(request.Context(), account))
	response := httptest.NewRecorder()
	srv.handleAdminReauthenticatePasskeyChallengeAPI(response, request, account.Username)
	var result struct {
		Data struct {
			ChallengeID string `json:"challenge_id"`
			PublicKey   any    `json:"public_key"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.Data.ChallengeID == "" || result.Data.PublicKey == nil {
		t.Fatalf("challenge response = %d %s", response.Code, response.Body.String())
	}
	session, adminID, err := srv.adminService.ConsumeWebAuthnChallenge(context.Background(), result.Data.ChallengeID, "reauthentication", "localhost", "http://localhost", passkeyRequestBinding(request, admin.AdminCookieName))
	if err != nil || session == nil || adminID != account.ID {
		t.Fatalf("challenge binding = (session=%t, adminID=%d, err=%v)", session != nil, adminID, err)
	}
	if _, _, err := srv.adminService.ConsumeWebAuthnChallenge(context.Background(), result.Data.ChallengeID, "reauthentication", "localhost", "http://localhost", passkeyRequestBinding(request, admin.AdminCookieName)); err == nil {
		t.Fatal("challenge was accepted more than once")
	}
	sessionCookieValue, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := srv.csrfManager.GenerateToken("admin:" + sessionCookieValue)
	if err != nil {
		t.Fatal(err)
	}
	missingCSRF := httptest.NewRequest(http.MethodPost, webPath, nil)
	missingCSRF.Host = "localhost"
	missingCSRF.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: sessionCookieValue})
	missingCSRFResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(missingCSRFResponse, missingCSRF)
	if missingCSRFResponse.Code != http.StatusForbidden {
		t.Fatalf("browser challenge without CSRF = %d, want 403", missingCSRFResponse.Code)
	}
	sessionRequest := httptest.NewRequest(http.MethodPost, webPath, nil)
	sessionRequest.Host = "localhost"
	sessionRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: sessionCookieValue})
	sessionRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	sessionRequest.Header.Set("X-CSRF-Token", csrf)
	sessionResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(sessionResponse, sessionRequest)
	var sessionChallenge struct {
		Data struct {
			ChallengeID string `json:"challenge_id"`
		} `json:"data"`
	}
	if sessionResponse.Code != http.StatusOK || json.Unmarshal(sessionResponse.Body.Bytes(), &sessionChallenge) != nil || sessionChallenge.Data.ChallengeID == "" {
		t.Fatalf("browser session challenge = %d %s", sessionResponse.Code, sessionResponse.Body.String())
	}
	if _, adminID, err := srv.adminService.ConsumeWebAuthnChallenge(context.Background(), sessionChallenge.Data.ChallengeID, "reauthentication", "localhost", "http://localhost", passkeyRequestBinding(sessionRequest, admin.AdminCookieName)); err != nil || adminID != account.ID {
		t.Fatalf("browser session challenge binding = adminID %d, err %v", adminID, err)
	}
}

func TestAdminProfileSubroutesReturnNotFoundForUnknownProfileRoute(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "profile-routes", "correct-horse-battery")
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/"+account.Username+"/profile/unknown", nil)
	request = request.WithContext(admin.WithContext(request.Context(), account))
	response := httptest.NewRecorder()
	srv.handleAdminProfileSubroutes(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unknown admin profile route = %d, want 404", response.Code)
	}
}

func TestAdminAccountSubroutesDispatchProfileSecurityActions(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "profile-dispatch", "correct-horse-battery")
	base := "/server/" + srv.config.Server.AdminPath + "/" + account.Username
	tests := []struct {
		name        string
		method      string
		suffix      string
		contentType string
		withSession bool
		wantStatus  int
	}{
		{name: "profile page", method: http.MethodGet, suffix: "/profile", wantStatus: http.StatusOK},
		{name: "security page", method: http.MethodGet, suffix: "/profile/security", wantStatus: http.StatusOK},
		{name: "token action requires POST", method: http.MethodGet, suffix: "/profile/token", wantStatus: http.StatusMethodNotAllowed},
		{name: "existing token action requires POST", method: http.MethodGet, suffix: "/profile/token/existing", wantStatus: http.StatusMethodNotAllowed},
		{name: "TOTP setup requires CSRF", method: http.MethodPost, suffix: "/profile/security/totp/setup", contentType: "application/x-www-form-urlencoded", wantStatus: http.StatusForbidden},
		{name: "TOTP verify requires CSRF", method: http.MethodPost, suffix: "/profile/security/totp/verify", contentType: "application/x-www-form-urlencoded", wantStatus: http.StatusForbidden},
		{name: "TOTP disable requires CSRF", method: http.MethodPost, suffix: "/profile/security/totp/disable", contentType: "application/x-www-form-urlencoded", wantStatus: http.StatusForbidden},
		{name: "recovery key action requires CSRF", method: http.MethodPost, suffix: "/profile/security/totp/recovery-keys", contentType: "application/x-www-form-urlencoded", wantStatus: http.StatusForbidden},
		{name: "passkey setup requires CSRF", method: http.MethodPost, suffix: "/profile/security/passkey/setup", wantStatus: http.StatusForbidden},
		{name: "passkey registration requires CSRF", method: http.MethodPost, suffix: "/profile/security/passkey/register", wantStatus: http.StatusForbidden},
		{name: "passkey rename requires POST", method: http.MethodGet, suffix: "/profile/security/passkey/key-id/rename", wantStatus: http.StatusMethodNotAllowed},
		{name: "passkey delete requires POST", method: http.MethodGet, suffix: "/profile/security/passkey/key-id/delete", wantStatus: http.StatusMethodNotAllowed},
		{name: "reauthentication challenge requires CSRF", method: http.MethodPost, suffix: "/profile/security/reauthenticate/passkey/challenge", withSession: true, wantStatus: http.StatusForbidden},
		{name: "unknown account route", method: http.MethodGet, suffix: "/profile/unknown", wantStatus: http.StatusNotFound},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, base+test.suffix, nil)
			if test.contentType != "" {
				request.Header.Set("Content-Type", test.contentType)
			}
			if test.withSession {
				request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "profile-dispatch-session"})
			}
			request = request.WithContext(admin.WithContext(request.Context(), account))
			response := httptest.NewRecorder()
			srv.handleAdminAccountSubroutes(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("account subroute response = %d, want %d: %s", response.Code, test.wantStatus, response.Body.String())
			}
		})
	}
}

func createAdminProfileTestAccount(t *testing.T, srv *Server, username, password string) *admin.Account {
	t.Helper()
	account, err := srv.adminService.CreatePrimary(context.Background(), srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: username,
		Password: password,
	})
	if err != nil {
		t.Fatalf("create administrator account: %v", err)
	}
	return account
}
