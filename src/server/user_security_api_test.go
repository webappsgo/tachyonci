package server

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserSecurityAPILifecycle(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.Domain = ""
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "security-owner", Email: "security-owner@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	userContext := context.WithValue(context.Background(), users.UserContextKey, user)
	request := func(handler http.HandlerFunc, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(userContext)
		req.Host = "localhost"
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler(response, req)
		return response
	}
	post := func(handler http.HandlerFunc, path, body string) *httptest.ResponseRecorder {
		return request(handler, http.MethodPost, path, body)
	}
	const passwordPath = "/api/v1/users/security/password"
	if got := request(srv.handleUserPasswordChangeAPI, http.MethodGet, passwordPath, "").Code; got != http.StatusMethodNotAllowed {
		t.Fatalf("password method status = %d, want 405", got)
	}
	if got := post(srv.handleUserPasswordChangeAPI, passwordPath, "{").Code; got != http.StatusBadRequest {
		t.Fatalf("malformed password request status = %d, want 400", got)
	}
	if got := post(srv.handleUserPasswordChangeAPI, passwordPath, `{"current_password":"wrong","new_password":"new-password-long"}`).Code; got != http.StatusUnauthorized {
		t.Fatalf("incorrect current password status = %d, want 401", got)
	}
	if got := post(srv.handleUserPasswordChangeAPI, passwordPath, `{"current_password":"correct-horse-battery","new_password":"short"}`).Code; got != http.StatusBadRequest {
		t.Fatalf("short new password status = %d, want 400", got)
	}
	if got := post(srv.handleUserPasswordChangeAPI, passwordPath, `{"current_password":"correct-horse-battery","new_password":"new-password-long"}`).Code; got != http.StatusOK {
		t.Fatalf("valid password change status = %d, want 200", got)
	}
	if got := post(srv.handleUserRecoveryRegenerateAPI, "/api/v1/users/security/recovery/regenerate", `{"current_password":"wrong-password"}`).Code; got != http.StatusUnauthorized {
		t.Fatalf("recovery regeneration with incorrect password = %d, want 401", got)
	}
	if got := post(srv.handleUserRecoveryRegenerateAPI, "/api/v1/users/security/recovery/regenerate", `{"current_password":"new-password-long"}`).Code; got != http.StatusOK {
		t.Fatalf("recovery regeneration without a second factor = %d, want 200", got)
	}

	const statusPath = "/api/v1/users/security/2fa"
	if got := request(srv.handleUserTOTPStatusAPI, http.MethodGet, statusPath, "").Code; got != http.StatusOK {
		t.Fatalf("TOTP status = %d, want 200", got)
	}
	if got := request(srv.handleUserTOTPStatusAPI, http.MethodPost, statusPath, "").Code; got != http.StatusMethodNotAllowed {
		t.Fatalf("TOTP status wrong method = %d, want 405", got)
	}
	const startPath = "/api/v1/users/security/2fa/start"
	const verifyPath = "/api/v1/users/security/2fa/verify"
	if got := post(srv.handleUserTOTPStartAPI, startPath, "{").Code; got != http.StatusBadRequest {
		t.Fatalf("malformed TOTP request = %d, want 400", got)
	}
	if got := post(srv.handleUserTOTPStartAPI, startPath, `{"current_password":"wrong"}`).Code; got != http.StatusBadRequest {
		t.Fatalf("TOTP setup with wrong password = %d, want 400", got)
	}
	setupResponse := post(srv.handleUserTOTPStartAPI, startPath, `{"current_password":"new-password-long"}`)
	var setup struct {
		Data struct {
			Secret string `json:"secret"`
			QRCode string `json:"qr_code"`
		} `json:"data"`
	}
	if setupResponse.Code != http.StatusOK || json.Unmarshal(setupResponse.Body.Bytes(), &setup) != nil || setup.Data.Secret == "" || !strings.HasPrefix(setup.Data.QRCode, "data:image/png;base64,") {
		t.Fatalf("TOTP setup response = %d %s", setupResponse.Code, setupResponse.Body.String())
	}
	if got := post(srv.handleUserTOTPVerifyAPI, verifyPath, `{"code":"invalid"}`).Code; got != http.StatusBadRequest {
		t.Fatalf("invalid TOTP confirmation = %d, want 400", got)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Data.Secret)
	if err != nil {
		t.Fatal(err)
	}
	confirm := `{"code":"` + testTOTPCode(secret, time.Now().Unix()/30) + `"}`
	confirmResponse := post(srv.handleUserTOTPVerifyAPI, verifyPath, confirm)
	var confirmation struct {
		Data struct {
			Status            string   `json:"status"`
			AcknowledgementID string   `json:"acknowledgement_id"`
			RecoveryKeys      []string `json:"recovery_keys"`
		} `json:"data"`
	}
	if confirmResponse.Code != http.StatusOK || json.Unmarshal(confirmResponse.Body.Bytes(), &confirmation) != nil || confirmation.Data.Status != "pending_ack" || confirmation.Data.AcknowledgementID == "" || len(confirmation.Data.RecoveryKeys) != 10 {
		t.Fatalf("TOTP confirmation = %d %s", confirmResponse.Code, confirmResponse.Body.String())
	}
	if got := request(srv.handleUserRecoveryAPI, http.MethodGet, "/api/v1/users/security/recovery", "").Code; got != http.StatusOK {
		t.Fatalf("recovery status = %d, want 200", got)
	}
	if got := post(srv.handleUserRecoveryAckAPI, "/api/v1/users/security/recovery-keys/ack", "{}").Code; got != http.StatusBadRequest {
		t.Fatalf("missing passkey recovery acknowledgment fields = %d, want 400", got)
	}
	ackBody := `{"acknowledgement_id":"` + confirmation.Data.AcknowledgementID + `","acknowledged":true}`
	if got := post(srv.handleUserRecoveryAckAPI, "/api/v1/users/security/recovery-keys/ack", ackBody).Code; got != http.StatusOK {
		t.Fatalf("TOTP recovery acknowledgment = %d, want 200", got)
	}
	if got := post(srv.handleUserRecoveryAckAPI, "/api/v1/users/security/recovery-keys/ack", ackBody).Code; got != http.StatusConflict {
		t.Fatalf("replayed TOTP recovery acknowledgment = %d, want 409", got)
	}
	if got := post(srv.handleUserRecoveryRegenerateAPI, "/api/v1/users/security/recovery/regenerate", `{"current_password":"new-password-long"}`).Code; got != http.StatusUnauthorized {
		t.Fatalf("recovery regeneration without TOTP proof = %d, want 401", got)
	}
	recoveryResponse := post(srv.handleUserRecoveryRegenerateAPI, "/api/v1/users/security/recovery/regenerate", `{"current_password":"new-password-long","totp_code":"`+testTOTPCode(secret, time.Now().Unix()/30)+`"}`)
	var recovery struct {
		Data struct {
			Codes []string `json:"recovery_codes"`
		} `json:"data"`
	}
	if recoveryResponse.Code != http.StatusOK || json.Unmarshal(recoveryResponse.Body.Bytes(), &recovery) != nil || len(recovery.Data.Codes) != 10 {
		t.Fatalf("recovery regeneration = %d %s", recoveryResponse.Code, recoveryResponse.Body.String())
	}
	if got := post(srv.handleUserTOTPDisableAPI, "/api/v1/users/security/2fa/disable", `{"current_password":"wrong","totp_code":"invalid"}`).Code; got != http.StatusUnauthorized {
		t.Fatalf("TOTP disable with wrong password = %d, want 401", got)
	}
	if got := post(srv.handleUserTOTPDisableAPI, "/api/v1/users/security/2fa/disable", `{"current_password":"new-password-long"}`).Code; got != http.StatusUnprocessableEntity {
		t.Fatalf("TOTP disable without a proof = %d, want 422", got)
	}
	if got := post(srv.handleUserTOTPDisableAPI, "/api/v1/users/security/2fa/disable", `{"current_password":"new-password-long","totp_code":"123456","recovery_key":"`+recovery.Data.Codes[0]+`"}`).Code; got != http.StatusUnprocessableEntity {
		t.Fatalf("TOTP disable with two proofs = %d, want 422", got)
	}
	if got := post(srv.handleUserTOTPDisableAPI, "/api/v1/users/security/2fa/disable", `{"current_password":"new-password-long","recovery_key":"`+recovery.Data.Codes[0]+`"}`).Code; got != http.StatusOK {
		t.Fatalf("TOTP disable with recovery key = %d, want 200", got)
	}

	if got := request(srv.handleUserPasskeysAPI, http.MethodGet, "/api/v1/users/security/passkeys", "").Code; got != http.StatusOK {
		t.Fatalf("passkey status = %d, want 200", got)
	}
	if got := post(srv.handleUserPasskeysAPI, "/api/v1/users/security/passkeys", `{}`).Code; got != http.StatusMethodNotAllowed {
		t.Fatalf("passkey root POST = %d, want 405", got)
	}
	if got := request(srv.handleUserPasskeySubroute, http.MethodDelete, "/api/v1/users/security/passkeys/missing", "").Code; got != http.StatusNotFound {
		t.Fatalf("unknown passkey delete = %d, want 404", got)
	}
	if got := request(srv.handleUserPasskeySubroute, http.MethodGet, "/api/v1/users/security/passkeys/missing", "").Code; got != http.StatusMethodNotAllowed {
		t.Fatalf("passkey subroute wrong method = %d, want 405", got)
	}
	webUser, err := srv.userService.PasskeyRegistrationUser(context.Background(), user.ID, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	_, acknowledgementID, err := srv.userService.SavePasskey(context.Background(), user.ID, "localhost", "API test key", &webauthn.Credential{ID: []byte("api-user-passkey")}, webUser.WebAuthnID())
	if err != nil {
		t.Fatal(err)
	}
	body := `{"acknowledgement_id":"` + acknowledgementID + `","acknowledged":true}`
	if got := post(srv.handleUserRecoveryAckAPI, "/api/v1/users/security/recovery-keys/ack", body).Code; got != http.StatusOK {
		t.Fatalf("passkey recovery acknowledgment = %d, want 200", got)
	}
	if got := post(srv.handleUserRecoveryAckAPI, "/api/v1/users/security/recovery-keys/ack", body).Code; got != http.StatusConflict {
		t.Fatalf("replayed passkey recovery acknowledgment = %d, want 409", got)
	}
}

func TestUserTOTPSetupUsesCSRFProtectedWebForms(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{Username: "totp-web", Email: "totp-web@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.authManager.GenerateToken(user)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/users/security", nil)
	request.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: token})
	csrf := srv.GetCSRFToken(request)
	userContext := context.WithValue(request.Context(), users.UserContextKey, user)
	post := func(handler http.HandlerFunc, path string, fields url.Values) *httptest.ResponseRecorder {
		t.Helper()
		fields.Set("csrf_token", csrf)
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(fields.Encode())).WithContext(userContext)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: token})
		req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		response := httptest.NewRecorder()
		handler(response, req)
		return response
	}
	started := post(func(w http.ResponseWriter, r *http.Request) { srv.handleUserTOTPSetupPage(w, r, "start") }, "/users/security/2fa/start", url.Values{"current_password": {"correct-horse-battery"}})
	marker := `<code id="totp-secret">`
	_, secretAndTail, found := strings.Cut(started.Body.String(), marker)
	secret, _, secretFound := strings.Cut(secretAndTail, "</code>")
	hasQR := strings.Contains(started.Body.String(), `<img id="totp-qr" src="data:image/png;base64,`)
	if started.Code != http.StatusOK || !found || !secretFound || secret == "" || !hasQR {
		t.Fatalf("TOTP web setup QR/secret rendered incorrectly: status=%d secret_marker=%t secret_value=%t qr=%t", started.Code, found, secret != "", hasQR)
	}
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	code := testTOTPCode(decoded, time.Now().Unix()/30)
	verified := post(func(w http.ResponseWriter, r *http.Request) { srv.handleUserTOTPSetupPage(w, r, "verify") }, "/users/security/2fa/verify", url.Values{"code": {code}})
	if verified.Code != http.StatusOK || !strings.Contains(verified.Body.String(), "Save your recovery codes") || !strings.Contains(verified.Body.String(), `name="acknowledgement_id" id="totp-ack-id" value="`) {
		t.Fatalf("TOTP web verification did not show one-time recovery keys and acknowledgment form: status=%d body=%q", verified.Code, verified.Body.String())
	}
	if strings.Contains(verified.Body.String(), "/api/v1/users/security/2fa/") {
		t.Fatal("user security page still posts TOTP setup to the versioned API")
	}
	ackMarker := `<input type="hidden" name="acknowledgement_id" id="totp-ack-id" value="`
	ackParts := strings.SplitN(verified.Body.String(), ackMarker, 2)
	ackTail, _, ackFound := "", "", false
	if len(ackParts) == 2 {
		ackTail, _, ackFound = strings.Cut(ackParts[1], `"`)
	}
	recoveryParts := strings.SplitN(verified.Body.String(), `<ul id="security-recovery-codes" class="recovery-codes"><li><code>`, 2)
	recoveryTail, _, recoveryFound := "", "", false
	if len(recoveryParts) == 2 {
		recoveryTail, _, recoveryFound = strings.Cut(recoveryParts[1], `</code>`)
	}
	if !ackFound || !recoveryFound || ackTail == "" || recoveryTail == "" {
		t.Fatal("TOTP recovery page omitted the one-time acknowledgment or recovery key")
	}
	acknowledged := post(srv.handleUserRecoveryKeysAckPage, "/users/security/recovery-keys/ack", url.Values{
		"credential_type": {"totp"}, "acknowledgement_id": {ackTail}, "acknowledged": {"true"}, "recovery_keys_saved": {"on"},
	})
	if acknowledged.Code != http.StatusSeeOther {
		t.Fatalf("TOTP recovery acknowledgment status = %d, want 303: %s", acknowledged.Code, acknowledged.Body.String())
	}
	disabled := post(srv.handleUserTOTPDisablePage, "/users/security/2fa/disable", url.Values{
		"current_password": {"correct-horse-battery"}, "recovery_key": {recoveryTail},
	})
	if disabled.Code != http.StatusSeeOther {
		t.Fatalf("TOTP web disable with password and recovery key = %d, want 303: %s", disabled.Code, disabled.Body.String())
	}
}

func TestUserSecurityPageUsesRequestedLocaleForTitleAndNotice(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{Username: "security-locale", Email: "security-locale@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.authManager.GenerateToken(user)
	if err != nil {
		t.Fatal(err)
	}
	expiresAt := time.Now().Add(time.Hour)
	if _, err := srv.userService.CreateAPIToken(context.Background(), user.ID, users.CreateAPITokenRequest{Name: "localized session", Scope: "read", ExpiresAt: &expiresAt}); err != nil {
		t.Fatal(err)
	}
	for _, page := range []struct {
		path     string
		expected []string
	}{
		{path: "/users/security?lang=fr&password=updated", expected: []string{"Sécurité du compte", "Votre mot de passe a été mis à jour.", "Ce navigateur ne prend pas en charge les clés d’accès.", "Préférences de consentement enregistrées."}},
		{path: "/users/security/recovery?lang=fr", expected: []string{"Clés de récupération", "La régénération remplace toutes les clés existantes"}},
		{path: "/users/security/sessions?lang=fr", expected: []string{"Sessions du compte", "Adresse IP :", "Expire "}},
	} {
		request := httptest.NewRequest(http.MethodGet, page.path, nil)
		request.Header.Set("Accept", "text/html")
		request.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: token})
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		for _, expected := range page.expected {
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
				t.Fatalf("page %s missing %q (status %d)", page.path, expected, response.Code)
			}
		}
	}
}

func TestUserRecoveryPageRequiresAuthenticationAndShowsRemainingKeys(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{Username: "recovery-page", Email: "recovery-page@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.authManager.GenerateToken(user)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/users/security/recovery", nil)
	request.Header.Set("Accept", "text/html")
	request.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: token})
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Recovery keys") || !strings.Contains(response.Body.String(), `name="current_password"`) {
		t.Fatalf("recovery page response = %d %s", response.Code, response.Body.String())
	}
}

func TestUserEmailSettingsPageRendersAuthenticatedEmailControls(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{Username: "email-settings", Email: "email-settings@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.authManager.GenerateToken(user)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/users/settings/email", nil)
	request.Header.Set("Accept", "text/html")
	request.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: token})
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	for _, expected := range []string{"Email settings", "email-settings@example.test", "/users/settings/email/account", "/users/settings/email/notification/remove", "/api/v1/users/reauthenticate/passkey/challenge", "passkey_challenge_id", "Use account email for all notifications"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("email settings page missing %q (status %d): %s", expected, response.Code, response.Body.String())
		}
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/users/settings/email?lang=fr", nil)
	frenchRequest.Header.Set("Accept", "text/html")
	frenchRequest.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: token})
	frenchResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(frenchResponse, frenchRequest)
	if frenchResponse.Code != http.StatusOK || !strings.Contains(frenchResponse.Body.String(), "Paramètres de messagerie") || !strings.Contains(frenchResponse.Body.String(), "Nouvel e-mail du compte") {
		t.Fatalf("French email settings page = %d %s", frenchResponse.Code, frenchResponse.Body.String())
	}
}

func TestUserSecuritySessionsAPIListsAndRevokesOnlyOwnerSessions(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	owner, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "session-owner", Email: "session-owner@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	other, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "session-other", Email: "session-other@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.authManager.GenerateToken(owner)
	if err != nil {
		t.Fatal(err)
	}
	otherToken, err := srv.authManager.GenerateToken(other)
	if err != nil {
		t.Fatal(err)
	}
	ownerClaims, err := srv.authManager.ValidateToken(token)
	if err != nil {
		t.Fatal(err)
	}
	otherClaims, err := srv.authManager.ValidateToken(otherToken)
	if err != nil {
		t.Fatal(err)
	}
	request := func(user *users.User, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		ctx := context.WithValue(context.Background(), users.UserContextKey, user)
		claims := ownerClaims
		if user.ID == other.ID {
			claims = otherClaims
		}
		ctx = context.WithValue(ctx, users.ClaimsContextKey, claims)
		req := httptest.NewRequest(method, path, nil).WithContext(ctx)
		response := httptest.NewRecorder()
		srv.handleUserSecuritySessionsAPI(response, req)
		return response
	}
	const base = "/api/v1/users/security/sessions"
	list := request(owner, http.MethodGet, base+"?page=1&limit=10")
	var result struct {
		Data struct {
			Data []struct {
				SessionID string `json:"session_id"`
				Current   bool   `json:"current"`
				Source    string `json:"source"`
			} `json:"data"`
			Pagination struct {
				Page  int `json:"page"`
				Limit int `json:"limit"`
				Total int `json:"total"`
				Pages int `json:"pages"`
			} `json:"pagination"`
		} `json:"data"`
	}
	if list.Code != http.StatusOK || json.Unmarshal(list.Body.Bytes(), &result) != nil || len(result.Data.Data) != 1 {
		t.Fatalf("session list = %d %s", list.Code, list.Body.String())
	}
	item := result.Data.Data[0]
	if item.SessionID == "" || !item.Current || item.Source != "local" || result.Data.Pagination != (struct {
		Page  int `json:"page"`
		Limit int `json:"limit"`
		Total int `json:"total"`
		Pages int `json:"pages"`
	}{Page: 1, Limit: 10, Total: 1, Pages: 1}) {
		t.Fatalf("session list item or pagination = %#v, %#v", item, result.Data.Pagination)
	}
	if got := request(owner, http.MethodPost, base).Code; got != http.StatusMethodNotAllowed {
		t.Fatalf("sessions wrong method = %d, want 405", got)
	}
	if got := request(owner, http.MethodDelete, base+"/999999").Code; got != http.StatusNotFound {
		t.Fatalf("unknown session revoke = %d, want 404", got)
	}
	if got := request(other, http.MethodDelete, base+"/"+item.SessionID).Code; got != http.StatusNotFound {
		t.Fatalf("other user's session revoke = %d, want 404", got)
	}
	if got := request(owner, http.MethodDelete, base+"/"+item.SessionID).Code; got != http.StatusNoContent {
		t.Fatalf("owner session revoke = %d, want 204", got)
	}
	if got := request(owner, http.MethodDelete, base+"/"+item.SessionID).Code; got != http.StatusNotFound {
		t.Fatalf("revoked session retry = %d, want 404", got)
	}
	_ = token
	_ = otherToken
}

func TestUserSecurityAPIRejectsMissingAndAdministratorContexts(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	for _, user := range []*users.User{nil, {ID: 1, Username: "operator", IsAdmin: true}} {
		ctx := context.Background()
		if user != nil {
			ctx = context.WithValue(ctx, users.UserContextKey, user)
		}
		recorder := httptest.NewRecorder()
		srv.handleUserTOTPStatusAPI(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/users/security/2fa", nil).WithContext(ctx))
		if recorder.Code != http.StatusUnauthorized {
			t.Errorf("security status with user %#v = %d, want 401", user, recorder.Code)
		}
	}
}
