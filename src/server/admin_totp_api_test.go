package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
)

func TestAdminTOTPLoginPageUsesRequestedLocale(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/auth/2fa?lang=fr", nil)
	response := httptest.NewRecorder()
	srv.renderAdminTOTPLogin(response, request, "partial-session", "", http.StatusOK)
	for _, expected := range []string{"Authentification à deux facteurs", "Code d’authentification", "Vérifier et se connecter", "Utiliser un code de récupération"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("administrator TOTP page missing %q (status %d)", expected, response.Code)
		}
	}
}

func TestAdminTOTPSecurityAPILifecycle(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.MFA.Enabled = true
	srv.config.Server.MFA.Methods = []string{"totp", "passkey"}
	setupToken := srv.TakeSetupTokenForConsole()
	account, err := srv.adminService.CreatePrimary(context.Background(), setupToken, admin.CreateRequest{
		Username: "totp-operator", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	apiToken, err := srv.adminService.CreateLoginAPIToken(context.Background(), account.ID)
	if err != nil {
		t.Fatal(err)
	}

	request := func(path, method, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+apiToken.Token)
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, req)
		return response
	}
	base := "/api/v1/server/administration/totp-operator/profile/security"
	noMFACodes := request(base+"/totp/recovery-keys", http.MethodPost, `{"current_password":"correct-horse-battery"}`)
	var noMFARecovery struct {
		Data struct {
			Keys []string `json:"recovery_keys"`
		} `json:"data"`
	}
	if noMFACodes.Code != http.StatusOK || json.Unmarshal(noMFACodes.Body.Bytes(), &noMFARecovery) != nil || len(noMFARecovery.Data.Keys) != 10 {
		t.Fatalf("password-only recovery-key regeneration without MFA = %d %s", noMFACodes.Code, noMFACodes.Body.String())
	}
	if response := request(base, http.MethodPost, "{}"); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("security status wrong method = %d, want 405", response.Code)
	}
	if response := request(base+"/totp/setup", http.MethodGet, ""); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("TOTP setup wrong method = %d, want 405", response.Code)
	}
	if response := request(base+"/totp/setup", http.MethodPost, "{"); response.Code != http.StatusBadRequest {
		t.Fatalf("malformed setup request = %d, want 400", response.Code)
	}
	if response := request(base+"/totp/setup", http.MethodPost, `{"password":"wrong-password"}`); response.Code != http.StatusBadRequest {
		t.Fatalf("setup with invalid password = %d, want 400", response.Code)
	}

	response := request(base+"/totp/setup", http.MethodPost, `{"password":"correct-horse-battery"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("start setup = %d %s", response.Code, response.Body.String())
	}
	var setup struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &setup); err != nil || setup.Data.Secret == "" {
		t.Fatalf("setup secret response = %q, %v", response.Body.String(), err)
	}
	if response := request(base+"/totp/verify", http.MethodPost, `{"code":"000000"}`); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid TOTP confirmation = %d, want 400", response.Code)
	}

	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Data.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code := testTOTPCode(secret, time.Now().Unix()/30)
	response = request(base+"/totp/verify", http.MethodPost, `{"code":"`+code+`"}`)
	var verification struct {
		Data struct {
			AcknowledgementID string   `json:"acknowledgement_id"`
			RecoveryKeys      []string `json:"recovery_keys"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &verification) != nil || verification.Data.AcknowledgementID == "" || !strings.Contains(response.Body.String(), "recovery_keys") {
		t.Fatalf("confirm TOTP setup = %d %s", response.Code, response.Body.String())
	}
	acknowledgementPath := "/api/v1/server/administration/totp-operator/profile/security/recovery-keys/ack"
	if response := request(acknowledgementPath, http.MethodPost, `{"acknowledged":true}`); response.Code != http.StatusBadRequest {
		t.Fatalf("acknowledgment without its one-time ID = %d, want 400", response.Code)
	}
	response = request(acknowledgementPath, http.MethodPost, `{"acknowledgement_id":"`+verification.Data.AcknowledgementID+`","acknowledged":true}`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"acknowledged":true`) {
		t.Fatalf("acknowledge recovery codes = %d %s", response.Code, response.Body.String())
	}
	if response := request(acknowledgementPath, http.MethodPost, `{"acknowledgement_id":"`+verification.Data.AcknowledgementID+`","acknowledged":true}`); response.Code != http.StatusBadRequest {
		t.Fatalf("replayed recovery acknowledgment = %d, want 400", response.Code)
	}
	response = request(base, http.MethodGet, "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"totp_enabled":true`) {
		t.Fatalf("security status = %d %s", response.Code, response.Body.String())
	}
	if response := request(base+"/totp/recovery-keys", http.MethodPost, `{"current_password":"wrong-password","totp_code":"`+testTOTPCode(secret, time.Now().Unix()/30)+`"}`); response.Code != http.StatusUnauthorized {
		t.Fatalf("recovery-key regeneration with incorrect password = %d, want 401", response.Code)
	}
	if response := request(base+"/totp/recovery-keys", http.MethodPost, `{"current_password":"correct-horse-battery"}`); response.Code != http.StatusUnauthorized {
		t.Fatalf("recovery-key regeneration without second factor = %d, want 401", response.Code)
	}
	regenerated := request(base+"/totp/recovery-keys", http.MethodPost, `{"current_password":"correct-horse-battery","totp_code":"`+testTOTPCode(secret, time.Now().Unix()/30)+`"}`)
	var recovery struct {
		Data struct {
			Keys []string `json:"recovery_keys"`
		} `json:"data"`
	}
	if regenerated.Code != http.StatusOK || json.Unmarshal(regenerated.Body.Bytes(), &recovery) != nil || len(recovery.Data.Keys) != 10 {
		t.Fatalf("recovery-key regeneration = %d %s", regenerated.Code, regenerated.Body.String())
	}
	if len(verification.Data.RecoveryKeys) != 10 || srv.adminService.ConsumeRecoveryCode(context.Background(), account.ID, verification.Data.RecoveryKeys[0]) {
		t.Fatal("regeneration did not replace the previously issued recovery keys")
	}
	if response := request(base+"/totp/disable", http.MethodPost, `{"current_password":"wrong-password","totp_code":"invalid"}`); response.Code != http.StatusUnauthorized {
		t.Fatalf("disable with invalid password = %d, want 401", response.Code)
	}
	if response := request(base+"/totp/disable", http.MethodPost, `{"current_password":"correct-horse-battery"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("disable without a second factor = %d, want 422", response.Code)
	}
	if response := request(base+"/totp/disable", http.MethodPost, `{"current_password":"correct-horse-battery","totp_code":"000000","recovery_key":"unused"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("disable with two second factors = %d, want 422", response.Code)
	}
	response = request(base+"/totp/disable", http.MethodPost, `{"current_password":"correct-horse-battery","totp_code":"`+testTOTPCode(secret, time.Now().Unix()/30)+`"}`)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "MFA_REQUIRED") {
		t.Fatalf("disable final allowed factor = %d %s", response.Code, response.Body.String())
	}
	session, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatalf("generate admin browser session: %v", err)
	}
	csrf, err := srv.csrfManager.GenerateToken("admin:" + session)
	if err != nil {
		t.Fatalf("generate admin page CSRF token: %v", err)
	}
	templateSource, err := templatesFS.ReadFile("template/admin/security.tmpl")
	if err != nil || !strings.Contains(string(templateSource), "/profile/security/totp/disable") || !strings.Contains(string(templateSource), `name="current_password"`) {
		t.Fatalf("embedded admin security template does not contain the TOTP disable form: %v", err)
	}
	pageStatus, err := srv.adminService.GetSecurityStatus(context.Background(), account.ID)
	if err != nil {
		t.Fatal(err)
	}
	directPage := httptest.NewRecorder()
	srv.renderAdminSecurityPage(directPage, httptest.NewRequest(http.MethodGet, "/server/administration/totp-operator/profile/security", nil), account.Username, pageStatus, adminSecurityPageData{}, http.StatusOK)
	if !strings.Contains(directPage.Body.String(), "/profile/security/totp/disable") {
		t.Fatalf("direct admin security template rendering omitted the disable action: %s", directPage.Body.String())
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/totp-operator/profile/security", nil)
	pageRequest.Header.Set("Accept", "text/html")
	pageRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	apiCookieOnly := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/totp-operator/profile/security", nil)
	apiCookieOnly.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	apiCookieOnlyResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(apiCookieOnlyResponse, apiCookieOnly)
	if apiCookieOnlyResponse.Code != http.StatusUnauthorized {
		t.Fatalf("administrator profile API accepted a browser session without a bearer token: %d", apiCookieOnlyResponse.Code)
	}
	pageAccount, err := srv.adminMiddleware.SessionFromRequest(pageRequest)
	if err != nil || pageAccount.ID != account.ID {
		t.Fatalf("administrator security page session = %+v, %v", pageAccount, err)
	}
	if _, err := srv.adminService.GetSecurityStatus(pageRequest.Context(), pageAccount.ID); err != nil {
		t.Fatalf("administrator security page status: %v", err)
	}
	directHandlerPage := httptest.NewRecorder()
	srv.handleAdminSecurityPage(directHandlerPage, pageRequest)
	if !strings.Contains(directHandlerPage.Body.String(), "/profile/security/totp/disable") {
		t.Fatalf("direct admin security handler omitted the disable action: %s", directHandlerPage.Body.String())
	}
	pageResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(pageResponse, pageRequest)
	for _, expected := range []string{"/server/administration/totp-operator/profile/security/totp/disable", "/server/administration/totp-operator/profile/security/totp/recovery-keys", "/server/administration/totp-operator/profile/security/reauthenticate/passkey/challenge", `name="current_password"`, `name="totp_code"`, `name="recovery_key"`} {
		if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), expected) {
			t.Fatalf("admin security page missing %q (status %d): %s", expected, pageResponse.Code, pageResponse.Body.String())
		}
	}
	frenchPageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/totp-operator/profile/security?lang=fr", nil)
	frenchPageRequest.Header.Set("Accept", "text/html")
	frenchPageRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	frenchPage := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(frenchPage, frenchPageRequest)
	for _, expected := range []string{`<html lang="fr"`, "Sécurité du compte", "Désactiver l’authentification à deux facteurs"} {
		if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), expected) {
			t.Fatalf("French administrator security page missing %q (status %d): %s", expected, frenchPage.Code, frenchPage.Body.String())
		}
	}
	recoveryForm := "current_password=correct-horse-battery&totp_code=" + testTOTPCode(secret, time.Now().Unix()/30) + "&csrf_token=" + csrf
	recoveryRequest := httptest.NewRequest(http.MethodPost, "/server/administration/totp-operator/profile/security/totp/recovery-keys", strings.NewReader(recoveryForm))
	recoveryRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recoveryRequest.Header.Set("Accept", "text/html")
	recoveryRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	recoveryRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	recoveryResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(recoveryResponse, recoveryRequest)
	if recoveryResponse.Code != http.StatusOK || !strings.Contains(recoveryResponse.Body.String(), "recovery-codes") || strings.Count(recoveryResponse.Body.String(), "<li><code>") != 10 {
		t.Fatalf("CSRF-protected admin recovery-key regeneration form = %d %s", recoveryResponse.Code, recoveryResponse.Body.String())
	}
	form := "current_password=correct-horse-battery&totp_code=" + testTOTPCode(secret, time.Now().Unix()/30) + "&csrf_token=" + csrf
	webRequest := httptest.NewRequest(http.MethodPost, "/server/administration/totp-operator/profile/security/totp/disable", strings.NewReader(form))
	webRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	webRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	webRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	webResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(webResponse, webRequest)
	if webResponse.Code != http.StatusConflict || !strings.Contains(webResponse.Body.String(), "Authenticator app verification is enabled.") {
		t.Fatalf("CSRF-protected admin TOTP disable form allowed removal of the last factor: %d %s", webResponse.Code, webResponse.Body.String())
	}
}

func testTOTPCode(secret []byte, counter int64) string {
	mac := hmac.New(sha1.New, secret)
	var message [8]byte
	for index := range message {
		message[len(message)-1-index] = byte(counter >> (8 * index))
	}
	_, _ = mac.Write(message[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 0x0f
	value := (uint32(digest[offset])&0x7f)<<24 |
		uint32(digest[offset+1])<<16 |
		uint32(digest[offset+2])<<8 |
		uint32(digest[offset+3])
	return fmt.Sprintf("%06d", value%1_000_000)
}
