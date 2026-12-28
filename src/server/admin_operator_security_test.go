package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestAdminOperatorSecurityPageRegeneratesTokenWithPasswordAndAudit(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	setupToken := srv.TakeSetupTokenForConsole()
	account, err := srv.adminService.CreatePrimary(context.Background(), setupToken, admin.CreateRequest{Username: "operator-admin", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	session, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), &audit.Config{Enabled: true})
	initial, initialHash, err := config.RotateOperatorToken()
	if err != nil {
		t.Fatal(err)
	}
	srv.setOperatorTokenHash(initialHash)
	if len(initial) != 36 {
		t.Fatalf("initial operator token length = %d", len(initial))
	}

	get := httptest.NewRequest(http.MethodGet, "/server/administration/security", nil)
	get.Header.Set("Accept", "text/html")
	get.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	getResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "adm_••••") || strings.Contains(getResponse.Body.String(), initial) {
		t.Fatalf("security page status/token masking failed: status %d", getResponse.Code)
	}
	frenchGet := httptest.NewRequest(http.MethodGet, "/server/administration/security", nil)
	frenchGet.Header.Set("Accept", "text/html")
	frenchGet.Header.Set("Accept-Language", "fr")
	frenchGet.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	frenchResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(frenchResponse, frenchGet)
	if frenchResponse.Code != http.StatusOK || !strings.Contains(frenchResponse.Body.String(), "Sécurité du serveur") || !strings.Contains(frenchResponse.Body.String(), "Contrôles de sécurité") {
		t.Fatalf("French security page = %d %s", frenchResponse.Code, frenchResponse.Body.String())
	}
	for _, expectedLink := range []string{
		"/server/administration/security/auth",
		"/server/administration/security/tokens",
		"/server/administration/security/ratelimit",
		"/server/administration/security/firewall",
		"/server/administration/security/allowlist",
		"/server/security/policy",
	} {
		if !strings.Contains(getResponse.Body.String(), expectedLink) {
			t.Errorf("security overview is missing %s", expectedLink)
		}
	}
	var csrf *http.Cookie
	for _, cookie := range getResponse.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			csrf = cookie
		}
	}
	if csrf == nil {
		t.Fatal("security page did not issue a CSRF cookie")
	}

	post := func(password string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{"action": {"regenerate"}, "current_password": {password}, "csrf_token": {csrf.Value}}
		request := httptest.NewRequest(http.MethodPost, "/server/administration/security/token/regenerate", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
		request.AddCookie(csrf)
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		return response
	}
	invalid := post("wrong-password")
	if invalid.Code != http.StatusUnauthorized || !strings.Contains(invalid.Body.String(), "current administrator password is incorrect") {
		t.Fatalf("invalid password rotation status = %d", invalid.Code)
	}
	valid := post("correct-horse-battery")
	if valid.Code != http.StatusOK || strings.Contains(valid.Body.String(), initial) {
		t.Fatalf("valid password rotation status or old-token revocation failed: status %d", valid.Code)
	}
	var newToken string
	secretData, err := os.ReadFile(filepath.Join(configDirForServerTest(t), "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	newToken = regexp.MustCompile(`adm_[A-Za-z0-9]{32}`).FindString(valid.Body.String())
	if newToken == "" || newToken == initial || !strings.Contains(string(secretData), newToken) || strings.Count(valid.Body.String(), newToken) != 1 {
		t.Fatal("replacement token was not persisted and displayed exactly once")
	}
	serverData, err := os.ReadFile(filepath.Join(configDirForServerTest(t), "server.yml"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), newToken) {
		t.Fatal("operator token was copied to server.yml")
	}
	oldRequest := httptest.NewRequest(http.MethodGet, "/debug/memory", nil)
	oldRequest.Header.Set("Authorization", "Bearer "+initial)
	oldResponse := httptest.NewRecorder()
	srv.requireOperatorToken(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(oldResponse, oldRequest)
	if oldResponse.Code != http.StatusUnauthorized {
		t.Fatalf("previous token status = %d, want 401", oldResponse.Code)
	}
	newRequest := httptest.NewRequest(http.MethodGet, "/debug/memory", nil)
	newRequest.Header.Set("Authorization", "Bearer "+newToken)
	newResponse := httptest.NewRecorder()
	srv.requireOperatorToken(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(newResponse, newRequest)
	if newResponse.Code != http.StatusNoContent {
		t.Fatalf("replacement token status = %d, want 204", newResponse.Code)
	}
	var eventCount int
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = ?`, "security.operator_token_regenerated").Scan(&eventCount)
	}); err != nil || eventCount != 1 {
		t.Fatalf("operator token audit count = %d, err=%v", eventCount, err)
	}
}

func TestOperatorTokenRotationReauthenticatesAndRevokesOperatorSessions(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	setupToken := srv.TakeSetupTokenForConsole()
	account, err := srv.adminService.CreatePrimary(context.Background(), setupToken, admin.CreateRequest{Username: "operator-session-admin", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	initial, initialHash, err := config.RotateOperatorToken()
	if err != nil {
		t.Fatal(err)
	}
	srv.setOperatorTokenHash(initialHash)
	operatorSession, err := srv.adminSessions.GenerateWithMetadata(account, "server_token", "192.0.2.5", "operator-session-test")
	if err != nil {
		t.Fatal(err)
	}
	passwordSession, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRequest(http.MethodGet, "/server/administration/security", nil)
	get.Header.Set("Accept", "text/html")
	get.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: operatorSession})
	getResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `name="server_token"`) || strings.Contains(getResponse.Body.String(), `name="current_password"`) {
		t.Fatalf("operator-session security page = %d: %s", getResponse.Code, getResponse.Body.String())
	}
	var csrf *http.Cookie
	for _, cookie := range getResponse.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			csrf = cookie
		}
	}
	if csrf == nil {
		t.Fatal("operator-session security page did not issue a CSRF cookie")
	}
	post := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{"action": {"regenerate"}, "server_token": {token}, "csrf_token": {csrf.Value}}
		request := httptest.NewRequest(http.MethodPost, "/server/administration/security/token/regenerate", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: operatorSession})
		request.AddCookie(csrf)
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		return response
	}
	invalid := post("wrong-operator-token")
	if invalid.Code != http.StatusUnauthorized || !strings.Contains(invalid.Body.String(), "current administrator password is incorrect") {
		t.Fatalf("invalid operator-token reauthentication = %d", invalid.Code)
	}
	response := post(initial)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), initial) {
		t.Fatalf("operator-session token rotation = %d: %s", response.Code, response.Body.String())
	}
	if _, err := srv.adminSessions.Validate(operatorSession); err == nil {
		t.Fatal("operator-token-authenticated admin session remained active after rotation")
	}
	if _, err := srv.adminSessions.Validate(passwordSession); err != nil {
		t.Fatalf("password-authenticated admin session was revoked: %v", err)
	}
	oldRequest := httptest.NewRequest(http.MethodGet, "/debug/memory", nil)
	oldRequest.Header.Set("Authorization", "Bearer "+initial)
	oldResponse := httptest.NewRecorder()
	srv.requireOperatorToken(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(oldResponse, oldRequest)
	if oldResponse.Code != http.StatusUnauthorized {
		t.Fatalf("previous operator token status = %d, want 401", oldResponse.Code)
	}
}

func configDirForServerTest(t *testing.T) string {
	t.Helper()
	path := os.Getenv("CONFIG_DIR")
	if path == "" {
		t.Fatal("CONFIG_DIR was not set by the server test fixture")
	}
	return path
}
