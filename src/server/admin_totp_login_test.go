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

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestAdminTOTPLoginPageRendersForValidPartialSession(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account, err := srv.adminService.CreatePrimary(context.Background(), srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "totp-page-admin", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create administrator: %v", err)
	}
	partial, err := srv.createAdminPartialSession(context.Background(), account)
	if err != nil {
		t.Fatalf("generate partial session: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/2fa", nil)
	request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: partial})
	response := httptest.NewRecorder()
	srv.handleAdminTOTPLoginPage(response, request)

	body := response.Body.String()
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Fatalf("TOTP page status/cache/index headers = %d/%q/%q", response.Code, response.Header().Get("Cache-Control"), response.Header().Get("X-Robots-Tag"))
	}
	for _, want := range []string{"Two-factor authentication", `name="partial_token"`, partial, `name="csrf_token"`, "recovery"} {
		if !strings.Contains(body, want) {
			t.Errorf("TOTP page is missing %q", want)
		}
	}
	if strings.Contains(body, "correct-horse-battery") {
		t.Fatal("TOTP page exposed the administrator password")
	}
}

func TestAdminTOTPLoginPageExpiresInvalidPartialSession(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/auth/2fa", nil)
	request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "invalid-partial-session"})
	response := httptest.NewRecorder()
	srv.handleAdminTOTPLoginPage(response, request)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("invalid partial session redirect = %d/%q", response.Code, response.Header().Get("Location"))
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == admin.AdminCookieName && cookie.MaxAge < 0 {
			return
		}
	}
	t.Fatal("invalid partial session cookie was not expired")
}

func TestAdminTOTPLoginInvalidCodeIsAuditedAndPartialCanRetry(t *testing.T) {
	srv, account, _ := createEnabledTOTPAdminForLoginTest(t)
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), &audit.Config{Enabled: true})
	partial, err := srv.createAdminPartialSession(context.Background(), account)
	if err != nil {
		t.Fatalf("generate partial session: %v", err)
	}

	response := submitAdminTOTPLoginCode(srv, partial, "not-a-code")
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "The code or recovery key is invalid. Try again.") || strings.Contains(response.Body.String(), account.Username) {
		t.Fatalf("invalid TOTP response = %d %s", response.Code, response.Body.String())
	}
	if _, err := srv.adminSessions.ValidatePartial(partial); err != nil {
		t.Fatalf("invalid code consumed the retryable partial session: %v", err)
	}
	var failures int
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = ? AND details LIKE ?`, "admin.login_failed", "%reason=invalid_two_factor%").Scan(&failures)
	}); err != nil {
		t.Fatalf("count failed TOTP audit events: %v", err)
	}
	if failures != 1 {
		t.Fatalf("failed TOTP audit events = %d, want 1", failures)
	}
}

func TestAdminTOTPLoginConsumesPartialSessionAfterSuccess(t *testing.T) {
	srv, account, secret := createEnabledTOTPAdminForLoginTest(t)
	partial, err := srv.createAdminPartialSession(context.Background(), account)
	if err != nil {
		t.Fatalf("generate partial session: %v", err)
	}
	firstCode := testTOTPCode(secret, time.Now().Unix()/30)
	first := submitAdminTOTPLoginCode(srv, partial, firstCode)
	var firstBody struct {
		Data struct {
			Authenticated bool   `json:"authenticated"`
			Type          string `json:"type"`
			Token         string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &firstBody); err != nil {
		t.Fatalf("decode successful TOTP login: %v; body=%s", err, first.Body.String())
	}
	if first.Code != http.StatusOK || !firstBody.Data.Authenticated || firstBody.Data.Type != "admin" || !strings.HasPrefix(firstBody.Data.Token, "adm_") {
		t.Fatalf("successful TOTP login = %d %+v", first.Code, firstBody.Data)
	}

	// The next time step is accepted by the TOTP verifier, so this specifically
	// checks that the partial session itself cannot be replayed after success.
	replayCode := testTOTPCode(secret, time.Now().Unix()/30+1)
	replay := submitAdminTOTPLoginCode(srv, partial, replayCode)
	if replay.Code != http.StatusUnauthorized || strings.Contains(replay.Body.String(), `"authenticated":true`) || strings.Contains(replay.Body.String(), `"token":`) {
		t.Fatalf("replayed partial session response = %d %s", replay.Code, replay.Body.String())
	}
}

func createEnabledTOTPAdminForLoginTest(t *testing.T) (*Server, *admin.Account, []byte) {
	t.Helper()
	srv := newRouterIntegrationServer(t)
	account, err := srv.adminService.CreatePrimary(context.Background(), srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "totp-login-admin", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create administrator: %v", err)
	}
	setup, err := srv.adminService.StartTOTPSetup(context.Background(), account.ID, "correct-horse-battery")
	if err != nil {
		t.Fatalf("start TOTP setup: %v", err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatalf("decode TOTP secret: %v", err)
	}
	codes, acknowledgementID, err := srv.adminService.ConfirmTOTPSetupWithAcknowledgement(context.Background(), account.ID, testTOTPCode(secret, time.Now().Unix()/30))
	if err != nil {
		t.Fatalf("confirm TOTP setup: %v", err)
	}
	if err := srv.adminService.AcknowledgeTOTPRecoveryCodesWithID(context.Background(), account.ID, acknowledgementID); err != nil {
		t.Fatalf("acknowledge TOTP recovery codes: %v", err)
	}
	if len(codes) != 10 {
		t.Fatalf("generated recovery codes = %d, want 10", len(codes))
	}
	return srv, account, secret
}

func submitAdminTOTPLoginCode(srv *Server, partial, code string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"partial_token": partial, "code": code})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/2fa", strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	srv.handleAdminTOTPVerifyAPI(response, request)
	return response
}

func TestAdminTOTPLoginMethodAndFormCSRFRequirements(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	get := httptest.NewRecorder()
	srv.handleAdminTOTPVerifyAPI(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/2fa", nil))
	if get.Code != http.StatusMethodNotAllowed || get.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("TOTP API wrong-method status/Allow = %d/%q", get.Code, get.Header().Get("Allow"))
	}
	form := url.Values{"partial_token": {"invalid"}, "code": {"123456"}}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	srv.handleAdminTOTPVerifyAPI(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("form TOTP verification without CSRF = %d, want 403", response.Code)
	}
}
