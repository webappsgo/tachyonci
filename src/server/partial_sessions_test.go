package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestPartialSessionStoresOnlyHashAndCanBeConsumedOnce(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), &audit.Config{Enabled: true})
	account, err := srv.adminService.CreatePrimary(context.Background(), srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "partial-session-admin", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create administrator: %v", err)
	}
	token, err := srv.createAdminPartialSession(context.Background(), account)
	if err != nil {
		t.Fatalf("create partial session: %v", err)
	}

	var storedHash string
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT token_hash FROM partial_sessions WHERE account_id = ?`, account.ID).Scan(&storedHash)
	}); err != nil {
		t.Fatalf("read partial session hash: %v", err)
	}
	hash := sha256.Sum256([]byte(token))
	if want := hex.EncodeToString(hash[:]); storedHash != want {
		t.Fatalf("stored partial token hash = %q, want SHA-256 %q", storedHash, want)
	}
	if storedHash == token {
		t.Fatal("partial session token was stored in plaintext")
	}

	claims, err := srv.validateAdminPartialSession(context.Background(), token)
	if err != nil || claims.AdminID != account.ID {
		t.Fatalf("validate partial session = (%v, %v)", claims, err)
	}
	consumed, err := srv.consumeAdminPartialSession(context.Background(), token, claims)
	if err != nil || !consumed {
		t.Fatalf("first partial session consumption = (%v, %v), want true", consumed, err)
	}
	consumed, err = srv.consumeAdminPartialSession(context.Background(), token, claims)
	if err != nil || consumed {
		t.Fatalf("replayed partial session consumption = (%v, %v), want false", consumed, err)
	}
	var count int
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action IN (?, ?) AND details NOT LIKE ?`, "audit.partial_session_token_issued", "audit.partial_session_token_consumed", "%"+token+"%").Scan(&count)
	}); err != nil {
		t.Fatalf("query partial-session audit events: %v", err)
	}
	if count != 2 {
		t.Fatalf("partial-session audit events without token disclosure = %d, want 2", count)
	}
}

func TestPartialSessionRejectsExpiredAndMismatchedIdentity(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	token := "opaque-partial-token"
	if err := srv.storePartialSession(ctx, token, "user", 7, time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("store partial session: %v", err)
	}

	active, err := srv.partialSessionActive(ctx, token, "user", 8, time.Now())
	if err != nil || active {
		t.Fatalf("partial session for mismatched user = (%v, %v), want false", active, err)
	}
	active, err = srv.partialSessionActive(ctx, token, "user", 7, time.Now().Add(2*time.Minute))
	if err != nil || active {
		t.Fatalf("expired partial session = (%v, %v), want false", active, err)
	}
}

func TestUserTOTPPageUsesShortLivedHttpOnlyPartialCookie(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodGet, "https://tachyonci.test/server/auth/2fa?lang=fr", nil)
	response := httptest.NewRecorder()
	srv.renderUserTOTPLogin(response, request, "opaque-partial-token", "", http.StatusOK)

	var partialCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == userPartialSessionCookieName {
			partialCookie = cookie
		}
	}
	if partialCookie == nil || partialCookie.Value != "opaque-partial-token" || partialCookie.Path != "/server/auth/" || partialCookie.MaxAge != 5*60 || !partialCookie.HttpOnly || !partialCookie.Secure || partialCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("partial-session cookie = %#v", partialCookie)
	}
	if strings.Contains(response.Body.String(), "opaque-partial-token") || strings.Contains(response.Body.String(), `name="partial_token"`) {
		t.Fatal("browser 2FA page exposed the partial token outside its HttpOnly cookie")
	}
	for _, expected := range []string{"Authentification à deux facteurs", "Code d’authentification", "Utiliser un code de récupération"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("user TOTP page missing localized text %q", expected)
		}
	}
}

func TestUserTOTPLoginConsumesCookiePartialSessionAndRejectsReplay(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "partial-user", Email: "partial-user@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	setup, err := srv.userTOTPService.StartTOTPSetup(ctx, user.ID, "correct-horse-battery")
	if err != nil {
		t.Fatalf("start TOTP setup: %v", err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatalf("decode TOTP secret: %v", err)
	}
	_, acknowledgementID, err := srv.userTOTPService.ConfirmTOTPSetupWithAcknowledgement(ctx, user.ID, testTOTPCode(secret, time.Now().Unix()/30))
	if err != nil {
		t.Fatalf("confirm TOTP setup: %v", err)
	}
	if err := srv.userTOTPService.AcknowledgeTOTPRecoveryCodesWithID(ctx, user.ID, acknowledgementID); err != nil {
		t.Fatalf("acknowledge recovery codes: %v", err)
	}
	partial, err := srv.newUserLoginChallengeSource(ctx, user, "oidc:login-provider")
	if err != nil {
		t.Fatalf("create user partial session: %v", err)
	}
	challengeClaims, ok := srv.parseUserLoginChallenge(partial)
	if !ok || challengeClaims.Source != "oidc:login-provider" {
		t.Fatalf("user challenge source = %q, valid=%t", challengeClaims.Source, ok)
	}
	page := httptest.NewRecorder()
	srv.renderUserTOTPLogin(page, httptest.NewRequest(http.MethodGet, "https://tachyonci.test/server/auth/2fa", nil), partial, "", http.StatusOK)
	var partialCookie *http.Cookie
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == userPartialSessionCookieName {
			partialCookie = cookie
		}
	}
	if partialCookie == nil {
		t.Fatal("user 2FA page did not issue a partial-session cookie")
	}

	submit := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://tachyonci.test/server/auth/2fa", nil)
		req.AddCookie(partialCookie)
		response := httptest.NewRecorder()
		srv.finishUserTOTPLogin(response, req, adminTOTPRequest{Code: testTOTPCode(secret, time.Now().Unix()/30)}, false, true)
		return response
	}
	var loginLog bytes.Buffer
	previousLogOutput := log.Writer()
	log.SetOutput(&loginLog)
	first := submit()
	log.SetOutput(previousLogOutput)
	if first.Code != http.StatusSeeOther || first.Header().Get("Location") != "/" {
		t.Fatalf("first 2FA completion = %d/%q, want redirect to /; server log: %s", first.Code, first.Header().Get("Location"), strings.TrimSpace(loginLog.String()))
	}
	var userSession, expiredPartial bool
	for _, cookie := range first.Result().Cookies() {
		userSession = userSession || cookie.Name == users.AuthCookieName && cookie.Value != ""
		expiredPartial = expiredPartial || cookie.Name == userPartialSessionCookieName && cookie.MaxAge < 0
	}
	if !userSession || !expiredPartial {
		t.Fatalf("successful 2FA cookies = %#v, want full user session and expired partial session", first.Result().Cookies())
	}
	var persistedSource string
	if err := srv.db.QueryRow(ctx, `SELECT source FROM user_sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 1`, user.ID).Scan(&persistedSource); err != nil || persistedSource != "oidc:login-provider" {
		t.Fatalf("completed external MFA source = %q, error = %v", persistedSource, err)
	}
	var lastLogin sql.NullInt64
	var failedAttempts int
	if err := srv.db.QueryRow(ctx, `SELECT last_login, failed_attempts FROM users WHERE id = ?`, user.ID).Scan(&lastLogin, &failedAttempts); err != nil {
		t.Fatalf("read completed login state: %v", err)
	}
	if !lastLogin.Valid || lastLogin.Int64 <= 0 || failedAttempts != 0 {
		t.Fatalf("completed login state = (last_login=%v, failed_attempts=%d)", lastLogin, failedAttempts)
	}
	var successfulLoginEvents int
	if err := srv.db.QueryRow(ctx, `SELECT COUNT(*) FROM user_activity WHERE user_id = ? AND event_type = 'login' AND result = 'success'`, user.ID).Scan(&successfulLoginEvents); err != nil {
		t.Fatalf("count successful login activity: %v", err)
	}
	if successfulLoginEvents != 1 {
		t.Fatalf("successful login activity count = %d, want 1", successfulLoginEvents)
	}

	replay := submit()
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed partial session status = %d, want 401", replay.Code)
	}
	for _, cookie := range replay.Result().Cookies() {
		if cookie.Name == users.AuthCookieName && cookie.Value != "" {
			t.Fatal("replayed partial session issued a user session")
		}
	}
}
