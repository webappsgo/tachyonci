package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestOperatorTokenAuthenticatesAdminAPIWithoutDatabase(t *testing.T) {
	operatorToken := "adm_0123456789abcdefghijklmnopqrstuv"
	middleware := NewMiddleware(nil, nil)
	middleware.SetOperatorTokenHash(sha256.Sum256([]byte(operatorToken)))
	called := false
	protected := middleware.RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		account := FromContext(r.Context())
		if account == nil || account.Username != "operator" || account.Role != "admin" || TokenScopeFromContext(r.Context()) != "full" {
			t.Errorf("operator request context = account %+v, scope %q", account, TokenScopeFromContext(r.Context()))
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/settings", nil)
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response := httptest.NewRecorder()
	protected.ServeHTTP(response, request)
	if !called || response.Code != http.StatusNoContent {
		t.Fatalf("operator request = called %t, status %d, body %s", called, response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/settings", nil)
	request.Header.Set("Authorization", "Bearer adm_00000000000000000000000000000000")
	response = httptest.NewRecorder()
	protected.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid operator token status = %d, want 401", response.Code)
	}
}

func TestClusterAPIKeyFailsClosedWithoutSharedDatabase(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("K", 64)
	middleware := NewMiddleware(nil, nil)
	middleware.SetDatabase(db)
	called := false
	protected := middleware.RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		account := FromContext(r.Context())
		if account == nil || account.ID != -2 || TokenScopeFromContext(r.Context()) != "full" {
			t.Errorf("cluster API key context = account %+v, scope %q", account, TokenScopeFromContext(r.Context()))
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/settings", nil)
	request.Header.Set("Authorization", "Bearer "+key)
	response := httptest.NewRecorder()
	protected.ServeHTTP(response, request)
	if called || response.Code != http.StatusUnauthorized {
		t.Fatalf("cluster key request without shared state = called %t, status %d, body %s", called, response.Code, response.Body.String())
	}
}

func TestAdminSessionAndRequestAuthenticationLifecycle(t *testing.T) {
	if _, err := NewSessionManager("short"); err == nil {
		t.Fatal("NewSessionManager accepted a short signing secret")
	}
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	secrets, _, err := db.InitializeGeneratedAppSecrets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	setupToken, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(db, users.NewService(db), tokenStore)
	account, err := service.CreatePrimary(context.Background(), setupToken, CreateRequest{Username: "root-admin", Password: "long-valid-password"})
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := NewSessionManager(strings.Repeat("s", 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions.SetDatabase(db)
	sessions.SetCookieSigningKey(secrets["cookie_signing_key"])
	session, err := sessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.SetOIDCSessionIdentity(session, "provider-session", "provider-subject"); err != nil {
		t.Fatalf("SetOIDCSessionIdentity() error = %v", err)
	}
	var storedHash string
	if err := db.QueryRow(context.Background(), "SELECT token_hash FROM admin_sessions WHERE admin_id = ?", account.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	gotHash := sha256.Sum256([]byte(session))
	if storedHash != hex.EncodeToString(gotHash[:]) || storedHash == session {
		t.Fatal("administrator session did not persist only the SHA-256 cookie hash")
	}
	claims, err := sessions.Validate(session)
	if err != nil || claims.AdminID != account.ID || claims.Subject != account.Username {
		t.Fatalf("Validate() = (%+v, %v)", claims, err)
	}
	rotated, expiresAt, err := sessions.Rotate(context.Background(), session, "127.0.0.1", "test-agent")
	if err != nil || !expiresAt.After(time.Now()) {
		t.Fatalf("Rotate() expiry = %v, error = %v", expiresAt, err)
	}
	if !expiresAt.Before(claims.ExpiresAt.Time) {
		t.Fatalf("idle refresh expiry %v reset or exceeded absolute expiry %v", expiresAt, claims.ExpiresAt.Time)
	}
	if _, err := sessions.Validate(session); err == nil {
		t.Fatal("Validate() accepted rotated administrator session")
	}
	rotatedClaims, err := sessions.Validate(rotated)
	if err != nil {
		t.Fatalf("Validate() rejected rotated administrator session: %v", err)
	}
	if !rotatedClaims.ExpiresAt.Equal(claims.ExpiresAt.Time) {
		t.Fatalf("rotation changed absolute administrator expiry: got %v, want %v", rotatedClaims.ExpiresAt, claims.ExpiresAt)
	}
	resigned, err := sessions.ResignCookie(rotated)
	if err != nil {
		t.Fatalf("ResignCookie() after session rotation: %v", err)
	}
	rotated = resigned
	var idpSID, idpSub string
	if err := db.QueryRow(context.Background(), "SELECT idp_sid, idp_sub FROM admin_sessions WHERE id = ?", rotatedClaims.ID).Scan(&idpSID, &idpSub); err != nil || idpSID != "provider-session" || idpSub != "provider-subject" {
		t.Fatalf("rotated administrator IdP identity = %q/%q, %v", idpSID, idpSub, err)
	}
	session = rotated
	if _, err := sessions.Validate(session + "invalid"); err == nil {
		t.Fatal("Validate() accepted a modified session token")
	}

	middleware := NewMiddleware(service, sessions)
	if got, err := middleware.Resolve(context.Background(), session); err != nil || got.ID != account.ID {
		t.Fatalf("Resolve(session) = (%+v, %v)", got, err)
	}
	if got, err := middleware.Resolve(context.Background(), account.SetupAPIToken); err != nil || got.ID != account.ID {
		t.Fatalf("Resolve(API token) = (%+v, %v)", got, err)
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/admin", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+account.SetupAPIToken)
	if got, err := middleware.AccountFromRequest(apiRequest); err != nil || got.ID != account.ID {
		t.Fatalf("AccountFromRequest() = (%+v, %v)", got, err)
	}
	if _, err := middleware.AccountFromRequest(httptest.NewRequest(http.MethodGet, "/api/admin", nil)); err == nil {
		t.Fatal("AccountFromRequest() accepted a request without an admin bearer token")
	}
	sessionRequest := httptest.NewRequest(http.MethodGet, "/admin", nil)
	sessionRequest.AddCookie(&http.Cookie{Name: AdminCookieName, Value: session})
	if got, err := middleware.SessionFromRequest(sessionRequest); err != nil || got.ID != account.ID {
		t.Fatalf("SessionFromRequest() = (%+v, %v)", got, err)
	}

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if got := FromContext(r.Context()); got == nil || got.ID != account.ID {
			t.Errorf("FromContext() = %+v", got)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	protected := middleware.RequireAdmin(next)
	response := httptest.NewRecorder()
	protected.ServeHTTP(response, apiRequest)
	if !called || response.Code != http.StatusNoContent {
		t.Fatalf("RequireAdmin(valid) = (%t, %d)", called, response.Code)
	}
	denied := httptest.NewRecorder()
	protected.ServeHTTP(denied, httptest.NewRequest(http.MethodGet, "/api/admin", nil))
	if denied.Code != http.StatusUnauthorized || !strings.Contains(denied.Body.String(), `"ok":false`) {
		t.Fatalf("RequireAdmin(anonymous) = %d %s", denied.Code, denied.Body.String())
	}
	if got := FromContext(WithContext(context.Background(), account)); got == nil || got.ID != account.ID {
		t.Fatalf("WithContext/FromContext() = %+v", got)
	}
}

func TestAdminSessionFailsAfterPasswordChangeTimestampAdvances(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	secrets, _, err := db.InitializeGeneratedAppSecrets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	setupToken, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(db, users.NewService(db), tokenStore)
	account, err := service.CreatePrimary(context.Background(), setupToken, CreateRequest{Username: "password-version", Password: "long-valid-password"})
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := NewSessionManager(strings.Repeat("s", 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions.SetDatabase(db)
	sessions.SetCookieSigningKey(secrets["cookie_signing_key"])
	session, err := sessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(context.Background(), `UPDATE admins SET password_changed_at = ? WHERE id = ?`, time.Now().UTC().Unix()+10, account.ID); err != nil {
		t.Fatalf("advance password change timestamp: %v", err)
	}
	if _, err := sessions.Validate(session); err == nil {
		t.Fatal("Validate() accepted a session older than password_changed_at")
	}
}

func TestRenamedAdminIssuersAcceptExistingSessions(t *testing.T) {
	manager, err := NewSessionManager(strings.Repeat("s", 32))
	if err != nil {
		t.Fatal(err)
	}
	account := &Account{ID: 1, Username: "admin", Role: "admin"}
	token, err := manager.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := manager.Validate(token)
	if err != nil {
		t.Fatalf("validate new admin session: %v", err)
	}
	if claims.Issuer != adminSessionIssuer {
		t.Fatalf("new admin session issuer = %q, error = %v", claims.Issuer, err)
	}

	now := time.Now()
	legacySession := Claims{AdminID: 1, Role: "admin", RegisteredClaims: jwt.RegisteredClaims{
		Issuer: legacyAdminSessionIssuer, Subject: "admin", ID: "legacy-session",
		IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
	}}
	legacyToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, legacySession).SignedString(manager.secret)
	if err != nil {
		t.Fatal(err)
	}
	legacyToken, err = signAdminSessionCookie(legacyToken, manager.cookieSigningKey)
	if err != nil {
		t.Fatal(err)
	}
	claims, err = manager.Validate(legacyToken)
	if err != nil {
		t.Fatalf("validate legacy admin session: %v", err)
	}
	if claims.Issuer != legacyAdminSessionIssuer {
		t.Fatalf("legacy admin session issuer = %q", claims.Issuer)
	}

	legacyPartial := PartialClaims{AdminID: 1, Username: "admin", Purpose: "totp", RegisteredClaims: jwt.RegisteredClaims{
		Issuer: legacyAdminPartialIssuer, ID: "legacy-partial",
		IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	}}
	legacyPartialToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, legacyPartial).SignedString(manager.secret)
	if err != nil {
		t.Fatal(err)
	}
	partialClaims, err := manager.ValidatePartial(legacyPartialToken)
	if err != nil {
		t.Fatalf("validate legacy partial session: %v", err)
	}
	if partialClaims.Issuer != legacyAdminPartialIssuer {
		t.Fatalf("legacy partial issuer = %q", partialClaims.Issuer)
	}
}

func TestPreviousAdminCookieSigningKeyValidatesOnlyDuringOverlapAndResigns(t *testing.T) {
	manager, err := NewSessionManager(strings.Repeat("s", 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := manager.Generate(&Account{ID: 1, Username: "admin", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	payload, _, err := verifyAdminSessionCookie(token, manager.cookieSigningKey, nil, time.Time{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	previous := []byte(strings.Repeat("p", 32))
	manager.SetPreviousCookieSigningKey(previous, time.Now().Add(time.Hour))
	oldToken, err := signAdminSessionCookie(payload, previous)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := manager.Validate(oldToken)
	if err != nil || !claims.CookieSignedWithPrevious {
		t.Fatalf("previous key validation = (%+v, %v)", claims, err)
	}
	currentToken, err := manager.ResignCookie(oldToken)
	if err != nil {
		t.Fatal(err)
	}
	claims, err = manager.Validate(currentToken)
	if err != nil || claims.CookieSignedWithPrevious {
		t.Fatalf("re-signed cookie validation = (%+v, %v)", claims, err)
	}
	manager.SetPreviousCookieSigningKey(previous, time.Now().Add(-time.Second))
	if _, err := manager.Validate(oldToken); err == nil {
		t.Fatal("expired previous signing key remained accepted")
	}
}

func TestAdminSessionActivityExtendsOnlyOnGETAndFailsOpenOnWriteError(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	secrets, _, err := db.InitializeGeneratedAppSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	setupToken, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(db, users.NewService(db), tokenStore)
	account, err := service.CreatePrimary(ctx, setupToken, CreateRequest{Username: "activity-admin", Password: "long-valid-password"})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewSessionManager(strings.Repeat("s", 32))
	if err != nil {
		t.Fatal(err)
	}
	manager.SetDatabase(db)
	manager.SetCookieSigningKey(secrets["cookie_signing_key"])
	manager.SetSessionLifetime(30*24*time.Hour, time.Hour, true)

	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			token, generateErr := manager.Generate(account)
			if generateErr != nil {
				t.Fatal(generateErr)
			}
			claims, validateErr := manager.Validate(token)
			if validateErr != nil {
				t.Fatal(validateErr)
			}
			old := time.Now().UTC().Unix() - 120
			if _, execErr := db.Exec(ctx, "UPDATE admin_sessions SET last_active = ? WHERE id = ?", old, claims.ID); execErr != nil {
				t.Fatal(execErr)
			}
			if _, validateErr = manager.ValidateForRequest(token, method); validateErr != nil {
				t.Fatalf("ValidateForRequest(%s) rejected session: %v", method, validateErr)
			}
			var got int64
			if scanErr := db.QueryRow(ctx, "SELECT last_active FROM admin_sessions WHERE id = ?", claims.ID).Scan(&got); scanErr != nil {
				t.Fatal(scanErr)
			}
			if got != old {
				t.Fatalf("%s wrote last_active during the request: got %d, want %d", method, got, old)
			}
			if method == http.MethodGet {
				if err := manager.FlushSessionActivity(ctx); err != nil {
					t.Fatal(err)
				}
				if err := db.QueryRow(ctx, "SELECT last_active FROM admin_sessions WHERE id = ?", claims.ID).Scan(&got); err != nil {
					t.Fatal(err)
				}
				if got <= old {
					t.Fatalf("flushed GET last_active = %d, want greater than %d", got, old)
				}
			}
		})
	}

	token, err := manager.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := manager.Validate(token)
	if err != nil {
		t.Fatal(err)
	}
	oldActivity := claims.IssuedAt.Unix() - 120
	if _, err := db.Exec(ctx, "UPDATE admin_sessions SET last_active = ? WHERE id = ?", oldActivity, claims.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "CREATE TRIGGER reject_admin_activity BEFORE UPDATE OF last_active ON admin_sessions BEGIN SELECT RAISE(ABORT, 'activity write blocked'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ValidateForRequest(token, http.MethodGet); err != nil {
		t.Fatalf("GET authentication failed when activity write failed: %v", err)
	}
	if err := manager.FlushSessionActivity(ctx); err == nil {
		t.Fatal("session activity flush succeeded despite rejected write")
	}
	var activity int64
	if err := db.QueryRow(ctx, "SELECT last_active FROM admin_sessions WHERE id = ?", claims.ID).Scan(&activity); err != nil {
		t.Fatal(err)
	}
	if activity != oldActivity {
		t.Fatalf("failed activity update changed last_active to %d, want unchanged %d", activity, oldActivity)
	}
	if _, err := db.Exec(ctx, "DROP TRIGGER reject_admin_activity"); err != nil {
		t.Fatal(err)
	}
	if err := manager.FlushSessionActivity(ctx); err != nil {
		t.Fatalf("flush retained session activity after recovery: %v", err)
	}
	if err := db.QueryRow(ctx, "SELECT last_active FROM admin_sessions WHERE id = ?", claims.ID).Scan(&activity); err != nil {
		t.Fatal(err)
	}
	if activity <= oldActivity {
		t.Fatalf("recovered activity flush = %d, want greater than %d", activity, oldActivity)
	}
}

func TestAdministratorSessionManagersRefreshRotatedCookieKeyRing(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, _, err := db.InitializeGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	setupToken, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(db, users.NewService(db), tokenStore)
	account, err := service.CreatePrimary(ctx, setupToken, CreateRequest{Username: "keyring-admin", Password: "long-valid-password"})
	if err != nil {
		t.Fatal(err)
	}
	first, err := NewSessionManager(strings.Repeat("s", 32))
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewSessionManager(strings.Repeat("s", 32))
	if err != nil {
		t.Fatal(err)
	}
	first.SetDatabase(db)
	second.SetDatabase(db)
	oldCookie, err := first.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	record, found, err := db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if err != nil || !found {
		t.Fatalf("read key record: found=%t error=%v", found, err)
	}
	now := time.Now().UTC()
	if _, err := db.RotateAppSecret(ctx, "cookie_signing_key", 32, record.Version, 7*24*time.Hour, `{"actor":"system","reason":"test","source":"local","started_at":"2026-12-15T12:00:00Z","rotation_id":"admin-test"}`, now); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Validate(oldCookie); err != nil {
		t.Fatalf("second manager rejected old cookie during overlap: %v", err)
	}
	newCookie, err := second.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Validate(newCookie); err != nil {
		t.Fatalf("first manager did not observe new cookie signing key: %v", err)
	}
}

func TestInvitedAdministratorRequiresPasswordChange(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service := NewService(db, users.NewService(db), NewSetupTokenStore(adminTempDir(t)))
	invited, err := service.CreateInvitedAccount(ctx, "invited-admin", "invited@example.test", "temporary-password", "admin")
	if err != nil {
		t.Fatalf("CreateInvitedAccount() error = %v", err)
	}
	if invited.PasswordChangedAt == 0 || !invited.MustChangePassword {
		t.Fatalf("invited account lifecycle = timestamp %d, must-change %t", invited.PasswordChangedAt, invited.MustChangePassword)
	}
	loggedIn, err := service.Login(ctx, "invited-admin", "temporary-password")
	if err != nil || !loggedIn.MustChangePassword {
		t.Fatalf("Login() = (%+v, %v), want a persisted forced-change flag", loggedIn, err)
	}
	if err := service.SetPasswordForRestrictedSession(ctx, invited.ID, "replacement-password"); err != nil {
		t.Fatalf("SetPasswordForRestrictedSession() error = %v", err)
	}
	updated, err := service.repo.GetByID(ctx, invited.ID)
	if err != nil || updated.MustChangePassword || updated.PasswordChangedAt == 0 {
		t.Fatalf("updated account = (%+v, %v), want cleared flag and timestamp", updated, err)
	}
	service.password.SetPasswordPolicy(users.PasswordPolicy{MinLength: 8, MaxAgeDays: 1})
	if _, err := db.Exec(ctx, "UPDATE admins SET password_changed_at = ? WHERE id = ?", time.Now().UTC().Add(-25*time.Hour).Unix(), invited.ID); err != nil {
		t.Fatal(err)
	}
	expired, err := service.Login(ctx, "invited-admin", "replacement-password")
	if err != nil || !expired.MustChangePassword {
		t.Fatalf("Login(expired password) = (%+v, %v), want forced change", expired, err)
	}
	service.password.SetPasswordPolicy(users.PasswordPolicy{MinLength: 8, HistoryCount: 2})
	if err := service.ChangePassword(ctx, invited.ID, "replacement-password", "fresh-password"); err != nil {
		t.Fatalf("ChangePassword(fresh) error = %v", err)
	}
	if err := service.ChangePassword(ctx, invited.ID, "fresh-password", "replacement-password"); !errors.Is(err, users.ErrPasswordRecentlyUsed) {
		t.Fatalf("ChangePassword(reused) error = %v, want password-history rejection", err)
	}
}

func TestAdminAPITokenScopesEnforceReadAndWriteRestrictions(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	setupToken, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(db, users.NewService(db), tokenStore)
	account, err := service.CreatePrimary(ctx, setupToken, CreateRequest{Username: "scope-admin", Password: "long-valid-password"})
	if err != nil {
		t.Fatal(err)
	}
	readToken, err := service.CreateAPIToken(ctx, account.ID, "read-only", "read", nil)
	if err != nil {
		t.Fatal(err)
	}
	writeToken, err := service.CreateAPIToken(ctx, account.ID, "read-write", "read-write", nil)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewSessionManager(strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	protected := NewMiddleware(service, manager).RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	check := func(token, method string) int {
		t.Helper()
		request := httptest.NewRequest(method, "/api/v1/server/administration/settings", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		protected.ServeHTTP(response, request)
		return response.Code
	}
	if got := check(readToken.Token, http.MethodGet); got != http.StatusNoContent {
		t.Fatalf("read token GET status = %d", got)
	}
	if got := check(readToken.Token, http.MethodPost); got != http.StatusForbidden {
		t.Fatalf("read token POST status = %d, want 403", got)
	}
	if got := check(writeToken.Token, http.MethodGet); got != http.StatusForbidden {
		t.Fatalf("read-write token admin GET status = %d, want 403", got)
	}
	if got := check(account.SetupAPIToken, http.MethodPost); got != http.StatusNoContent {
		t.Fatalf("global token POST status = %d", got)
	}
}
