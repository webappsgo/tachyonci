package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestPrimaryRecoveryPreservesAccountAndRegularUsers(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	passwordService := users.NewService(db)
	regular, err := passwordService.Register(ctx, &users.CreateUserRequest{
		Username: "regular", Email: "regular@example.test", Password: "regular-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	initialToken, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(db, passwordService, tokenStore)
	primary, err := service.CreatePrimary(ctx, initialToken, CreateRequest{
		Username: "steward", Password: "old-primary-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	oldProfileToken, err := service.CreateAPIToken(ctx, primary.ID, "profile", "global", nil)
	if err != nil {
		t.Fatal(err)
	}

	recoveryToken, err := service.BeginPrimaryRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(recoveryToken) != 32 || !service.PrimaryRecoveryPending() {
		t.Fatalf("recovery token/pending = (%q, %t), want 32 hex chars and pending", recoveryToken, service.PrimaryRecoveryPending())
	}
	storedHash, err := os.ReadFile(tokenStore.path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(storedHash), recoveryToken) || !strings.HasPrefix(string(storedHash), "recovery:credentials:") || !tokenStore.Verify(recoveryToken) {
		t.Fatal("setup-token file must store the scoped recovery token hash")
	}
	if _, err := service.Login(ctx, primary.Username, "old-primary-password"); !errorsIsInvalidCredentials(err) {
		t.Fatalf("Login with old password error = %v, want invalid credentials", err)
	}
	if _, err := service.AuthenticateAPIToken(ctx, primary.SetupAPIToken); err != nil {
		t.Fatalf("setup-issued administrator API token changed before credential recovery: %v", err)
	}
	if _, err := NewMiddleware(service, nil).Resolve(ctx, primary.SetupAPIToken); !errorsIsInvalidCredentials(err) {
		t.Fatalf("primary API token during recovery = %v, want generic credential failure", err)
	}
	sessions, err := NewSessionManager("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	session, err := sessions.Generate(primary)
	if err != nil {
		t.Fatal(err)
	}
	sessionRequest := httptest.NewRequest("GET", "/server", nil)
	sessionRequest.AddCookie(&http.Cookie{Name: AdminCookieName, Value: session})
	if _, err := NewMiddleware(service, sessions).SessionFromRequest(sessionRequest); !errorsIsInvalidCredentials(err) {
		t.Fatalf("primary session during recovery = %v, want generic credential failure", err)
	}

	recovered, err := service.CompletePrimaryRecovery(ctx, recoveryToken, "new-primary-password")
	if err != nil {
		t.Fatal(err)
	}
	if recovered.ID != primary.ID || recovered.Username != primary.Username || recovered.SetupAPIToken == "" || recovered.PasswordChangedAt == 0 || recovered.MustChangePassword {
		t.Fatalf("recovered primary = %+v, want same account and a new API token", recovered)
	}
	if !service.PrimaryRecoveryPending() || !service.VerifySetupToken(recoveryToken) {
		t.Fatal("recovery marker and token must remain active until server sessions are revoked")
	}
	if _, err := service.Login(ctx, primary.Username, "new-primary-password"); !errorsIsInvalidCredentials(err) {
		t.Fatalf("primary login before recovery finalization = %v, want generic credential failure", err)
	}
	if err := service.FinalizePrimaryRecovery(); err != nil {
		t.Fatal(err)
	}
	if service.PrimaryRecoveryPending() || service.VerifySetupToken(recoveryToken) {
		t.Fatal("recovery marker or token remained active after completion")
	}
	if _, err := os.Stat(tokenStore.path); !os.IsNotExist(err) {
		t.Fatalf("scoped recovery token stat error = %v, want not-exist", err)
	}
	if loggedIn, err := service.Login(ctx, primary.Username, "new-primary-password"); err != nil || loggedIn.ID != primary.ID {
		t.Fatalf("Login with new password = (%+v, %v)", loggedIn, err)
	}
	if _, err := service.AuthenticateAPIToken(ctx, recovered.SetupAPIToken); err != nil {
		t.Fatalf("AuthenticateAPIToken(new profile token) error = %v", err)
	}
	if _, err := service.AuthenticateAPIToken(ctx, oldProfileToken.Token); err == nil {
		t.Fatal("replaced profile token remained valid after recovery")
	}
	var profileTokens int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile'`, primary.ID).Scan(&profileTokens); err != nil {
		t.Fatal(err)
	}
	if profileTokens != 1 {
		t.Fatalf("profile token count after recovery = %d, want exactly one", profileTokens)
	}
	if _, err := passwordService.GetByID(ctx, regular.ID); err != nil {
		t.Fatalf("regular user was not preserved: %v", err)
	}
	var adminCount, regularCount int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM admins`).Scan(&adminCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&regularCount); err != nil {
		t.Fatal(err)
	}
	if adminCount != 1 || regularCount != 1 {
		t.Fatalf("account counts = (%d admins, %d users), want (1, 1)", adminCount, regularCount)
	}
}

func TestPrimaryRecoveryRejectsMissingMarkerAndInvalidToken(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service := NewService(db, users.NewService(db), NewSetupTokenStore(adminTempDir(t)))
	if service.PrimaryRecoveryPending() {
		t.Fatal("recovery was pending without a marker or primary account")
	}
	if _, err := service.CompletePrimaryRecovery(ctx, "invalid", "a-valid-password"); err != ErrSetupUnavailable {
		t.Fatalf("CompletePrimaryRecovery() error = %v, want setup unavailable", err)
	}
}

func TestResetPrimaryMFALeavesLegacyRowsUntouched(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	setupToken, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(db, users.NewService(db), tokenStore)
	primary, err := service.CreatePrimary(ctx, setupToken, CreateRequest{Username: "steward", Password: "old-primary-password"})
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE admin_totp_secrets (admin_id INTEGER PRIMARY KEY, secret TEXT NOT NULL DEFAULT '', pending_secret TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 0, recovery_acknowledged INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE admin_totp_recovery_codes (admin_id INTEGER NOT NULL, code_hash TEXT NOT NULL, used_at INTEGER, created_at INTEGER NOT NULL, PRIMARY KEY (admin_id, code_hash))`,
		`CREATE TABLE admin_totp_setup_acknowledgements (admin_id INTEGER PRIMARY KEY, acknowledgement_hash TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL, used_at INTEGER)`,
		`CREATE TABLE admin_passkeys (credential_hash TEXT PRIMARY KEY, credential_id TEXT NOT NULL, admin_id INTEGER NOT NULL, rp_id TEXT NOT NULL, name TEXT NOT NULL, credential_json TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, last_used INTEGER)`,
		`CREATE TABLE admin_webauthn_users (admin_id INTEGER NOT NULL, rp_id TEXT NOT NULL, user_handle TEXT NOT NULL, PRIMARY KEY (admin_id, rp_id), UNIQUE(rp_id, user_handle))`,
		`CREATE TABLE admin_webauthn_challenges (challenge_hash TEXT PRIMARY KEY, admin_id INTEGER NOT NULL DEFAULT 0, purpose TEXT NOT NULL, rp_id TEXT NOT NULL, session_data TEXT NOT NULL, expires_at INTEGER NOT NULL)`,
	} {
		if _, err := db.Exec(ctx, statement); err != nil {
			t.Fatalf("create legacy MFA fixture: %v", err)
		}
	}
	for _, query := range []string{
		`INSERT INTO admin_totp_secrets (admin_id, secret, pending_secret, enabled, recovery_acknowledged) VALUES (?, 'totp', 'pending', 1, 1)`,
		`INSERT INTO admin_totp_recovery_codes (admin_id, code_hash, created_at) VALUES (?, 'recovery', 1)`,
		`INSERT INTO admin_totp_setup_acknowledgements (admin_id, acknowledgement_hash, expires_at) VALUES (?, 'ack', 9999999999)`,
		`INSERT INTO admin_passkeys (credential_hash, credential_id, admin_id, rp_id, name, credential_json, enabled, created_at) VALUES ('primary-passkey', 'credential', ?, 'example.test', 'key', '{}', 1, 1)`,
		`INSERT INTO admin_webauthn_users (admin_id, rp_id, user_handle) VALUES (?, 'example.test', 'primary-handle')`,
		`INSERT INTO admin_webauthn_challenges (challenge_hash, admin_id, purpose, rp_id, session_data, expires_at) VALUES ('primary-challenge', ?, 'login', 'example.test', '{}', 9999999999)`,
	} {
		if _, err := db.Exec(ctx, query, primary.ID); err != nil {
			t.Fatalf("insert primary MFA fixture: %v", err)
		}
	}
	if _, err := db.Exec(ctx, `INSERT INTO admin_totp_secrets (admin_id, secret, enabled) VALUES (999, 'unrelated', 1)`); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`INSERT INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('admin', ?, 'admin.example', 'admin-handle')`,
		`INSERT INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('user', ?, 'user.example', 'user-handle')`,
	} {
		if _, err := db.Exec(ctx, query, primary.ID); err != nil {
			t.Fatalf("insert shared WebAuthn user fixture: %v", err)
		}
	}
	if err := service.ResetPrimaryMFA(ctx); err != nil {
		t.Fatalf("ResetPrimaryMFA() error = %v", err)
	}
	for _, table := range []string{"admin_totp_secrets", "admin_totp_recovery_codes", "admin_totp_setup_acknowledgements", "admin_passkeys", "admin_webauthn_users", "admin_webauthn_challenges"} {
		var count int
		if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM "+table+" WHERE admin_id = ?", primary.ID).Scan(&count); err != nil {
			t.Fatalf("count primary records in %s: %v", table, err)
		}
		if count != 1 {
			t.Errorf("legacy MFA table %s has %d primary rows after reset, want 1 untouched row", table, count)
		}
	}
	var unrelatedSecret string
	if err := db.QueryRow(ctx, `SELECT secret FROM admin_totp_secrets WHERE admin_id = 999`).Scan(&unrelatedSecret); err != nil || unrelatedSecret != "unrelated" {
		t.Fatalf("unrelated MFA state = %q, error = %v", unrelatedSecret, err)
	}
	var userHandleCount int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM webauthn_users WHERE user_type = 'user' AND user_id = ? AND user_handle = 'user-handle'`, primary.ID).Scan(&userHandleCount); err != nil || userHandleCount != 1 {
		t.Fatalf("same-ID regular-user WebAuthn handle count = %d, error = %v; want 1", userHandleCount, err)
	}
	var adminHandleCount int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM webauthn_users WHERE user_type = 'admin' AND user_id = ?`, primary.ID).Scan(&adminHandleCount); err != nil || adminHandleCount != 0 {
		t.Fatalf("primary-admin WebAuthn handle count = %d, error = %v; want 0", adminHandleCount, err)
	}
	if _, err := service.Login(ctx, primary.Username, "old-primary-password"); err != nil {
		t.Fatalf("primary password changed during MFA reset: %v", err)
	}
}

func errorsIsInvalidCredentials(err error) bool { return err == ErrInvalidCredentials }
