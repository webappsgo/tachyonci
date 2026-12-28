package user

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestUserMFAWritesUseSplitSQLiteStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	user, err := NewService(db).Register(ctx, &CreateUserRequest{
		Username: "split-store-mfa", Email: "split-store-mfa@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	repo := NewRepository(db)
	if err := repo.savePendingUserTOTP(ctx, user.ID, "enc:v1:regression"); err != nil {
		t.Fatalf("save pending TOTP in users store: %v", err)
	}
	var state, secret string
	if err := db.QueryRow(ctx, `SELECT state, secret FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`, user.ID).Scan(&state, &secret); err != nil {
		t.Fatal(err)
	}
	if state != "pending_setup" || secret != "enc:v1:regression" {
		t.Fatalf("stored TOTP = (%q, %q), want pending_setup and encrypted secret", state, secret)
	}
}

func TestUserTOTPReadAndRecoveryUseSplitSQLiteStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	account, err := NewService(db).Register(ctx, &CreateUserRequest{
		Username: "split-store-totp", Email: "split-store-totp@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	repo := NewRepository(db)
	if err := repo.savePendingUserTOTP(ctx, account.ID, "enc:v1:split-store"); err != nil {
		t.Fatalf("save pending TOTP: %v", err)
	}
	if err := db.WriteForTable(ctx, "recovery_keys", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE totp_secrets SET state = 'active' WHERE user_type = 'user' AND user_id = ?`, account.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('user', ?, 'split-set', 'split-key-hash', 'active', NULL, 1)`, account.ID)
		return err
	}); err != nil {
		t.Fatalf("activate test TOTP and recovery key: %v", err)
	}
	record, err := repo.getUserTOTP(ctx, account.ID)
	if err != nil || !record.Enabled || !record.RecoveryAcknowledged || record.Secret != "enc:v1:split-store" {
		t.Fatalf("read split-store TOTP = %+v, %v", record, err)
	}
	consumed, err := repo.consumeUserRecoveryCode(ctx, account.ID, "split-key-hash")
	if err != nil || !consumed {
		t.Fatalf("consume recovery key = (%t, %v), want consumed", consumed, err)
	}
	consumed, err = repo.consumeUserRecoveryCode(ctx, account.ID, "split-key-hash")
	if err != nil || consumed {
		t.Fatalf("consume recovery key a second time = (%t, %v), want unused", consumed, err)
	}
}

func TestUserPasskeyRepositoryUsesSplitSQLiteStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(dir, "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	account, err := NewService(db).Register(ctx, &CreateUserRequest{
		Username: "split-store-passkey", Email: "split-store-passkey@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	repo := NewRepository(db)
	handle, err := repo.ensureWebAuthnHandle(ctx, account.ID, "example.test")
	if err != nil || len(handle) != 32 {
		t.Fatalf("create WebAuthn handle in users store = (%d bytes, %v)", len(handle), err)
	}
	credentialID := "split-store-credential"
	if _, err := passkeyWrite(ctx, repo, "passkeys", `INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, sign_count, transports, aaguid, rp_id, credential_json, state, pending_expires_at, created_at, last_used) VALUES (?, ?, 'user', ?, ?, '', 0, NULL, NULL, ?, '{}', 'active', NULL, ?, NULL)`, "split-passkey-id", credentialID, account.ID, "initial name", "example.test", time.Now().UTC().Unix()); err != nil {
		t.Fatalf("seed passkey in users store: %v", err)
	}
	passkeys, err := repo.listPasskeys(ctx, account.ID)
	if err != nil || len(passkeys) != 1 || passkeys[0].ID != "split-passkey-id" || !passkeys[0].Enabled {
		t.Fatalf("list passkeys from users store = %+v, %v", passkeys, err)
	}
	if err := repo.renamePasskey(ctx, account.ID, "split-passkey-id", "renamed"); err != nil {
		t.Fatalf("rename passkey in users store: %v", err)
	}
	passkeys, err = repo.listPasskeys(ctx, account.ID)
	if err != nil || len(passkeys) != 1 || passkeys[0].Name != "renamed" {
		t.Fatalf("read renamed passkey from users store = %+v, %v", passkeys, err)
	}
	if count, err := repo.countRecoveryCodes(ctx, account.ID); err != nil || count != 0 {
		t.Fatalf("count recovery keys in users store = (%d, %v), want zero", count, err)
	}
	if err := repo.deletePasskey(ctx, account.ID, "split-passkey-id"); err != nil {
		t.Fatalf("delete passkey from users store: %v", err)
	}
	passkeys, err = repo.listPasskeys(ctx, account.ID)
	if err != nil || len(passkeys) != 0 {
		t.Fatalf("list after deleting passkey from users store = %+v, %v", passkeys, err)
	}
}

func TestUserAPITokensUseSplitSQLiteStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	account, err := NewService(db).Register(ctx, &CreateUserRequest{
		Username: "split-store-tokens", Email: "split-store-tokens@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	repo := NewAPITokenRepository(db)
	created, err := repo.Create(ctx, account.ID, CreateAPITokenRequest{Name: "split token", Scope: "read"})
	if err != nil {
		t.Fatalf("create token in users store: %v", err)
	}
	if ownerID, scope, err := repo.Resolve(ctx, created.Token); err != nil || ownerID != account.ID || scope != "read" {
		t.Fatalf("resolve token from users store = (%d, %q, %v)", ownerID, scope, err)
	}
	listed, err := repo.List(ctx, account.ID)
	if err != nil || len(listed) != 1 || listed[0].ID != created.ID {
		t.Fatalf("list tokens from users store = %+v, %v", listed, err)
	}
	rotated, err := repo.Rotate(ctx, account.ID, created.ID)
	if err != nil {
		t.Fatalf("rotate token in users store: %v", err)
	}
	if _, _, err := repo.Resolve(ctx, created.Token); !errors.Is(err, ErrInvalidAPIToken) {
		t.Fatalf("old token after rotation = %v, want invalid token", err)
	}
	if _, _, err := repo.Resolve(ctx, rotated.Token); err != nil {
		t.Fatalf("resolve rotated token from users store: %v", err)
	}
	if err := repo.RevokeByValue(ctx, account.ID, rotated.Token); err != nil {
		t.Fatalf("revoke token value in users store: %v", err)
	}
	if _, _, err := repo.Resolve(ctx, rotated.Token); !errors.Is(err, ErrInvalidAPIToken) {
		t.Fatalf("revoked token resolution = %v, want invalid token", err)
	}
	login, err := repo.CreateLogin(ctx, account.ID)
	if err != nil {
		t.Fatalf("create login token in users store: %v", err)
	}
	loginRotated, err := repo.CreateLogin(ctx, account.ID)
	if err != nil || login.ID != loginRotated.ID || login.Token == loginRotated.Token {
		t.Fatalf("rotate login token in users store = (%+v, %v), %+v", loginRotated, err, login)
	}
	if err := repo.Revoke(ctx, account.ID, login.ID); err != nil {
		t.Fatalf("revoke login token in users store: %v", err)
	}
}

func TestUserAuthLifecycleUsesSplitSQLiteStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	service := NewService(db)
	account, err := service.Register(ctx, &CreateUserRequest{
		Username: "split-store-lifecycle", Email: "split-store-lifecycle@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := NewAuthLifecycleService(db, service)
	if err != nil {
		t.Fatal(err)
	}
	verification, err := lifecycle.CreateEmailVerificationToken(ctx, account.ID, time.Hour)
	if err != nil {
		t.Fatalf("create verification token in users store: %v", err)
	}
	if err := lifecycle.ValidateEmail(ctx, verification); err != nil {
		t.Fatalf("validate email token from users store: %v", err)
	}
	if err := lifecycle.VerifyEmail(ctx, verification); err != nil {
		t.Fatalf("consume email token in users store: %v", err)
	}
	verified, err := lifecycle.IsEmailVerified(ctx, account.ID)
	if err != nil || !verified {
		t.Fatalf("read email verification state from users store = (%t, %v)", verified, err)
	}
	reset, err := lifecycle.issueToken(ctx, "password_resets", account.ID, account.Email, time.Hour)
	if err != nil {
		t.Fatalf("create password reset token in users store: %v", err)
	}
	if err := lifecycle.ResetPassword(ctx, reset, "a-new-valid-password"); err != nil {
		t.Fatalf("consume password reset token in users store: %v", err)
	}
	if err := lifecycle.ValidatePasswordReset(ctx, reset); !errors.Is(err, ErrInvalidLifecycleToken) {
		t.Fatalf("consumed password reset token validation = %v, want invalid token", err)
	}
	if err := lifecycle.CleanupExpired(ctx); err != nil {
		t.Fatalf("clean lifecycle tokens in users store: %v", err)
	}
}

func TestUserLoginLockoutUsesSplitSQLiteStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	service := NewService(db)
	account, err := service.Register(ctx, &CreateUserRequest{
		Username: "split-store-lockout", Email: "split-store-lockout@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for attempt := 0; attempt < service.lockout.SoftAttempts; attempt++ {
		if _, err := service.repo.RecordLoginFailure(ctx, account.ID, now, service.lockout); err != nil {
			t.Fatalf("record login failure %d in users store: %v", attempt+1, err)
		}
	}
	lockedUntil, err := service.repo.LoginLockedUntil(ctx, account.ID, now)
	if err != nil || !lockedUntil.After(now) {
		t.Fatalf("read user lock from users store = (%v, %v)", lockedUntil, err)
	}
	locked, err := service.ListLockedAccounts(ctx)
	if err != nil || len(locked) != 1 || locked[0].ID != account.ID {
		t.Fatalf("list locked users from users store = (%+v, %v)", locked, err)
	}
	if err := service.repo.ClearLoginFailures(ctx, account.ID); err != nil {
		t.Fatalf("clear login failures in users store: %v", err)
	}
	lockedUntil, err = service.repo.LoginLockedUntil(ctx, account.ID, now)
	if err != nil || !lockedUntil.IsZero() {
		t.Fatalf("lock after clearing failures = (%v, %v), want unlocked", lockedUntil, err)
	}
}
