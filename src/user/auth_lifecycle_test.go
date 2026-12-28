package user

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestAuthLifecyclePasswordResetIsHashedSingleUseAndChangesPassword(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	user, err := service.Register(ctx, &CreateUserRequest{Username: "lifecycle-user", Email: "lifecycle@example.test", Password: "old-password-123"})
	if err != nil {
		t.Fatal(err)
	}
	service.SetPasswordPolicy(PasswordPolicy{MinLength: 8, HistoryCount: 2})
	lifecycle, err := NewAuthLifecycleService(db, service)
	if err != nil {
		t.Fatal(err)
	}
	token, err := lifecycle.CreatePasswordResetToken(ctx, user.Email, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 15; attempt++ {
		if _, err := service.repo.RecordLoginFailure(ctx, user.ID, time.Now().UTC(), service.lockout); err != nil {
			t.Fatal(err)
		}
	}
	digest := sha256.Sum256([]byte(token))
	var stored string
	if err := db.QueryRow(ctx, "SELECT token_hash FROM password_resets WHERE user_id = ?", user.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != hex.EncodeToString(digest[:]) || stored == token {
		t.Fatal("password reset token was not stored only as a SHA-256 digest")
	}
	if err := lifecycle.ResetPassword(ctx, token, "new-password-456"); err != nil {
		t.Fatalf("ResetPassword() error = %v", err)
	}
	var remainingFailures, remainingLocks int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM login_failures WHERE account_kind = 'user' AND account_id = ?`, user.ID).Scan(&remainingFailures); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM account_locks WHERE account_kind = 'user' AND account_id = ?`, user.ID).Scan(&remainingLocks); err != nil {
		t.Fatal(err)
	}
	if remainingFailures != 0 || remainingLocks != 0 {
		t.Fatalf("password reset left lockout state (failures=%d, locks=%d)", remainingFailures, remainingLocks)
	}
	locked, err := service.ListLockedAccounts(ctx)
	if err != nil || len(locked) != 0 {
		t.Fatalf("locked accounts after password reset = (%+v, %v), want none", locked, err)
	}
	if err := lifecycle.ResetPassword(ctx, token, "another-password-789"); !errors.Is(err, ErrInvalidLifecycleToken) {
		t.Fatalf("replayed ResetPassword() error = %v, want ErrInvalidLifecycleToken", err)
	}
	reuseToken, err := lifecycle.CreatePasswordResetToken(ctx, user.Email, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.ResetPassword(ctx, reuseToken, "old-password-123"); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("reset password reuse error = %v", err)
	}
	if err := lifecycle.ValidatePasswordReset(ctx, reuseToken); err != nil {
		t.Fatalf("password reset token was consumed after reuse rejection: %v", err)
	}
	if err := lifecycle.ResetPassword(ctx, reuseToken, "next-password-789"); err != nil {
		t.Fatalf("retry reset with new password: %v", err)
	}
	if _, err := service.VerifyCurrentPassword(ctx, user.ID, "old-password-123"); err == nil {
		t.Fatal("old password remained valid after reset")
	}
	if _, err := service.VerifyCurrentPassword(ctx, user.ID, "next-password-789"); err != nil {
		t.Fatalf("new password was not applied: %v", err)
	}
}

func TestAuthLifecycleActivationIsNonConsumingOnReadAndSingleUseOnWrite(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	lifecycle, err := NewAuthLifecycleService(db, service)
	if err != nil {
		t.Fatal(err)
	}
	account, token, _, err := lifecycle.CreatePendingActivation(ctx, "activate-user", "activate@example.test", "user", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if account.PasswordHash != "" {
		t.Fatal("pending account returned a password hash")
	}
	digest := lifecycleTokenHash(token)
	var stored string
	if err := db.QueryRow(ctx, "SELECT token_hash FROM user_activations WHERE user_id = ?", account.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != digest || stored == token {
		t.Fatal("activation token was not stored as a SHA-256 digest")
	}
	for range 2 {
		if _, err := lifecycle.ValidateActivation(ctx, token); err != nil {
			t.Fatalf("ValidateActivation() consumed or rejected token: %v", err)
		}
	}
	if err := lifecycle.Activate(ctx, token, "activated-password-123"); err != nil {
		t.Fatalf("Activate() error = %v", err)
	}
	if err := lifecycle.Activate(ctx, token, "another-password-456"); !errors.Is(err, ErrInvalidLifecycleToken) {
		t.Fatalf("replayed Activate() error = %v", err)
	}
	updated, err := service.GetByID(ctx, account.ID)
	if err != nil || updated.PasswordHash == "" {
		t.Fatalf("activated account = (%+v, %v)", updated, err)
	}
	var verified bool
	var status string
	if err := db.QueryRow(ctx, "SELECT verified, account_status FROM users WHERE id = ?", account.ID).Scan(&verified, &status); err != nil {
		t.Fatalf("read activated account verification and status: %v", err)
	}
	if !verified || status != "active" {
		t.Fatalf("activated account verification/status = (%t, %q), want (true, active)", verified, status)
	}
	if _, err := service.VerifyCurrentPassword(ctx, account.ID, "activated-password-123"); err != nil {
		t.Fatalf("activated password was not applied: %v", err)
	}
}

func TestAuthLifecycleActivationUsesUsersStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 4, MaxIdleConn: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	service := NewService(db)
	lifecycle, err := NewAuthLifecycleService(db, service)
	if err != nil {
		t.Fatal(err)
	}
	account, token, _, err := lifecycle.CreatePendingActivation(ctx, "split-activation", "split-activation@example.test", "user", time.Hour)
	if err != nil {
		t.Fatalf("create pending activation in users store: %v", err)
	}
	if err := lifecycle.Activate(ctx, token, "split-activation-password"); err != nil {
		t.Fatalf("activate account through users store: %v", err)
	}
	activated, err := service.GetByID(ctx, account.ID)
	if err != nil || activated.PasswordHash == "" {
		t.Fatalf("activated account = (%+v, %v), want a stored password", activated, err)
	}
	resetToken, err := lifecycle.CreatePasswordResetToken(ctx, account.Email, time.Hour)
	if err != nil {
		t.Fatalf("create password reset in users store: %v", err)
	}
	if err := lifecycle.ResetPassword(ctx, resetToken, "split-reset-password"); err != nil {
		t.Fatalf("reset password through users store: %v", err)
	}
	if _, err := service.VerifyCurrentPassword(ctx, account.ID, "split-reset-password"); err != nil {
		t.Fatalf("password reset did not use users store: %v", err)
	}
}

func TestAuthLifecycleActivationRejectsInvalidAndExpiredTokens(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	lifecycle, err := NewAuthLifecycleService(db, service)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := lifecycle.CreatePendingActivation(ctx, "invalid-role", "invalid-role@example.test", "owner", time.Hour); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("CreatePendingActivation() invalid role error = %v, want ErrInvalidRole", err)
	}
	account, token, _, err := lifecycle.CreatePendingActivation(ctx, "expires-user", "expires@example.test", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := lifecycle.CreatePendingActivation(ctx, "expires-user", "other@example.test", "user", time.Hour); !errors.Is(err, ErrUserExists) {
		t.Fatalf("duplicate activation username error = %v, want ErrUserExists", err)
	}
	if _, err := lifecycle.ValidateActivation(ctx, "not-a-valid-token"); !errors.Is(err, ErrInvalidLifecycleToken) {
		t.Fatalf("ValidateActivation() malformed token error = %v, want ErrInvalidLifecycleToken", err)
	}
	if err := lifecycle.Activate(ctx, token, "short"); err == nil {
		t.Fatal("Activate() accepted a password below the minimum length")
	}
	if _, err := lifecycle.ValidateActivation(ctx, token); err != nil {
		t.Fatalf("invalid password attempt consumed activation token: %v", err)
	}
	if _, err := db.Exec(ctx, "UPDATE user_activations SET expires_at = ? WHERE user_id = ?", time.Now().UTC().Add(-time.Second).Unix(), account.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := lifecycle.ValidateActivation(ctx, token); !errors.Is(err, ErrInvalidLifecycleToken) {
		t.Fatalf("ValidateActivation() expired token error = %v, want ErrInvalidLifecycleToken", err)
	}
	if err := lifecycle.Activate(ctx, token, "long-enough-password"); !errors.Is(err, ErrInvalidLifecycleToken) {
		t.Fatalf("Activate() expired token error = %v, want ErrInvalidLifecycleToken", err)
	}
	updated, err := service.GetByID(ctx, account.ID)
	if err != nil || updated.PasswordHash != "" {
		t.Fatalf("expired activation changed account password: account=%+v error=%v", updated, err)
	}
}

func TestAuthLifecycleEmailVerificationIsBoundToCurrentAddressAndSingleUse(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	user, err := service.Register(ctx, &CreateUserRequest{Username: "verify-user", Email: "verify@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := NewAuthLifecycleService(db, service)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := lifecycle.IsEmailVerified(ctx, user.ID)
	if err != nil || verified {
		t.Fatalf("IsEmailVerified() before verification = (%t, %v), want false", verified, err)
	}
	token, err := lifecycle.CreateEmailVerificationToken(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.ValidateEmail(ctx, token); err != nil {
		t.Fatalf("ValidateEmail() should accept an active token without consuming it: %v", err)
	}
	if err := lifecycle.VerifyEmail(ctx, token); err != nil {
		t.Fatalf("VerifyEmail() error = %v", err)
	}
	if err := lifecycle.VerifyEmail(ctx, token); !errors.Is(err, ErrInvalidLifecycleToken) {
		t.Fatalf("replayed VerifyEmail() error = %v, want ErrInvalidLifecycleToken", err)
	}
	verified, err = lifecycle.IsEmailVerified(ctx, user.ID)
	if err != nil || !verified {
		t.Fatalf("IsEmailVerified() after verification = (%t, %v), want true", verified, err)
	}
	if _, err := service.Update(ctx, user.ID, &UpdateUserRequest{Email: "changed@example.test"}); err != nil {
		t.Fatal(err)
	}
	verified, err = lifecycle.IsEmailVerified(ctx, user.ID)
	if err != nil || verified {
		t.Fatalf("IsEmailVerified() after email change = (%t, %v), want false", verified, err)
	}
}
