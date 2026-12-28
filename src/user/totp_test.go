package user

import (
	"context"
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

const userTOTPTestEncryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

func TestUserTOTPEnrollmentAcknowledgmentRecoveryAndDisable(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	users := NewService(db)
	user, err := users.Register(ctx, &CreateUserRequest{Username: "totp-user", Email: "totp@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewTOTPService(db, userTOTPTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewTOTPService(db, "missing-or-invalid-key"); err == nil {
		t.Fatal("TOTP service accepted an invalid configured encryption key")
	}
	if _, err := service.StartTOTPSetup(ctx, user.ID, "wrong-password"); err == nil {
		t.Fatal("TOTP setup accepted an incorrect current password")
	}
	setup, err := service.StartTOTPSetup(ctx, user.ID, "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := service.repo.getUserTOTP(ctx, user.ID)
	if err != nil || stored.PendingSecret == "" || strings.Contains(stored.PendingSecret, setup.Secret) {
		t.Fatalf("pending TOTP secret at rest = (%q, %v), want encrypted value", stored.PendingSecret, err)
	}
	service, err = NewTOTPService(db, userTOTPTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ConfirmTOTPSetup(ctx, user.ID, "000000"); err == nil {
		t.Fatal("TOTP enrollment accepted an invalid code")
	}
	code := currentUserTOTPCode(t, setup.Secret)
	codes, acknowledgementID, err := service.ConfirmTOTPSetupWithAcknowledgement(ctx, user.ID, code)
	if err != nil || len(codes) != 10 || acknowledgementID == "" {
		t.Fatalf("ConfirmTOTPSetupWithAcknowledgement() = (%d recovery keys, ID present=%t, %v)", len(codes), acknowledgementID != "", err)
	}
	if enabled, err := service.TOTPEnabled(ctx, user.ID); err != nil || enabled {
		t.Fatalf("TOTP enabled before recovery acknowledgment = (%t, %v), want disabled", enabled, err)
	}
	status, err := service.GetSecurityStatus(ctx, user.ID)
	if err != nil || status.TOTPEnabled || status.RecoveryAcknowledged || status.RecoveryKeysRemaining != 10 {
		t.Fatalf("security status before acknowledgment = (%+v, %v), want pending TOTP and 10 recovery keys", status, err)
	}
	if service.ConsumeRecoveryCode(ctx, user.ID, codes[0]) {
		t.Fatal("recovery key was usable before TOTP activation")
	}
	otherUser, err := users.Register(ctx, &CreateUserRequest{Username: "totp-other", Email: "totp-other@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.AcknowledgeTOTPRecoveryCodesWithID(ctx, otherUser.ID, acknowledgementID); err == nil {
		t.Fatal("TOTP acknowledgment ID was accepted for another user")
	}
	var storedSecret string
	if err := db.QueryRow(ctx, `SELECT secret FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`, user.ID).Scan(&storedSecret); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(storedSecret, "enc:v1:") {
		t.Fatalf("stored TOTP secret format = %q, want enc:v1 prefix", storedSecret)
	}
	changed, err := db.Exec(ctx, `UPDATE totp_secrets SET secret = 'different-credential' WHERE user_type = 'user' AND user_id = ?`, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := changed.RowsAffected(); err != nil || count != 1 {
		t.Fatalf("credential mutation changed %d rows (%v)", count, err)
	}
	if err := service.AcknowledgeTOTPRecoveryCodesWithID(ctx, user.ID, acknowledgementID); err == nil {
		t.Fatal("TOTP acknowledgment ID was accepted for a different credential")
	}
	if _, err := db.Exec(ctx, `UPDATE totp_secrets SET secret = ? WHERE user_type = 'user' AND user_id = ?`, storedSecret, user.ID); err != nil {
		t.Fatal(err)
	}
	codeHash := userRecoveryCodeHash(codes[0])
	if _, err := db.Exec(ctx, `UPDATE recovery_keys SET key_hash = 'changed-recovery-set' WHERE user_type = 'user' AND user_id = ? AND key_hash = ?`, user.ID, codeHash); err != nil {
		t.Fatal(err)
	}
	if err := service.AcknowledgeTOTPRecoveryCodesWithID(ctx, user.ID, acknowledgementID); err == nil {
		t.Fatal("TOTP acknowledgment ID was accepted for a different recovery-key set")
	}
	if _, err := db.Exec(ctx, `UPDATE recovery_keys SET key_hash = ? WHERE user_type = 'user' AND user_id = ? AND key_hash = 'changed-recovery-set'`, codeHash, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE recovery_acknowledgements SET expires_at = ? WHERE user_type = 'user' AND user_id = ? AND id_hash = ?`, time.Now().UTC().Unix()-1, user.ID, userPasskeyAcknowledgementDigest(acknowledgementID)); err != nil {
		t.Fatal(err)
	}
	if err := service.AcknowledgeTOTPRecoveryCodesWithID(ctx, user.ID, acknowledgementID); err == nil {
		t.Fatal("expired TOTP acknowledgment ID was accepted")
	}
	if _, err := db.Exec(ctx, `UPDATE recovery_acknowledgements SET expires_at = ? WHERE user_type = 'user' AND user_id = ? AND id_hash = ?`, time.Now().UTC().Add(time.Minute).Unix(), user.ID, userPasskeyAcknowledgementDigest(acknowledgementID)); err != nil {
		t.Fatal(err)
	}
	if err := service.AcknowledgeTOTPRecoveryCodesWithID(ctx, user.ID, acknowledgementID); err != nil {
		t.Fatal(err)
	}
	if err := service.AcknowledgeTOTPRecoveryCodesWithID(ctx, user.ID, acknowledgementID); err == nil {
		t.Fatal("TOTP acknowledgment ID was accepted more than once")
	}
	status, err = service.GetSecurityStatus(ctx, user.ID)
	if err != nil || !status.TOTPEnabled || !status.RecoveryAcknowledged {
		t.Fatalf("security status after acknowledgment = (%+v, %v), want active TOTP", status, err)
	}
	if !service.ConsumeRecoveryCode(ctx, user.ID, codes[0]) || service.ConsumeRecoveryCode(ctx, user.ID, codes[0]) {
		t.Fatal("recovery key was not consumed exactly once")
	}
	if !service.VerifyTOTP(ctx, user.ID, code) {
		t.Fatal("valid TOTP code was rejected after acknowledgment")
	}
	newCodes, err := service.RegenerateRecoveryCodes(ctx, user.ID)
	if err != nil || len(newCodes) != 10 {
		t.Fatalf("RegenerateRecoveryCodes() = (%d keys, %v), want 10 keys", len(newCodes), err)
	}
	if service.ConsumeRecoveryCode(ctx, user.ID, codes[1]) {
		t.Fatal("old recovery key remained valid after regeneration")
	}
	if err := service.DisableTOTP(ctx, user.ID, newCodes[0]); err != nil {
		t.Fatalf("disable TOTP with recovery key: %v", err)
	}
	if service.ConsumeRecoveryCode(ctx, user.ID, newCodes[0]) {
		t.Fatal("recovery key used to disable TOTP remained valid")
	}
	if enabled, err := service.TOTPEnabled(ctx, user.ID); err != nil || enabled {
		t.Fatalf("TOTP enabled after disable = (%t, %v), want disabled", enabled, err)
	}

	setup, err = service.StartTOTPSetup(ctx, user.ID, "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	code = currentUserTOTPCode(t, setup.Secret)
	codes, acknowledgementID, err = service.ConfirmTOTPSetupWithAcknowledgement(ctx, user.ID, code)
	if err != nil || len(codes) != 10 || acknowledgementID == "" {
		t.Fatalf("second ConfirmTOTPSetupWithAcknowledgement() = (%d recovery keys, ID present=%t, %v)", len(codes), acknowledgementID != "", err)
	}
	if err := service.AcknowledgeTOTPRecoveryCodesWithID(ctx, user.ID, acknowledgementID); err != nil {
		t.Fatal(err)
	}
	if err := service.DisableTOTP(ctx, user.ID, code); err != nil {
		t.Fatalf("disable TOTP with current code: %v", err)
	}
}

func TestAdminMFAResetDeletesTOTPAndRecoveryKeysButPreservesPasskeys(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	users := NewService(db)
	account, err := users.Register(ctx, &CreateUserRequest{Username: "moderated-mfa", Email: "mfa@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewTOTPService(db, userTOTPTestEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.DisableMFAByAdmin(ctx, account.ID); err != ErrUserMFANotEnabled {
		t.Fatalf("disable without MFA error = %v, want ErrUserMFANotEnabled", err)
	}
	now := time.Now().UTC().Unix()
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO totp_secrets (user_type, user_id, secret, state, created_at) VALUES ('user', ?, ?, 'active', ?)`, []any{account.ID, "enc:v1:test", now}},
		{`INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('user', ?, ?, ?, 'active', NULL, ?)`, []any{account.ID, "set-1", "test-recovery-hash", now}},
		{`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, state, created_at) VALUES (?, ?, 'user', ?, ?, ?, 'active', ?)`, []any{"passkey-1", "credential-1", account.ID, "Support key", "public-key", now}},
		{`INSERT INTO user_sessions (id, token_hash, user_id, created_at, expires_at, last_active) VALUES (?, ?, ?, ?, ?, ?)`, []any{"session-1", strings.Repeat("a", 64), account.ID, now, now + 3600, now}},
	} {
		if _, err := db.Exec(ctx, statement.query, statement.args...); err != nil {
			t.Fatalf("seed moderation MFA state: %v", err)
		}
	}
	revoked, err := service.DisableMFAByAdmin(ctx, account.ID)
	if err != nil || revoked != 1 {
		t.Fatalf("admin MFA reset = (%d, %v), want one revoked session", revoked, err)
	}
	for table, want := range map[string]int{"totp_secrets": 0, "recovery_keys": 0, "passkeys": 1} {
		var count int
		query := "SELECT COUNT(*) FROM " + table + " WHERE user_type = 'user' AND user_id = ?"
		if err := db.QueryRow(ctx, query, account.ID).Scan(&count); err != nil || count != want {
			t.Errorf("%s rows = (%d, %v), want %d", table, count, err, want)
		}
	}
	var activeSessions int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND expires_at > ?`, account.ID, now).Scan(&activeSessions); err != nil || activeSessions != 0 {
		t.Fatalf("remaining active user sessions = (%d, %v), want zero", activeSessions, err)
	}
}

func currentUserTOTPCode(t *testing.T, secret string) string {
	t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return userTOTPCode(raw, time.Now().Unix()/30)
}
