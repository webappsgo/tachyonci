package admin

import (
	"context"
	"encoding/base32"
	"encoding/hex"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestVerifyTOTPMatchesRFC6238Vector(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if !verifyTOTP(secret, "287082", time.Unix(59, 0)) {
		t.Fatal("verifyTOTP() rejected RFC 6238 SHA-1 test vector")
	}
	if verifyTOTP(secret, "287083", time.Unix(59, 0)) {
		t.Fatal("verifyTOTP() accepted an incorrect code")
	}
}

func TestTOTPRequiresRecoveryAcknowledgmentAndConsumesRecoveryCodesOnce(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	token, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(db, users.NewService(db), tokenStore)
	service.SetEncryptionKey("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	account, err := service.CreatePrimary(ctx, token, CreateRequest{Username: "steward", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	setupEnrollment, err := service.StartTOTPSetupForSetup(ctx, account.ID)
	if err != nil || setupEnrollment.Secret == "" || setupEnrollment.ProvisioningURI == "" {
		t.Fatalf("StartTOTPSetupForSetup() = (%+v, %v), want setup-token-authorized enrollment", setupEnrollment, err)
	}
	setup, err := service.StartTOTPSetup(ctx, account.ID, "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	codes, acknowledgementID, err := service.ConfirmTOTPSetupWithAcknowledgement(ctx, account.ID, totpCode(secret, time.Now().Unix()/30))
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 10 {
		t.Fatalf("recovery code count = %d, want 10", len(codes))
	}
	if enabled, err := service.TOTPEnabled(ctx, account.ID); err != nil || enabled {
		t.Fatalf("TOTP before recovery acknowledgment = (%t, %v), want disabled", enabled, err)
	}
	if service.VerifyTOTP(ctx, account.ID, totpCode(secret, time.Now().Unix()/30)) {
		t.Fatal("TOTP verification succeeded before recovery-code acknowledgment")
	}
	if err := service.AcknowledgeTOTPRecoveryCodesWithID(ctx, account.ID, acknowledgementID); err != nil {
		t.Fatal(err)
	}
	if enabled, err := service.TOTPEnabled(ctx, account.ID); err != nil || !enabled {
		t.Fatalf("TOTP after recovery acknowledgment = (%t, %v), want enabled", enabled, err)
	}
	if !service.VerifyTOTP(ctx, account.ID, totpCode(secret, time.Now().Unix()/30)) {
		t.Fatal("TOTP verification rejected a current code")
	}
	if !service.ConsumeRecoveryCode(ctx, account.ID, codes[0]) || service.ConsumeRecoveryCode(ctx, account.ID, codes[0]) {
		t.Fatal("recovery code was not consumed exactly once")
	}
	status, err := service.GetSecurityStatus(ctx, account.ID)
	if err != nil || status.RecoveryKeysRemaining != 9 || !status.RecoveryAcknowledged {
		t.Fatalf("security status after recovery use = (%+v, %v)", status, err)
	}
	if _, err := hex.DecodeString(recoveryCodeHash(codes[0])); err != nil {
		t.Fatalf("recovery code hash is not hexadecimal: %v", err)
	}
}

func TestTOTPRecoveryAcknowledgmentIDIsBoundAndSingleUse(t *testing.T) {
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
	service.SetEncryptionKey("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	account, err := service.CreatePrimary(ctx, setupToken, CreateRequest{Username: "steward", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	setup, err := service.StartTOTPSetupForSetup(ctx, account.ID)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	codes, acknowledgementID, err := service.ConfirmTOTPSetupWithAcknowledgement(ctx, account.ID, totpCode(secret, time.Now().Unix()/30))
	if err != nil || len(codes) != 10 || len(acknowledgementID) != 43 {
		t.Fatalf("ConfirmTOTPSetupWithAcknowledgement() = (%d keys, %d-character ID, %v)", len(codes), len(acknowledgementID), err)
	}
	if err := service.AcknowledgeTOTPRecoveryCodesWithID(ctx, account.ID, acknowledgementID+"x"); err == nil {
		t.Fatal("acknowledgment ID for a different value was accepted")
	}
	if err := service.AcknowledgeTOTPRecoveryCodesWithID(ctx, account.ID, acknowledgementID); err != nil {
		t.Fatalf("valid acknowledgment ID was rejected: %v", err)
	}
	if err := service.AcknowledgeTOTPRecoveryCodesWithID(ctx, account.ID, acknowledgementID); err == nil {
		t.Fatal("acknowledgment ID was accepted more than once")
	}
}
