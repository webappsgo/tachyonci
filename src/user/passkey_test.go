package user

import (
	"context"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestUserPasskeyActivationRequiresRecoveryAcknowledgment(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service := NewService(db)
	user, err := service.Register(ctx, &CreateUserRequest{Username: "passkey-user", Email: "passkey@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	webUser, err := service.PasskeyRegistrationUser(ctx, user.ID, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	credential := &webauthn.Credential{ID: []byte("user-passkey-id")}
	codes, acknowledgementID, err := service.SavePasskey(ctx, user.ID, "example.test", "Test key", credential, webUser.WebAuthnID())
	if err != nil || acknowledgementID == "" || len(codes) != 10 {
		t.Fatalf("SavePasskey() = (%d codes, acknowledgment_id_present=%t, err=%v), want 10 codes and acknowledgment ID", len(codes), acknowledgementID != "", err)
	}
	status, err := service.GetPasskeySecurityStatus(ctx, user.ID)
	if err != nil || status.RecoveryAcknowledged || len(status.Passkeys) != 1 || status.Passkeys[0].Enabled {
		t.Fatalf("security status before acknowledgment = (%+v, %v), want a pending passkey", status, err)
	}
	if enabled, err := service.PasskeysEnabled(ctx, user.ID); err != nil || enabled {
		t.Fatalf("passkey login enabled before acknowledgment = (%t, %v), want disabled", enabled, err)
	}
	if _, err := db.Exec(ctx, `DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ?`, user.ID); err != nil {
		t.Fatal(err)
	}
	if err := service.AcknowledgePasskeyRecoveryCodes(ctx, user.ID, acknowledgementID); err == nil {
		t.Fatal("passkey was enabled after its recovery codes were removed")
	}
	status, err = service.GetPasskeySecurityStatus(ctx, user.ID)
	if err != nil || status.Passkeys[0].Enabled || status.RecoveryAcknowledged {
		t.Fatalf("passkey state after failed acknowledgment = (%+v, %v), want pending", status, err)
	}
	if _, err := service.GeneratePasskeyRecoveryCodes(ctx, user.ID); err == nil {
		t.Fatal("recovery keys were regenerated for a pending passkey")
	}
	if err := service.AcknowledgePasskeyRecoveryCodes(ctx, user.ID, acknowledgementID); err == nil {
		t.Fatal("acknowledgment for a replaced recovery-key set was accepted")
	}
	credential = &webauthn.Credential{ID: []byte("replacement-user-passkey-id")}
	codes, acknowledgementID, err = service.SavePasskey(ctx, user.ID, "example.test", "Replacement key", credential, webUser.WebAuthnID())
	if err != nil || len(codes) != 10 || acknowledgementID == "" {
		t.Fatalf("restart passkey registration = (%d codes, acknowledgment_id_present=%t, %v)", len(codes), acknowledgementID != "", err)
	}
	if err := service.AcknowledgePasskeyRecoveryCodes(ctx, user.ID, acknowledgementID); err != nil {
		t.Fatal(err)
	}
	if err := service.AcknowledgePasskeyRecoveryCodes(ctx, user.ID, acknowledgementID); err == nil {
		t.Fatal("passkey acknowledgment replay was accepted")
	}
	status, err = service.GetPasskeySecurityStatus(ctx, user.ID)
	if err != nil || !status.RecoveryAcknowledged || !status.Passkeys[0].Enabled {
		t.Fatalf("security status after acknowledgment = (%+v, %v), want enabled passkey", status, err)
	}
	if !service.ConsumePasskeyRecoveryCode(ctx, user.ID, codes[0]) || service.ConsumePasskeyRecoveryCode(ctx, user.ID, codes[0]) {
		t.Fatal("recovery code was not consumed exactly once")
	}
	secondCredential := &webauthn.Credential{ID: []byte("second-user-passkey-id")}
	secondCodes, secondAcknowledgementID, err := service.SavePasskey(ctx, user.ID, "example.test", "Second key", secondCredential, webUser.WebAuthnID())
	if err != nil || len(secondCodes) != 10 || secondAcknowledgementID == "" {
		t.Fatalf("second SavePasskey() = (%d codes, acknowledgment_id_present=%t, err=%v)", len(secondCodes), secondAcknowledgementID != "", err)
	}
	other, err := service.Register(ctx, &CreateUserRequest{Username: "passkey-other", Email: "passkey-other@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.AcknowledgePasskeyRecoveryCodes(ctx, other.ID, secondAcknowledgementID); err == nil {
		t.Fatal("acknowledgment ID was accepted for a different user")
	}
	if _, err := db.Exec(ctx, `UPDATE recovery_acknowledgements SET expires_at = ? WHERE user_type = 'user' AND user_id = ?`, time.Now().UTC().Unix()-1, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE passkeys SET pending_expires_at = ? WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack'`, time.Now().UTC().Unix()-1, user.ID); err != nil {
		t.Fatal(err)
	}
	status, err = service.GetPasskeySecurityStatus(ctx, user.ID)
	if err != nil || len(status.Passkeys) != 1 || !status.Passkeys[0].Enabled {
		t.Fatalf("expired pending passkey status = (%+v, %v), want only the enabled passkey", status, err)
	}
	if err := service.AcknowledgePasskeyRecoveryCodes(ctx, user.ID, secondAcknowledgementID); err == nil {
		t.Fatal("expired acknowledgment ID was accepted")
	}
}

func TestUserWebAuthnChallengeBindsPurposeAndRPAndCannotBeReplayed(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service := NewService(db)
	token, err := service.CreateWebAuthnChallenge(ctx, 0, "authentication", "example.test", "https://example.test", "session-binding", &webauthn.SessionData{Challenge: "test-challenge"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.ConsumeWebAuthnChallenge(ctx, token, "registration", "example.test", "https://example.test", "session-binding"); err == nil {
		t.Fatal("challenge was accepted for a different ceremony purpose")
	}
	if _, _, err := service.ConsumeWebAuthnChallenge(ctx, token, "authentication", "other.test", "https://example.test", "session-binding"); err == nil {
		t.Fatal("challenge was accepted for a different relying-party ID")
	}
	if _, _, err := service.ConsumeWebAuthnChallenge(ctx, token, "authentication", "example.test", "https://other.test", "session-binding"); err == nil {
		t.Fatal("challenge was accepted for a different origin")
	}
	if _, _, err := service.ConsumeWebAuthnChallenge(ctx, token, "authentication", "example.test", "https://example.test", "other-binding"); err == nil {
		t.Fatal("challenge was accepted for a different session binding")
	}
	session, userID, err := service.ConsumeWebAuthnChallenge(ctx, token, "authentication", "example.test", "https://example.test", "session-binding")
	if err != nil || userID != 0 || session.Challenge != "test-challenge" {
		t.Fatalf("bound challenge consume = (%+v, %d, %v)", session, userID, err)
	}
	if _, _, err := service.ConsumeWebAuthnChallenge(ctx, token, "authentication", "example.test", "https://example.test", "session-binding"); err == nil {
		t.Fatal("challenge replay was accepted")
	}
}
