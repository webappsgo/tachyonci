package admin

import (
	"context"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestPasskeyActivationWaitsForRecoveryAcknowledgmentAndCodesAreSingleUse(t *testing.T) {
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
	account, err := service.CreatePrimary(ctx, token, CreateRequest{Username: "steward", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	user, err := service.PasskeyRegistrationUser(ctx, account.ID, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	credential := &webauthn.Credential{ID: []byte("test-passkey-credential"), PublicKey: []byte("test-public-key")}
	codes, acknowledgementID, err := service.SavePasskey(ctx, account.ID, "localhost", "Test key", credential, user.WebAuthnID())
	if err != nil || acknowledgementID == "" || len(codes) != 10 {
		t.Fatalf("SavePasskey() = (%d codes, acknowledgment ID present=%t, err=%v), want 10 codes and acknowledgment", len(codes), acknowledgementID != "", err)
	}
	status, err := service.GetSecurityStatus(ctx, account.ID)
	if err != nil || status.RecoveryAcknowledged || len(status.Passkeys) != 1 || status.Passkeys[0].Enabled {
		t.Fatalf("security status before acknowledgment = (%+v, %v), want a pending passkey", status, err)
	}
	if err := service.AcknowledgePasskeyRecoveryCodesWithID(ctx, account.ID, acknowledgementID); err != nil {
		t.Fatal(err)
	}
	if err := service.AcknowledgePasskeyRecoveryCodesWithID(ctx, account.ID, acknowledgementID); err == nil {
		t.Fatal("passkey acknowledgment replay was accepted")
	}
	status, err = service.GetSecurityStatus(ctx, account.ID)
	if err != nil || !status.RecoveryAcknowledged || !status.Passkeys[0].Enabled {
		t.Fatalf("security status after acknowledgment = (%+v, %v), want enabled passkey", status, err)
	}
	if !service.ConsumeRecoveryCode(ctx, account.ID, codes[0]) || service.ConsumeRecoveryCode(ctx, account.ID, codes[0]) {
		t.Fatal("passkey recovery code was not consumed exactly once")
	}
}

func TestWebAuthnChallengeBindsPurposeAndRPAndCannotBeReplayed(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	service := NewService(db, users.NewService(db), tokenStore)
	token, err := service.CreateWebAuthnChallenge(ctx, 0, "registration", "tachyonci.example", "https://tachyonci.example", "session-binding", &webauthn.SessionData{Challenge: "test-challenge"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.ConsumeWebAuthnChallenge(ctx, token, "registration", "other.example", "https://tachyonci.example", "session-binding"); err == nil {
		t.Fatal("challenge was accepted for a different relying-party ID")
	}
	if _, _, err := service.ConsumeWebAuthnChallenge(ctx, token, "registration", "tachyonci.example", "https://other.example", "session-binding"); err == nil {
		t.Fatal("challenge was accepted for a different origin")
	}
	if _, _, err := service.ConsumeWebAuthnChallenge(ctx, token, "registration", "tachyonci.example", "https://tachyonci.example", "other-binding"); err == nil {
		t.Fatal("challenge was accepted for a different session binding")
	}
	session, adminID, err := service.ConsumeWebAuthnChallenge(ctx, token, "registration", "tachyonci.example", "https://tachyonci.example", "session-binding")
	if err != nil || adminID != 0 || session.Challenge != "test-challenge" {
		t.Fatalf("bound challenge consume = (%+v, %d, %v)", session, adminID, err)
	}
	if _, _, err := service.ConsumeWebAuthnChallenge(ctx, token, "registration", "tachyonci.example", "https://tachyonci.example", "session-binding"); err == nil {
		t.Fatal("challenge replay was accepted")
	}
}
