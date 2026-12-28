package securitykey

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/ecdh"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestGenerateLoadFingerprintAndDelete(t *testing.T) {
	dir := t.TempDir()
	secret := bytes.Repeat([]byte{0x5a}, keySize)
	manager, err := NewManager(dir, secret)
	if err != nil {
		t.Fatal(err)
	}
	info, err := manager.Generate("TachyonCI Security <security@example.com>")
	if err != nil {
		t.Fatal(err)
	}
	if info.Fingerprint == "" || !info.ExpiresAt.After(info.CreatedAt) || !bytes.Contains(info.PublicKey, []byte("BEGIN PGP PUBLIC KEY BLOCK")) {
		t.Fatalf("unexpected generated key info: %+v", info)
	}
	if got, err := manager.Fingerprint(); err != nil || got != info.Fingerprint {
		t.Fatalf("Fingerprint() = %q, %v; want %q", got, err, info.Fingerprint)
	}
	public, err := manager.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(public))
	if err != nil || len(entities) != 1 {
		t.Fatalf("public key did not parse as one entity: %v", err)
	}
	entity := entities[0]
	if entity.PrimaryKey.PubKeyAlgo != packet.PubKeyAlgoEdDSA {
		t.Fatalf("primary algorithm = %v, want EdDSA", entity.PrimaryKey.PubKeyAlgo)
	}
	if len(entity.Subkeys) != 1 || entity.Subkeys[0].PublicKey.PubKeyAlgo != packet.PubKeyAlgoECDH {
		t.Fatalf("encryption subkey is not Curve25519/X25519: %#v", entity.Subkeys)
	}
	curve, ok := entity.Subkeys[0].PublicKey.PublicKey.(*ecdh.PublicKey)
	if !ok || !strings.EqualFold(curve.GetCurve().GetCurveName(), string(packet.Curve25519)) {
		t.Fatalf("encryption subkey curve is not Curve25519: %#v", entity.Subkeys[0].PublicKey.PublicKey)
	}
	private, err := manager.DecryptPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(private)); err != nil {
		t.Fatalf("decrypted private key did not parse: %v", err)
	}
	privatePath := filepath.Join(dir, "security", privateName)
	stat, err := os.Stat(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	if stat.Mode().Perm() != 0600 {
		t.Fatalf("private-key permissions = %04o, want 0600", stat.Mode().Perm())
	}
	if err := manager.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(privatePath); !os.IsNotExist(err) {
		t.Fatalf("private key still exists after delete: %v", err)
	}
	if _, err := manager.PublicKey(); !os.IsNotExist(err) {
		t.Fatalf("public key still exists after delete: %v", err)
	}
}

func TestBackupKeyMaterialRoundTripAndKeyserverState(t *testing.T) {
	secret := bytes.Repeat([]byte{0x6d}, keySize)
	source, err := NewManager(t.TempDir(), secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.Generate("TachyonCI Security <security@example.com>"); err != nil {
		t.Fatal(err)
	}
	public, encrypted, metadata, err := source.ExportBackupKeyMaterial()
	if err != nil {
		t.Fatal(err)
	}
	target, err := NewManager(t.TempDir(), secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.RestoreBackupKeyMaterial(public, encrypted, metadata); err != nil {
		t.Fatal(err)
	}
	if fingerprint, err := target.Fingerprint(); err != nil || fingerprint != metadata.Fingerprint {
		t.Fatalf("restored fingerprint = %q, %v; want %q", fingerprint, err, metadata.Fingerprint)
	}
	if err := target.RestoreBackupKeyMaterial(public, encrypted, KeyInfo{Fingerprint: strings.Repeat("0", 40)}); err == nil {
		t.Fatal("restore accepted metadata for a different fingerprint")
	}
	state, err := source.ExportKeyserverState()
	if err != nil {
		t.Fatal(err)
	}
	if err := target.ImportKeyserverState(state); err != nil {
		t.Fatal(err)
	}
	if err := target.ImportKeyserverState([]byte(`{"records":[{"fingerprint":"bad"}]}`)); err == nil {
		t.Fatal("state import accepted an invalid fingerprint")
	}
}

func TestStagedRotationSigningRecoveryAndRetiredKeyCleanup(t *testing.T) {
	dir := t.TempDir()
	manager, err := NewManager(dir, bytes.Repeat([]byte{0x33}, keySize))
	if err != nil {
		t.Fatal(err)
	}
	initial, err := manager.StageRotation("TachyonCI Security <security@example.com>")
	if err != nil {
		t.Fatal(err)
	}
	if len(initial.Signature) != 0 {
		t.Fatal("initial key unexpectedly has a transition signature")
	}
	if promoted, err := manager.RecoverStaged(initial.Fingerprint); err != nil || !promoted {
		t.Fatalf("initial recovery = %t, %v; want promoted", promoted, err)
	}
	oldPublic, err := manager.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	oldEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(oldPublic))
	if err != nil {
		t.Fatal(err)
	}
	staged, err := manager.StageRotation("TachyonCI Security <security@example.com>")
	if err != nil {
		t.Fatal(err)
	}
	if len(staged.Signature) == 0 {
		t.Fatal("rotation did not produce a transition signature")
	}
	stagedPublic, err := os.ReadFile(filepath.Join(dir, "security", publicStage))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(oldEntities, bytes.NewReader(stagedPublic), bytes.NewReader(staged.Signature), nil); err != nil {
		t.Fatalf("transition signature did not verify with previous key: %v", err)
	}
	if promoted, err := manager.RecoverStaged("not-the-committed-fingerprint"); err != nil || promoted {
		t.Fatalf("uncommitted recovery = %t, %v; want discarded", promoted, err)
	}
	if got, err := manager.Fingerprint(); err != nil || got != initial.Fingerprint {
		t.Fatalf("active fingerprint after discard = %q, %v; want %q", got, err, initial.Fingerprint)
	}
	staged, err = manager.StageRotation("TachyonCI Security <security@example.com>")
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.PromoteStaged(); err != nil {
		t.Fatal(err)
	}
	if got, err := manager.Fingerprint(); err != nil || got != staged.Fingerprint {
		t.Fatalf("active fingerprint after promotion = %q, %v; want %q", got, err, staged.Fingerprint)
	}
	if _, err := manager.DecryptPrivateKey(); err != nil {
		t.Fatalf("promoted private key cannot be decrypted: %v", err)
	}
	oldPath := filepath.Join(dir, "security", oldPrivate)
	if _, err := os.Stat(oldPath); err != nil {
		t.Fatalf("retired private key missing: %v", err)
	}
	oldTime := time.Now().Add(-31 * 24 * time.Hour)
	if err := os.Chtimes(oldPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if removed, err := manager.CleanupExpiredOldKey(time.Now()); err != nil || !removed {
		t.Fatalf("expired-key cleanup = %t, %v; want removed", removed, err)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("retired private key still exists after cleanup: %v", err)
	}
}

func TestEnvelopeRejectsWrongSecretAndModifiedMetadata(t *testing.T) {
	dir := t.TempDir()
	secret := bytes.Repeat([]byte{0x11}, keySize)
	manager, err := NewManager(dir, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Generate("TachyonCI Security <security@example.com>"); err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(dir, "security", privateName)
	data, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	wrongSecretManager, err := NewManager(dir, bytes.Repeat([]byte{0x22}, keySize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongSecretManager.DecryptPrivateKey(); err == nil {
		t.Fatal("DecryptPrivateKey() succeeded with the wrong installation secret")
	}
	var envelopeData map[string]any
	if err := json.Unmarshal(data, &envelopeData); err != nil {
		t.Fatal(err)
	}
	kdf := envelopeData["kdf"].(map[string]any)
	kdf["memory_kib"] = float64(1024)
	modified, err := json.Marshal(envelopeData)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privatePath, modified, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.DecryptPrivateKey(); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("DecryptPrivateKey() error = %v, want unsupported profile", err)
	}
}

func TestGenerateRejectsInvalidIdentityAndSecret(t *testing.T) {
	if _, err := NewManager(t.TempDir(), []byte("short")); err == nil {
		t.Fatal("NewManager() accepted a short installation secret")
	}
	manager, err := NewManager(t.TempDir(), bytes.Repeat([]byte{1}, keySize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Generate("security@example.com"); err == nil {
		t.Fatal("Generate() accepted an identity without a display name")
	}
	if _, err := manager.Generate("TachyonCI Security <security@example.com>"); err != nil {
		t.Fatalf("valid identity rejected: %v", err)
	}
	if got := keyLifetime; got != 2*365*24*time.Hour {
		t.Fatalf("key lifetime = %v, want two years", got)
	}
}

func TestInstallationSecretRekeyStagesWithoutReplacingAndPromotesForNewSecret(t *testing.T) {
	dir := t.TempDir()
	oldSecret := bytes.Repeat([]byte{0x31}, keySize)
	newSecret := bytes.Repeat([]byte{0x72}, keySize)
	manager, err := NewManager(dir, oldSecret)
	if err != nil {
		t.Fatal(err)
	}
	generated, err := manager.Generate("TachyonCI Security <security@example.com>")
	if err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(dir, "security", privateName)
	stagePath := filepath.Join(dir, "security", installationRekeyStage)
	activeBefore, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.StageInstallationSecretRekey(newSecret); err != nil {
		t.Fatal(err)
	}
	activeDuringStage, err := os.ReadFile(privatePath)
	if err != nil || !bytes.Equal(activeDuringStage, activeBefore) {
		t.Fatalf("active private key changed during staging: equal=%t error=%v", bytes.Equal(activeDuringStage, activeBefore), err)
	}
	stageInfo, err := os.Stat(stagePath)
	if err != nil || stageInfo.Mode().Perm() != 0o600 {
		t.Fatalf("rekey stage permissions = %v, error %v; want 0600", stageInfo, err)
	}
	if _, err := manager.PromoteInstallationSecretRekey(); err == nil || !strings.Contains(err.Error(), "active installation secret") {
		t.Fatalf("old-secret manager promoted a new-secret stage: %v", err)
	}
	newManager, err := NewManager(dir, newSecret)
	if err != nil {
		t.Fatal(err)
	}
	promoted, err := newManager.PromoteInstallationSecretRekey()
	if err != nil || !promoted {
		t.Fatalf("new-secret promotion = %t, %v", promoted, err)
	}
	if fingerprint, err := newManager.Fingerprint(); err != nil || fingerprint != generated.Fingerprint {
		t.Fatalf("rekey changed public fingerprint: %q, %v; want %q", fingerprint, err, generated.Fingerprint)
	}
	if _, err := newManager.DecryptPrivateKey(); err != nil {
		t.Fatalf("promoted private key did not decrypt under new secret: %v", err)
	}
	if _, err := os.Stat(stagePath); !os.IsNotExist(err) {
		t.Fatalf("rekey stage remains after promotion: %v", err)
	}
	if promoted, err := newManager.PromoteInstallationSecretRekey(); err != nil || promoted {
		t.Fatalf("promotion without a stage = %t, %v; want false", promoted, err)
	}
}
