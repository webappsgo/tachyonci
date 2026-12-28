package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEncryptionKeyRotationStagePromotesAtomically(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	current := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	next := "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU="
	backupCiphertext, err := encryptSecretAt("backup-secret", current, backupPasswordSecretPath)
	if err != nil {
		t.Fatal(err)
	}
	initial := "server:\n  security:\n    encryption_key: " + current + "\n    encryption_key_version: 4\nbackup:\n  encryption:\n    password: " + backupCiphertext + "\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	rotatedAt := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	if err := StageEncryptionKeyRotation(current, next, 5, rotatedAt); err != nil {
		t.Fatal(err)
	}
	stage, found, err := ValidateEncryptionKeyRotationStage()
	if err != nil || !found || stage.Version != 5 || !stage.RotatedAt.Equal(rotatedAt) {
		t.Fatalf("ValidateEncryptionKeyRotationStage() = (%+v, %v, %v)", stage, found, err)
	}
	stageInfo, err := os.Stat(filepath.Join(configDir, stagedSecretsFile))
	if err != nil || stageInfo.Mode().Perm() != 0o600 {
		t.Fatalf("staged secrets mode = %v, error = %v; want 0600", stageInfo, err)
	}
	active, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil || !strings.Contains(string(active), current) || strings.Contains(string(active), next) {
		t.Fatalf("active secrets changed before promotion: %s (error %v)", active, err)
	}
	if err := PromoteEncryptionKeyRotation(); err != nil {
		t.Fatal(err)
	}
	active, err = os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil || !strings.Contains(string(active), next) || strings.Contains(string(active), current) {
		t.Fatalf("active secrets after promotion = %s (error %v)", active, err)
	}
	root, err := parseSecretYAML(active, "secrets.yml")
	if err != nil {
		t.Fatal(err)
	}
	backup := yamlMappingLookup(root.Content[0], "backup", "encryption", "password")
	if backup == nil {
		t.Fatal("staged encryption-key promotion dropped the backup password")
	}
	plaintext, err := decryptSecretAt(backup.Value, next, backupPasswordSecretPath)
	if err != nil || plaintext != "backup-secret" {
		t.Fatalf("re-encrypted secret = (%q, %v), want original plaintext", plaintext, err)
	}
	if _, err := os.Stat(filepath.Join(configDir, stagedSecretsFile)); !os.IsNotExist(err) {
		t.Fatalf("staged file still exists after promotion: %v", err)
	}
}

func TestValidateEncryptionKeyRotationStageAllowsNoStage(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	stage, found, err := ValidateEncryptionKeyRotationStage()
	if err != nil || found || stage != (EncryptionKeyRotationStage{}) {
		t.Fatalf("ValidateEncryptionKeyRotationStage() = (%+v, %v, %v), want empty stage", stage, found, err)
	}
}

func TestEncryptionKeyRotationRejectsUnexpectedStageAndVersion(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	current := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	next := "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU="
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  security:\n    encryption_key: "+current+"\n    encryption_key_version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := StageEncryptionKeyRotation(current, next, 3, time.Now().UTC()); err == nil {
		t.Fatal("StageEncryptionKeyRotation() accepted a skipped version")
	}
	if err := os.WriteFile(filepath.Join(configDir, stagedSecretsFile), []byte("incomplete"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := StageEncryptionKeyRotation(current, next, 2, time.Now().UTC()); err == nil {
		t.Fatal("StageEncryptionKeyRotation() replaced an existing recovery stage")
	}
}

func TestClusterEncryptionRotationEnvelopeUsesPreviousKey(t *testing.T) {
	previous := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	next := "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU="
	envelope, err := EncodeClusterEncryptionKeyRotation(next, previous, 2)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(envelope, next) || !strings.HasPrefix(envelope, "enc:v1:") {
		t.Fatal("cluster envelope exposed the new key or used an unexpected format")
	}
	decoded, err := DecodeClusterEncryptionKeyRotation(envelope, previous)
	if err != nil || decoded.Key != next || decoded.Version != 2 {
		t.Fatalf("decoded cluster update = (%+v, %v)", decoded, err)
	}
	if _, err := DecodeClusterEncryptionKeyRotation(envelope, next); err == nil {
		t.Fatal("cluster envelope decrypted with a key other than the previous key")
	}
}
