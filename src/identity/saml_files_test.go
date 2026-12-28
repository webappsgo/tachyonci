package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOperatorSAMLKeypair(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	t.Setenv("CONFIG_DIR", configDir)
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(sslDir, "sp.crt")
	keyPath := filepath.Join(sslDir, "sp.key")
	if err := os.WriteFile(certPath, []byte("certificate pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("private key pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	autoGenerate := false
	config := &SAMLConfig{AutoGenerateCert: &autoGenerate, SPCertPath: "sp.crt", SPKeyPath: "sp.key"}
	if err := LoadOperatorSAMLKeypair(config); err != nil {
		t.Fatal(err)
	}
	if config.SPCertificatePEM != "certificate pem" || config.SPPrivateKeyPEM != "private key pem" {
		t.Fatalf("loaded keypair = (%q, %q)", config.SPCertificatePEM, config.SPPrivateKeyPEM)
	}
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("SAML key permissions = %v, error = %v; want 0600", info, err)
	}
}

func TestLoadOperatorSAMLKeypairRejectsSymlinkedPrivateKey(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	t.Setenv("CONFIG_DIR", configDir)
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(sslDir, "sp.crt")
	keyTarget := filepath.Join(root, "outside.key")
	keyPath := filepath.Join(sslDir, "sp.key")
	if err := os.WriteFile(certPath, []byte("certificate pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyTarget, []byte("private key pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keyTarget, keyPath); err != nil {
		t.Fatal(err)
	}
	autoGenerate := false
	err := LoadOperatorSAMLKeypair(&SAMLConfig{AutoGenerateCert: &autoGenerate, SPCertPath: "sp.crt", SPKeyPath: "sp.key"})
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("LoadOperatorSAMLKeypair() error = %v; want symlink rejection", err)
	}
}

func TestLoadOperatorSAMLKeypairRejectsMissingPaths(t *testing.T) {
	autoGenerate := false
	err := LoadOperatorSAMLKeypair(&SAMLConfig{AutoGenerateCert: &autoGenerate})
	if err == nil || !strings.Contains(err.Error(), "sp_cert_path and sp_key_path") {
		t.Fatalf("LoadOperatorSAMLKeypair error = %v", err)
	}
}

func TestLoadOperatorSAMLKeypairRejectsInlineKeyMaterial(t *testing.T) {
	autoGenerate := false
	err := LoadOperatorSAMLKeypair(&SAMLConfig{
		AutoGenerateCert: &autoGenerate,
		SPCertificatePEM: "certificate pem",
		SPPrivateKeyPEM:  "private key pem",
	})
	if err == nil || !strings.Contains(err.Error(), "must be loaded from sp_cert_path and sp_key_path") {
		t.Fatalf("LoadOperatorSAMLKeypair error = %v", err)
	}
}

func TestEnsureSAMLSPKeypairHonorsGenerationSetting(t *testing.T) {
	autoGenerate := false
	if err := EnsureSAMLSPKeypair(&SAMLConfig{AutoGenerateCert: &autoGenerate}); err == nil {
		t.Fatal("EnsureSAMLSPKeypair accepted missing operator-managed files")
	}
	autoGenerate = true
	config := &SAMLConfig{AutoGenerateCert: &autoGenerate}
	if err := EnsureSAMLSPKeypair(config); err != nil {
		t.Fatal(err)
	}
	if config.SPCertificatePEM == "" || config.SPPrivateKeyPEM == "" {
		t.Fatal("EnsureSAMLSPKeypair did not generate a keypair")
	}
}
