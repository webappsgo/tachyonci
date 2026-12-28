//go:build !windows

package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOperatorSAMLKeypairRejectsPrivateKeyOwnedByAnotherUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing a fixture's owner requires root")
	}
	configDir := filepath.Join(t.TempDir(), "config")
	t.Setenv("CONFIG_DIR", configDir)
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "sp.crt"), []byte("certificate pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(sslDir, "sp.key")
	if err := os.WriteFile(keyPath, []byte("private key pem"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(keyPath, 65534, 65534); err != nil {
		t.Skipf("cannot assign an unprivileged owner to the fixture: %v", err)
	}
	autoGenerate := false
	err := LoadOperatorSAMLKeypair(&SAMLConfig{AutoGenerateCert: &autoGenerate, SPCertPath: "sp.crt", SPKeyPath: "sp.key"})
	if err == nil || !strings.Contains(err.Error(), "current service uid") {
		t.Fatalf("LoadOperatorSAMLKeypair() error = %v; want wrong-owner rejection", err)
	}
}
