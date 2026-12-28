package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOrCreateContactWebhookSecretStoresEncryptedValue(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	secret, err := LoadOrCreateContactWebhookSecret("security", "discord", key)
	if err != nil {
		t.Fatalf("LoadOrCreateContactWebhookSecret() error = %v", err)
	}
	if len(secret) != 43 {
		t.Fatalf("generated secret length = %d, want 43", len(secret))
	}
	reloaded, err := LoadOrCreateContactWebhookSecret("security", "discord", key)
	if err != nil || reloaded != secret {
		t.Fatalf("reloaded secret = %q, %v; want original secret", reloaded, err)
	}
	path := filepath.Join(configDir, "secrets.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if strings.Contains(string(data), secret) || !strings.Contains(string(data), "enc:v1:") {
		t.Fatalf("secrets.yml does not contain only the encrypted webhook secret")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat secrets.yml: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("secrets.yml mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestLoadOrCreateContactWebhookSecretRejectsUnknownScope(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, test := range []struct{ role, transport string }{
		{role: "owner", transport: "discord"},
		{role: "security", transport: "mattermost"},
	} {
		if _, err := LoadOrCreateContactWebhookSecret(test.role, test.transport, key); err == nil {
			t.Errorf("LoadOrCreateContactWebhookSecret(%q, %q) unexpectedly succeeded", test.role, test.transport)
		}
	}
}

func TestLoadOrCreateInboundWebhookSecretIsProviderScopedAndEncrypted(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	githubSecret, err := LoadOrCreateInboundWebhookSecret("github", key)
	if err != nil {
		t.Fatalf("LoadOrCreateInboundWebhookSecret(github) error = %v", err)
	}
	giteaSecret, err := LoadOrCreateInboundWebhookSecret("gitea", key)
	if err != nil {
		t.Fatalf("LoadOrCreateInboundWebhookSecret(gitea) error = %v", err)
	}
	if githubSecret == giteaSecret {
		t.Fatal("different providers received the same inbound webhook secret")
	}
	reloaded, err := LoadOrCreateInboundWebhookSecret("github", key)
	if err != nil || reloaded != githubSecret {
		t.Fatalf("reloaded GitHub secret = %q, %v; want original secret", reloaded, err)
	}
	path := filepath.Join(configDir, "secrets.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if strings.Contains(string(data), githubSecret) || strings.Contains(string(data), giteaSecret) {
		t.Fatal("secrets.yml contains plaintext inbound webhook secret")
	}
	if !strings.Contains(string(data), "webhooks:") || !strings.Contains(string(data), "github:") || !strings.Contains(string(data), "gitea:") {
		t.Fatal("secrets.yml does not store independent provider secret entries")
	}
}

func TestLoadOrCreateInboundWebhookSecretRejectsUnknownProvider(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := LoadOrCreateInboundWebhookSecret("unknown", key); err == nil {
		t.Fatal("unknown inbound webhook provider unexpectedly succeeded")
	}
}
