package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrateLegacyInboundWebhookSecret(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	serverConfig := "server:\n  security:\n    webhook_secret: shared-secret\nwebhooks:\n  github:\n    secret: existing-github-secret\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(serverConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "10-custom.yml"), []byte("webhooks:\n  gitlab:\n    secret: existing-gitlab-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("webhooks:\n  gitea:\n    secret: enc:v1:existing\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	migrated, err := MigrateLegacyInboundWebhookSecret("shared-secret", key)
	if err != nil {
		t.Fatalf("MigrateLegacyInboundWebhookSecret() error = %v", err)
	}
	if strings.Join(migrated, ",") != "bitbucket,forgejo" {
		t.Fatalf("migrated providers = %v, want [bitbucket forgejo]", migrated)
	}

	for provider, want := range map[string]string{
		"github": "existing-github-secret", "gitlab": "existing-gitlab-secret",
		"bitbucket": "shared-secret", "forgejo": "shared-secret",
	} {
		secret, err := LoadOrCreateInboundWebhookSecret(provider, key)
		if err != nil || secret != want {
			t.Errorf("provider %s secret = %q, %v; want %q", provider, secret, err, want)
		}
	}
	mainAfter, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	dropInAfter, err := os.ReadFile(filepath.Join(configDir, "server.d", "10-custom.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mainAfter), "webhook_secret:") || strings.Contains(string(mainAfter), "existing-github-secret") || strings.Contains(string(dropInAfter), "existing-gitlab-secret") {
		t.Fatal("legacy or provider secret remained in a source configuration file")
	}
	for _, backup := range []string{"server.yml.bak", filepath.Join("server.d", "10-custom.yml.bak"), "secrets.yml.bak"} {
		if _, err := os.Stat(filepath.Join(configDir, backup)); err != nil {
			t.Errorf("backup %s missing: %v", backup, err)
		}
	}
	if _, err := MigrateLegacyInboundWebhookSecret("shared-secret", key); err != nil {
		t.Fatalf("second migration was not idempotent: %v", err)
	}
}

func TestMigrateLegacyInboundWebhookSecretDiscardsEmptySharedValue(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  security:\n    webhook_secret: ''\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if migrated, err := MigrateLegacyInboundWebhookSecret("", base64.StdEncoding.EncodeToString(make([]byte, 32))); err != nil || len(migrated) != 0 {
		t.Fatalf("empty shared secret migration = %v, %v; want no providers and no error", migrated, err)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "webhook_secret:") {
		t.Fatal("empty legacy shared secret was not removed")
	}
}
