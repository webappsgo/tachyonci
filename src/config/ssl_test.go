package config

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

func tlsTestConfig(t *testing.T, serverYAML string) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(serverYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestTLSCanonicalSaveAndLoad(t *testing.T) {
	dir := tlsTestConfig(t, "server:\n  fqdn: example.test\n  ssl:\n    enabled: true\n    cert: /config/tachyonci/server.crt\n    key: /config/tachyonci/server.key\n")
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  security:\n    encryption_key: "+key+"\n    encryption_key_version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := TLSLetsEncryptConfig{Enabled: true, Challenge: "dns-01", Email: "ops@example.test", DNSProvider: "cloudflare", DNSCredentials: map[string]string{"CF_DNS_API_TOKEN": "secret-value"}}
	if err := SaveTLSLetsEncryptSettings(settings, key); err != nil {
		t.Fatal(err)
	}
	server, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(server), "ssl:") || strings.Contains(string(server), "server:\n  ssl:") || strings.Contains(string(server), "dns_credentials") {
		t.Fatalf("server.yml does not use canonical non-secret SSL settings: %s", server)
	}
	if !strings.Contains(string(secrets), "ssl:") || !strings.Contains(string(secrets), "enc:v1:") || strings.Contains(string(secrets), "secret-value") {
		t.Fatalf("secrets.yml does not contain encrypted canonical credentials: %s", secrets)
	}
	loadedConfig, err := loadFileConfig()
	if err != nil || !loadedConfig.Server.SSL.Enabled || !loadedConfig.SSL.Enabled || loadedConfig.Server.SSL.Cert != "/config/tachyonci/server.crt" || loadedConfig.Server.SSL.Key != "/config/tachyonci/server.key" || !loadedConfig.Server.SSL.LetsEncrypt.Enabled || loadedConfig.Server.SSL.LetsEncrypt.DNSProvider != "cloudflare" || loadedConfig.Server.SSL.LetsEncrypt.Challenge != "dns-01" {
		t.Fatalf("canonical SSL settings were not loaded into runtime configuration: %+v, %v", loadedConfig.Server.SSL, err)
	}
	serverConfig, err := buildServerConfig(loadedConfig)
	if err != nil || !serverConfig.TLSEnabled {
		t.Fatalf("buildServerConfig() TLS enabled = %t, want true (error: %v)", serverConfig.TLSEnabled, err)
	}
	runtimeConfig, err := LoadRuntime()
	if err != nil || !runtimeConfig.Server.TLSEnabled {
		t.Fatalf("LoadRuntime() TLS enabled = %t, want true (error: %v)", runtimeConfig != nil && runtimeConfig.Server.TLSEnabled, err)
	}
	afterFirstLoad, err := loadFileConfig()
	if err != nil || !afterFirstLoad.Server.SSL.Enabled || afterFirstLoad.Server.SSL.Cert != "/config/tachyonci/server.crt" || afterFirstLoad.Server.SSL.Key != "/config/tachyonci/server.key" {
		t.Fatalf("SSL settings after first LoadRuntime() = %+v (error: %v)", afterFirstLoad.Server.SSL, err)
	}
	loaded, found, migrated, err := LoadTLSLetsEncryptCredentials(nil, key)
	if err != nil || !found || migrated || loaded["CF_DNS_API_TOKEN"] != "secret-value" {
		t.Fatalf("LoadTLSLetsEncryptCredentials() = (%v, %t, %t, %v)", loaded, found, migrated, err)
	}
}

func TestTLSLegacyMigrationAndRepeatedStart(t *testing.T) {
	dir := tlsTestConfig(t, "# keep this comment\nserver:\n  ssl:\n    enabled: true\n    letsencrypt:\n      dns_credentials_CF_TOKEN: legacy-value\n")
	path := filepath.Join(dir, "server.yml")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	first := migrateLegacyTLSKeys(path, original)
	if !strings.Contains(string(first), "ssl:") || strings.Contains(string(first), "server:\n  ssl:") || !strings.Contains(string(first), "# keep this comment") {
		t.Fatalf("legacy migration did not preserve canonical keys/comments: %s", first)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("legacy backup differs from source: %q, %v", backup, err)
	}
	second := migrateLegacyTLSKeys(path, first)
	if string(second) != string(first) {
		t.Fatalf("repeated migration changed canonical file: %s", second)
	}
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	loaded, found, migrated, err := LoadTLSLetsEncryptCredentials(map[string]string{"CF_TOKEN": "legacy-value"}, key)
	if err != nil || !found || !migrated || loaded["CF_TOKEN"] != "legacy-value" {
		t.Fatalf("legacy credential conversion = (%v, %t, %t, %v)", loaded, found, migrated, err)
	}
}

func TestTLSLegacyCredentialCollisionCanonicalMapWins(t *testing.T) {
	dir := tlsTestConfig(t, "ssl:\n  letsencrypt:\n    dns_credentials:\n      CF_TOKEN: canonical\n    dns_credentials_CF_TOKEN: legacy\n")
	var output bytes.Buffer
	oldOutput := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(oldOutput) })
	warnTLSMigrationOnce = sync.Once{}
	path := filepath.Join(dir, "server.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	migrated := migrateLegacyTLSKeys(path, data)
	if strings.Contains(string(migrated), "dns_credentials_CF_TOKEN") || !strings.Contains(string(migrated), "CF_TOKEN: canonical") {
		t.Fatalf("canonical map did not win collision: %s", migrated)
	}
	if !strings.Contains(output.String(), "dns_credentials_CF_TOKEN") {
		t.Fatalf("collision warning did not name the flat legacy key: %s", output.String())
	}
}

func TestTLSProviderAliasesEqualAndCanonicalWins(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)
	for name, source := range map[string]string{
		"equal":     "server:\n  ssl:\n    dns01:\n      provider: cloudflare\n    letsencrypt:\n      provider: cloudflare\n",
		"canonical": "ssl:\n  letsencrypt:\n    dns_provider: route53\nserver:\n  ssl:\n    dns01:\n      provider: cloudflare\n    letsencrypt:\n      provider: cloudflare\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.yml")
			if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			migrated := migrateLegacyTLSKeys(path, []byte(source))
			var document yaml.Node
			if err := yaml.Unmarshal(migrated, &document); err != nil {
				t.Fatal(err)
			}
			provider := yamlMappingLookup(document.Content[0], "ssl", "letsencrypt", "dns_provider")
			want := "cloudflare"
			if name == "canonical" {
				want = "route53"
			}
			if provider == nil || provider.Value != want {
				t.Fatalf("migrated provider = %#v; want %q", provider, want)
			}
		})
	}
}

func TestTLSProviderAliasConflictPreservesSourceAndDegrades(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)
	path := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  ssl:\n    dns01:\n      provider: cloudflare\n    letsencrypt:\n      provider: route53\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	tlsConfigDegraded.Store(false)
	warnTLSMigrationOnce = sync.Once{}
	migrated := migrateLegacyTLSKeys(path, original)
	if !tlsConfigDegraded.Load() || !strings.Contains(string(migrated), "server:") || !strings.Contains(string(migrated), "dns01:") || !strings.Contains(string(migrated), "provider: route53") {
		t.Fatalf("provider conflict was not preserved and degraded: %s", migrated)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("provider conflict backup = %q, %v", backup, err)
	}
}

func TestTLSLegacyEncryptedCredentialJSONMigratesEncryptedFlatMap(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	legacyJSON, err := encryptSecretAt(`{"CF_TOKEN":"secret","CF_ZONE":"zone"}`, key, "server.ssl.letsencrypt.credentials_encrypted")
	if err != nil {
		t.Fatal(err)
	}
	source := "server:\n  security:\n    encryption_key: " + key + "\n  ssl:\n    letsencrypt:\n      provider: cloudflare\n      credentials_encrypted: " + legacyJSON + "\n"
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	migrated := migrateLegacyTLSKeys(path, []byte(source))
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	credentials := yamlMappingLookup(document.Content[0], "ssl", "letsencrypt", "dns_credentials")
	if credentials == nil || yamlMappingLookup(credentials, "CF_TOKEN") == nil || yamlMappingLookup(credentials, "CF_ZONE") == nil || yamlMappingLookup(credentials, "CF_TOKEN").Value == "secret" {
		t.Fatalf("encrypted JSON did not become an encrypted flat map: %s", migrated)
	}
	provider := yamlMappingLookup(document.Content[0], "ssl", "letsencrypt", "dns_provider")
	if provider == nil || provider.Value != "cloudflare" || strings.Contains(string(migrated), "credentials_encrypted") || strings.Contains(string(migrated), "CF_TOKEN: secret") {
		t.Fatalf("encrypted JSON migration retained legacy or plaintext data: %s", migrated)
	}
}

func TestTLSLegacyEncryptedCredentialJSONCollisionPreservesSourceAndDegrades(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	legacyJSON, err := encryptSecretAt(`{"CF_TOKEN":"secret"}`, key, "server.ssl.letsencrypt.credentials_encrypted")
	if err != nil {
		t.Fatal(err)
	}
	source := []byte("security:\n  encryption_key: " + key + "\nssl:\n  letsencrypt:\n    dns_provider: cloudflare\n    dns_credentials:\n      CF_TOKEN: existing\nserver:\n  ssl:\n    letsencrypt:\n      credentials_encrypted: " + legacyJSON + "\n")
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, source, 0o600); err != nil {
		t.Fatal(err)
	}
	tlsConfigDegraded.Store(false)
	migrated := migrateLegacyTLSKeys(path, source)
	if !tlsConfigDegraded.Load() || string(migrated) != string(source) {
		t.Fatalf("collision should preserve original source and degrade: %s", migrated)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || string(backup) != string(source) {
		t.Fatalf("collision backup = %q, %v", backup, err)
	}
}

func TestTLSLegacyEncryptedCredentialJSONInvalidInputsPreserveSource(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	invalidJSON, err := encryptSecretAt(`[]`, key, "server.ssl.letsencrypt.credentials_encrypted")
	if err != nil {
		t.Fatal(err)
	}
	validJSON, err := encryptSecretAt(`{"CF_TOKEN":"secret"}`, key, "server.ssl.letsencrypt.credentials_encrypted")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"invalid ciphertext":  "server:\n  security:\n    encryption_key: " + key + "\n  ssl:\n    letsencrypt:\n      provider: cloudflare\n      credentials_encrypted: enc:v1:invalid\n",
		"invalid JSON object": "server:\n  security:\n    encryption_key: " + key + "\n  ssl:\n    letsencrypt:\n      provider: cloudflare\n      credentials_encrypted: " + invalidJSON + "\n",
		"missing provider":    "server:\n  security:\n    encryption_key: " + key + "\n  ssl:\n    letsencrypt:\n      credentials_encrypted: " + validJSON + "\n",
	}
	for name, source := range cases {
		t.Run(name, func(t *testing.T) {
			tlsConfigDegraded.Store(false)
			warnTLSMigrationOnce = sync.Once{}
			path := filepath.Join(t.TempDir(), "server.yml")
			if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			migrated := migrateLegacyTLSKeys(path, []byte(source))
			if !tlsConfigDegraded.Load() || string(migrated) != source {
				t.Fatalf("invalid migration should preserve input and degrade: %s", migrated)
			}
			backup, err := os.ReadFile(path + ".bak")
			if err != nil || string(backup) != source {
				t.Fatalf("invalid migration backup = %q, %v", backup, err)
			}
		})
	}
}

func TestTLSFailedLegacyEncryptedMigrationPreservesSource(t *testing.T) {
	dir := tlsTestConfig(t, "ssl:\n  letsencrypt:\n    dns_credentials_CF_TOKEN: enc:v1:unreadable\n")
	path := filepath.Join(dir, "server.yml")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = LoadTLSLetsEncryptCredentials(map[string]string{"CF_TOKEN": "enc:v1:unreadable"}, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err == nil {
		t.Fatal("expected legacy encrypted credential migration to fail")
	}
	current, readErr := os.ReadFile(path)
	if readErr != nil || string(current) != string(original) {
		t.Fatalf("failed migration changed source data: %q, %v", current, readErr)
	}
}
