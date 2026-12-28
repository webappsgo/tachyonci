package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/paths"
)

func TestApplyClusterJoinFilesReplacesConnectionSecretsAndWritesTLS(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: production\ndb:\n  driver: postgres\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  token: old-token\nsecurity:\n  encryption_key: old-key\n  encryption_key_version: 2\ndb:\n  password: old-db-password\ncache:\n  password: old-cache-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	join := ClusterJoinFiles{
		Database:             DatabaseConfig{Driver: "postgres", Host: "db.example.test", Port: "5432", Name: "tachyonci", Username: "tachyonci", Password: "new-db-password", SSLMode: "require", SSLCa: "db-ca.pem"},
		Cache:                CacheConfig{Type: "valkey", Host: "cache.example.test", Port: 6379, TLS: true, TLSSkipVerify: false},
		EncryptionKey:        "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
		EncryptionKeyVersion: 3,
		Cluster:              ClusterConfig{Enabled: true, NodeID: "node-two", DisplayName: "Node Two", PublicURL: "https://node-two.example.test"},
		Secrets: map[string]string{
			"server.token": "new-token", "security.encryption_key_version": "3",
			"auth.ldap.providers.#0.bind_password": "cluster-bind-password",
		},
		TLSFiles: map[string][]byte{"db-ca.pem": []byte("certificate data")},
	}
	if err := ApplyClusterJoinFiles(join); err != nil {
		t.Fatalf("ApplyClusterJoinFiles() error = %v", err)
	}
	serverConfig, err := os.ReadFile(paths.ConfigFile())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverConfig), "new-db-password") || !strings.Contains(string(serverConfig), "node_id: node-two") || !strings.Contains(string(serverConfig), "driver: postgres") {
		t.Fatalf("server.yml does not contain the sanitized cluster config: %s", serverConfig)
	}
	secrets, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"new-token", "new-db-password", `encryption_key_version: "3"`, "bind_password: cluster-bind-password"} {
		if !strings.Contains(string(secrets), want) {
			t.Errorf("secrets.yml missing %q: %s", want, secrets)
		}
	}
	for _, unwanted := range []string{"old-token", "old-db-password", "old-cache-password"} {
		if strings.Contains(string(secrets), unwanted) {
			t.Errorf("secrets.yml retained replaced value %q", unwanted)
		}
	}
	tlsContents, err := os.ReadFile(filepath.Join(paths.SSLDir(), "db-ca.pem"))
	if err != nil || string(tlsContents) != "certificate data" {
		t.Fatalf("TLS file = %q, error = %v", tlsContents, err)
	}
}

func TestClusterJoinSecretValuesFlattensScalarSequenceValues(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	data := []byte("security:\n  encryption_key_version: 4\nauth:\n  oidc:\n    providers:\n      - client_secret: first\n      - client_secret: second\n")
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	values, err := ClusterJoinSecretValues()
	if err != nil {
		t.Fatalf("ClusterJoinSecretValues() error = %v", err)
	}
	for key, want := range map[string]string{
		"security.encryption_key_version":      "4",
		"auth.oidc.providers.#0.client_secret": "first",
		"auth.oidc.providers.#1.client_secret": "second",
	} {
		if got := values[key]; got != want {
			t.Errorf("ClusterJoinSecretValues()[%q] = %q, want %q", key, got, want)
		}
	}
}

func TestBuildNotificationRetentionDaysDefaultsAndValidatesRange(t *testing.T) {
	if got, err := buildNotificationRetentionDays(fileNotify{}); err != nil || got != 30 {
		t.Fatalf("default notification retention = %d, error = %v", got, err)
	}
	for _, value := range []int{1, 3650} {
		got, err := buildNotificationRetentionDays(fileNotify{RetentionDays: &value})
		if err != nil || got != value {
			t.Errorf("retention %d = %d, error = %v", value, got, err)
		}
	}
	for _, value := range []int{0, 3651} {
		if _, err := buildNotificationRetentionDays(fileNotify{RetentionDays: &value}); err == nil {
			t.Errorf("retention %d was accepted", value)
		}
	}
}

func TestApplyClusterLeaveSQLitePreparedCanRollbackConfigFiles(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	serverConfig := []byte("server:\n  mode: production\ncluster:\n  enabled: true\ndb:\n  driver: postgres\n")
	secrets := []byte("security:\n  encryption_key: shared-key\n")
	configPath := filepath.Join(configDir, "server.yml")
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(configPath, serverConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, secrets, 0o600); err != nil {
		t.Fatal(err)
	}
	standaloneKey, err := GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := ApplyClusterLeaveSQLitePrepared(nil, standaloneKey, nil)
	if err != nil {
		t.Fatalf("ApplyClusterLeaveSQLitePrepared() error = %v", err)
	}
	if rollback == nil {
		t.Fatal("ApplyClusterLeaveSQLitePrepared() returned no rollback")
	}
	if err := rollback(); err != nil {
		t.Fatalf("rollback prepared leave config: %v", err)
	}
	for path, want := range map[string][]byte{configPath: serverConfig, secretsPath: secrets} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != string(want) {
			t.Errorf("restored %s = %q, error %v; want %q", filepath.Base(path), got, err, want)
		}
	}
}

func TestApplyClusterLeaveSQLiteRemovesClusterSecrets(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	serverConfig := []byte("server:\n  mode: production\ncluster:\n  enabled: true\n  node_id: node-two\ndb:\n  driver: postgres\n  host: db.example.test\n  port: '5432'\n  name: tachyonci\n  username: tachyonci\n  sslmode: require\n  ssl_ca: db-ca.pem\n  replicas:\n    - url: postgres://replica.example.test/tachyonci\ncache:\n  type: valkey\n")
	secrets := []byte("db:\n  password: remote-password\n  token: remote-token\nsecurity:\n  encryption_key: shared-encryption-key\n  encryption_key_version: 3\nmail:\n  password: shared-mail-password\n")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), serverConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), secrets, 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "zzz.yml"), []byte("server:\n  branding:\n    title: Later Drop-In\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sharedSettings := map[string]string{
		"server.branding.title":        `"Standalone Brand"`,
		"limit.read.requests":          "120",
		"server.security.auth_methods": `["password","passkey"]`,
	}
	standaloneKey, err := GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	mailSecret, err := EncryptSensitiveValue("standalone-mail-password", standaloneKey, "mail.password")
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyClusterLeaveSQLite(sharedSettings, standaloneKey, map[string]string{"mail.password": mailSecret}); err != nil {
		t.Fatalf("ApplyClusterLeaveSQLite() error = %v", err)
	}
	serverAfter, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"driver: sqlite", "type: valkey"} {
		if !strings.Contains(string(serverAfter), want) {
			t.Errorf("server.yml missing %q after leave: %s", want, serverAfter)
		}
	}
	for _, unwanted := range []string{"postgres", "db.example.test", "remote-password", "replica.example.test", "ssl_ca", "node_id", "cluster:"} {
		if strings.Contains(string(serverAfter), unwanted) {
			t.Errorf("server.yml retained remote database value %q: %s", unwanted, serverAfter)
		}
	}
	secretsAfter, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{"remote-password", "remote-token", "shared-encryption-key", "shared-mail-password"} {
		if strings.Contains(string(secretsAfter), unwanted) {
			t.Fatalf("secrets.yml retained cluster secret %q: %s", unwanted, secretsAfter)
		}
	}
	for _, want := range []string{"encryption_key: " + standaloneKey, "encryption_key_version: 1"} {
		if !strings.Contains(string(secretsAfter), want) {
			t.Fatalf("secrets.yml missing standalone key metadata %q: %s", want, secretsAfter)
		}
	}
	storedSecrets, err := ClusterJoinSecretValues()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptSensitiveValue(storedSecrets["mail.password"], standaloneKey, "mail.password"); err != nil || got != "standalone-mail-password" {
		t.Fatalf("standalone mail secret = %q, err %v", got, err)
	}
	clusterSettings, err := os.ReadFile(filepath.Join(configDir, "server.d", "cluster.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"title: Standalone Brand", "requests: 120", "auth_methods:", "- password", "- passkey"} {
		if !strings.Contains(string(clusterSettings), want) {
			t.Errorf("standalone settings are missing %q: %s", want, clusterSettings)
		}
	}
	loaded, err := loadFileConfig()
	if err != nil {
		t.Fatalf("loadFileConfig() error = %v", err)
	}
	if loaded.Server.Branding.Title != "Standalone Brand" {
		t.Fatalf("shared setting title = %q, want the generated cluster.yml value", loaded.Server.Branding.Title)
	}
}
