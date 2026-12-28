package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSaveDatabaseSettingsEncryptsSecretsAndKeepsConnectionFieldsCanonical(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	key := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	password := "db-password-value"
	token := "libsql-token-value"
	settings := DatabaseConfig{Driver: "postgres", Host: "db.example.test", Port: "5432", Name: "app", Username: "appuser", SSLMode: "verify-full"}
	if err := SaveDatabaseSettings(settings, &password, &token, key); err != nil {
		t.Fatalf("SaveDatabaseSettings() error = %v", err)
	}
	mainConfig, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{password, token} {
		if strings.Contains(string(mainConfig), secret) || strings.Contains(string(secrets), secret) {
			t.Fatalf("database secret %q was persisted in plaintext", secret)
		}
	}
	if !strings.Contains(string(mainConfig), "driver: postgres") || !strings.Contains(string(mainConfig), "host: db.example.test") {
		t.Fatalf("database connection fields were not written to canonical config: %s", mainConfig)
	}
	if strings.Count(string(secrets), "enc:v1:") != 2 {
		t.Fatalf("database secrets were not both encrypted: %s", secrets)
	}
}

func TestValidateDatabaseSettingsDoesNotWriteConfiguration(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	for _, settings := range []DatabaseConfig{
		{Driver: "postgres", Host: "db.example.test", Port: "5432"},
		{Driver: "sqlite"},
	} {
		if err := ValidateDatabaseSettings(settings); err != nil {
			t.Fatalf("ValidateDatabaseSettings(%+v) error = %v", settings, err)
		}
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.yml")); !os.IsNotExist(err) {
		t.Fatalf("validation wrote configuration: stat error = %v", err)
	}
	if err := ValidateDatabaseSettings(DatabaseConfig{Driver: "postgres", Host: "db.example.test", Port: "70000"}); err == nil {
		t.Fatal("ValidateDatabaseSettings() accepted an out-of-range port")
	}
}

func TestIsClusterDatabaseDriver(t *testing.T) {
	for driver, want := range map[string]bool{
		"postgres": true, "postgresql": true, "mysql": true, "mariadb": true,
		"mssql": true, "sqlserver": true, "sqlite": false, "libsql": false, "turso": false,
	} {
		if got := IsClusterDatabaseDriver(driver); got != want {
			t.Errorf("IsClusterDatabaseDriver(%q) = %t, want %t", driver, got, want)
		}
	}
}

func TestParseClusterPruneAfter(t *testing.T) {
	for raw, want := range map[string]time.Duration{
		"": time.Hour, "1h": time.Hour, "2": 2 * time.Hour,
		"60m": time.Hour, "2d": 48 * time.Hour, "1.5h": 90 * time.Minute, "1.5m": 90 * time.Second, "0": 0,
		"0s": time.Hour, "30s": time.Hour, "30": 30 * time.Hour,
		"1m": time.Minute, "59s": time.Hour, "invalid": time.Hour,
		"-1h": time.Hour, "999999999999999999999999999h": time.Hour,
	} {
		if got := ParseClusterPruneAfter(raw); got != want {
			t.Errorf("ParseClusterPruneAfter(%q) = %s, want %s", raw, got, want)
		}
	}
}

func TestLoadRuntimeDerivesClusterModeFromDatabase(t *testing.T) {
	for _, test := range []struct {
		name     string
		driver   string
		legacy   bool
		wantMode bool
	}{
		{name: "remote database enables cluster mode", driver: "postgres", wantMode: true},
		{name: "legacy enabled flag cannot turn local sqlite into a cluster", driver: "sqlite", legacy: true},
		{name: "legacy disabled flag cannot turn remote mysql into single instance", driver: "mysql", wantMode: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			configDir := t.TempDir()
			t.Setenv("CONFIG_DIR", configDir)
			legacy := "false"
			if test.legacy {
				legacy = "true"
			}
			data := []byte("cluster:\n  enabled: " + legacy + "\n  prune_after: 60m\nserver:\n  database:\n    driver: " + test.driver + "\n")
			if err := os.WriteFile(filepath.Join(configDir, "server.yml"), data, 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadRuntime()
			if err != nil {
				t.Fatalf("LoadRuntime() error = %v", err)
			}
			if loaded.Cluster.Enabled != test.wantMode {
				t.Fatalf("Cluster.Enabled = %t for driver %q, want %t", loaded.Cluster.Enabled, test.driver, test.wantMode)
			}
			if loaded.Cluster.PruneAfter != time.Hour {
				t.Fatalf("Cluster.PruneAfter = %s, want 1h", loaded.Cluster.PruneAfter)
			}
			withoutSecrets, err := loadRuntimeWithoutSecrets(fileConfig{
				Cluster: fileCluster{Enabled: test.legacy, PruneAfter: "2d"},
				Server:  fileServer{Database: fileDatabase{Driver: test.driver}},
			})
			if err != nil {
				t.Fatalf("loadRuntimeWithoutSecrets() error = %v", err)
			}
			if withoutSecrets.Cluster.Enabled != test.wantMode {
				t.Fatalf("degraded Cluster.Enabled = %t for driver %q, want %t", withoutSecrets.Cluster.Enabled, test.driver, test.wantMode)
			}
			if withoutSecrets.Cluster.PruneAfter != 48*time.Hour {
				t.Fatalf("degraded Cluster.PruneAfter = %s, want 48h", withoutSecrets.Cluster.PruneAfter)
			}
		})
	}
}
