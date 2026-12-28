package config

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveSetupSettingsValidatesAndPreservesConfiguration(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	initial := []byte("server:\n  mode: production\n  scheduler:\n    timezone: UTC\n    tasks:\n      healthcheck_self:\n        schedule: '@every 5m'\n        enabled: true\n  branding:\n    title: Old name\n    tagline: Keep this tagline\n  backup:\n    enabled: true\n    retention:\n      max_backups: 3\n    encryption:\n      enabled: false\n      password: old-plaintext-backup-password\n  ssl:\n    cert: cert.pem\n    key: key.pem\n    enabled: false\nuser:\n  registration:\n    mode: private\n")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), initial, 0o600); err != nil {
		t.Fatal(err)
	}
	encryptionKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k"), encryptionKeyBytes))
	settings := SetupSettings{ApplicationName: "TachyonCI Test", Domain: "ci.example.test", Mode: "development", BackupEncryption: true, BackupPassword: "correct-horse-battery", EncryptionKey: encryptionKey}
	if err := SaveSetupSettings(settings); err != nil {
		t.Fatalf("SaveSetupSettings() error = %v", err)
	}
	saved, err := loadFileConfig()
	if err != nil {
		t.Fatalf("saved configuration does not load: %v", err)
	}
	if saved.Server.Mode != "development" || saved.Server.FQDN != "ci.example.test" || saved.Server.Branding.Title != "TachyonCI Test" || saved.Server.Scheduler.Timezone != "UTC" {
		t.Errorf("saved server configuration = %+v", saved.Server)
	}
	if saved.Server.Branding.Tagline != "Keep this tagline" || saved.Server.Scheduler.Tasks["healthcheck_self"].Schedule != "@every 5m" || saved.Server.Backup.Enabled == nil || !*saved.Server.Backup.Enabled || saved.Server.Backup.Retention.MaxBackups == nil || *saved.Server.Backup.Retention.MaxBackups != 3 || saved.User.Registration.Mode != "private" || saved.Server.SSL.Cert != "cert.pem" || saved.Server.SSL.Key != "key.pem" {
		t.Errorf("setup save discarded unrelated settings: %+v", saved.Server)
	}
	if !saved.Server.Backup.Encryption.Enabled || saved.Server.Backup.Encryption.Password != "" {
		t.Errorf("setup selections were not persisted: backup=%+v", saved.Server.Backup.Encryption)
	}
	configData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(configData), "user:\n  enabled:") {
		t.Fatal("setup persisted a global user.enabled switch")
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(secretData, []byte("correct-horse-battery")) || !bytes.Contains(secretData, []byte("enc:v1:")) {
		t.Fatalf("backup password was not encrypted in secrets.yml: %s", secretData)
	}
	if info, err := os.Stat(filepath.Join(configDir, "secrets.yml")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secrets.yml mode = %v, error = %v; want 0600", info, err)
	}
	password, found, err := LoadBackupEncryptionPassword(encryptionKey)
	if err != nil || !found || password != "correct-horse-battery" {
		t.Fatalf("LoadBackupEncryptionPassword() = (%q, %t, %v)", password, found, err)
	}
	info, err := os.Stat(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("server.yml permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestSaveSetupSettingsRejectsInvalidFields(t *testing.T) {
	for _, settings := range []SetupSettings{
		{ApplicationName: "", Mode: "production"},
		{ApplicationName: "TachyonCI", Domain: "bad path", Mode: "production"},
		{ApplicationName: "TachyonCI", Mode: "debug"},
		{ApplicationName: "TachyonCI", Mode: "production", BackupEncryption: true},
		{ApplicationName: "TachyonCI", Mode: "production", TLSConfigured: true},
	} {
		if err := SaveSetupSettings(settings); err == nil {
			t.Errorf("SaveSetupSettings(%+v) accepted invalid settings", settings)
		}
	}
}

func TestSetupProgressPersistsWithoutSecrets(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	if err := SaveSetupProgress(3); err != nil {
		t.Fatal(err)
	}
	progress, err := LoadSetupProgress()
	if err != nil || progress != 3 {
		t.Fatalf("LoadSetupProgress() = (%d, %v), want (3, nil)", progress, err)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "token") || strings.Contains(string(data), "password") || !strings.Contains(string(data), "progress: 3") {
		t.Fatalf("setup progress persistence contains unexpected data: %s", data)
	}
	if err := SaveSetupProgress(7); err == nil {
		t.Fatal("SaveSetupProgress(7) accepted an invalid step")
	}
}

func TestLoadMigratesPlaintextBackupPasswordFromServerYAML(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	encryptionKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("m"), encryptionKeyBytes))
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	serverYAML := "server:\n  security:\n    encryption_key: " + encryptionKey + "\n  backup:\n    encryption:\n      enabled: true\n      password: legacy-backup-password\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(serverYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRuntime()
	if err != nil {
		t.Fatalf("LoadRuntime() error = %v", err)
	}
	if loaded.Server.Backup.Password != "legacy-backup-password" {
		t.Fatalf("loaded backup password = %q", loaded.Server.Backup.Password)
	}
	if !validOperatorToken(loaded.FirstStartOperatorToken) {
		t.Fatalf("first-start operator token has invalid format: %q", loaded.FirstStartOperatorToken)
	}
	firstOperatorToken := loaded.FirstStartOperatorToken
	serverData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(serverData, []byte("legacy-backup-password")) || bytes.Contains(secretData, []byte("legacy-backup-password")) || !bytes.Contains(secretData, []byte("enc:v1:")) {
		t.Fatal("legacy backup password was not moved from server.yml into encrypted secrets.yml")
	}
	if bytes.Contains(serverData, []byte(encryptionKey)) || !bytes.Contains(secretData, []byte(encryptionKey)) || !bytes.Contains(secretData, []byte("encryption_key_version: 1")) {
		t.Fatal("installation encryption key was not moved to secrets.yml with version 1")
	}
	if bytes.Contains(serverData, []byte(firstOperatorToken)) || !bytes.Contains(secretData, []byte(firstOperatorToken)) {
		t.Fatal("operator token was not stored only in secrets.yml")
	}
	if info, err := os.Stat(filepath.Join(configDir, "secrets.yml")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secrets.yml mode = %v, error = %v; want 0600", info, err)
	}
	reloaded, err := LoadRuntime()
	if err != nil {
		t.Fatalf("second LoadRuntime() error = %v", err)
	}
	if reloaded.FirstStartOperatorToken != "" || reloaded.OperatorTokenHash != loaded.OperatorTokenHash {
		t.Fatalf("operator token disclosure/hash after restart = %q / %x, want no disclosure and stable hash", reloaded.FirstStartOperatorToken, reloaded.OperatorTokenHash)
	}
}

func TestLoadPreservesInvalidOperatorTokenAndFailsAuthenticationClosed(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const invalidToken = "operator-token-from-a-legacy-configuration"
	serverPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  token: "+invalidToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadRuntime()
	if err != nil {
		t.Fatalf("LoadRuntime() error = %v", err)
	}
	if loaded.OperatorTokenHash != ([32]byte{}) || loaded.FirstStartOperatorToken != "" {
		t.Fatalf("invalid token yielded hash %x or disclosure %q", loaded.OperatorTokenHash, loaded.FirstStartOperatorToken)
	}
	if len(loaded.StartupHealthReasons) != 1 || loaded.StartupHealthReasons[0] != "server_token_invalid" {
		t.Fatalf("StartupHealthReasons = %v, want server_token_invalid", loaded.StartupHealthReasons)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil || !bytes.Contains(secretData, []byte(invalidToken)) {
		t.Fatalf("invalid operator token was not preserved in secrets.yml: %q (error %v)", secretData, err)
	}
	serverData, err := os.ReadFile(serverPath)
	if err != nil || bytes.Contains(serverData, []byte(invalidToken)) {
		t.Fatalf("operator token remained in server.yml: %q (error %v)", serverData, err)
	}
}

func TestLoadKeepsMalformedSecretsAndStartsWithCredentialsUnavailable(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(configDir, "server.yml")
	// trufflehog:ignore
	serverData := []byte("server:\n  mode: production\n  database:\n    driver: postgres\n    url: postgres://admin:database-secret@db.example.test/app\n    password: separate-secret\n") // trufflehog:ignore
	if err := os.WriteFile(serverPath, serverData, 0o600); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secretsData := []byte("server:\n  token: operator-secret\nmalformed: [\n")
	if err := os.WriteFile(secretsPath, secretsData, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadRuntime()
	if err != nil {
		t.Fatalf("LoadRuntime() rejected malformed secrets.yml: %v", err)
	}
	if loaded.OperatorTokenHash != ([32]byte{}) || loaded.EncryptionKey != "" || loaded.FirstStartOperatorToken != "" {
		t.Fatalf("unreadable credentials were generated or loaded: hash=%x key=%q disclosure=%q", loaded.OperatorTokenHash, loaded.EncryptionKey, loaded.FirstStartOperatorToken)
	}
	if len(loaded.StartupHealthReasons) != 1 || loaded.StartupHealthReasons[0] != "secrets_unreadable" {
		t.Fatalf("StartupHealthReasons = %v, want secrets_unreadable", loaded.StartupHealthReasons)
	}
	if loaded.Database.DSN != "" || loaded.Database.Token != "" {
		t.Fatalf("credential-bearing database settings remained usable: DSN %q, token %q", loaded.Database.DSN, loaded.Database.Token)
	}
	for path, want := range map[string][]byte{secretsPath: secretsData, serverPath: serverData} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("configuration file %s changed: %q (error %v)", filepath.Base(path), got, err)
		}
	}
}

func TestPrepareBackupRestoreSecretsEncryptsScheduledPasswordWithoutWriting(t *testing.T) {
	encryptionKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("r"), encryptionKeyBytes))
	input := []byte("server:\n  security:\n    encryption_key: " + encryptionKey + "\n  backup:\n    retention:\n      max_backups: 3\n")
	prepared, err := PrepareBackupRestoreSecrets(input, "new-scheduled-password")
	if err != nil {
		t.Fatalf("PrepareBackupRestoreSecrets() error = %v", err)
	}
	if bytes.Contains(prepared, []byte("new-scheduled-password")) || !bytes.Contains(prepared, []byte("enc:v1:")) {
		t.Fatal("scheduled backup password was not encrypted in the prepared secrets document")
	}
	root, err := parseSecretYAML(prepared, "prepared secrets.yml")
	if err != nil {
		t.Fatal(err)
	}
	encrypted := yamlMappingLookup(root.Content[0], "backup", "encryption", "password")
	if encrypted == nil {
		t.Fatal("prepared secrets document omitted the scheduled password")
	}
	password, err := decryptSecret(encrypted.Value, encryptionKey)
	if err != nil || password != "new-scheduled-password" {
		t.Fatalf("decrypt prepared scheduled password = %q, %v", password, err)
	}
	if !bytes.Equal(input, []byte("server:\n  security:\n    encryption_key: "+encryptionKey+"\n  backup:\n    retention:\n      max_backups: 3\n")) {
		t.Fatal("preparing the restore changed the source bytes")
	}
}

func TestPrepareBackupRestoreSecretsRejectsMissingKeyOrPassword(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k"), encryptionKeyBytes))
	for _, test := range []struct {
		name     string
		secrets  []byte
		password string
	}{
		{name: "missing key", secrets: []byte("server: {}\n"), password: "scheduled"},
		{name: "missing password", secrets: []byte("server:\n  security:\n    encryption_key: " + key + "\n"), password: ""},
		{name: "padded password", secrets: []byte("server:\n  security:\n    encryption_key: " + key + "\n"), password: " scheduled "},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := PrepareBackupRestoreSecrets(test.secrets, test.password); err == nil {
				t.Fatal("PrepareBackupRestoreSecrets() accepted invalid restore data")
			}
		})
	}
}
