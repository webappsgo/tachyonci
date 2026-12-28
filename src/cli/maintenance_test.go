package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/backup"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
	"gopkg.in/yaml.v3"
)

func setupMaintenanceTestConfig(t *testing.T) string {
	t.Helper()
	root := updateTestTempDir(t)
	for name, path := range map[string]string{
		"CONFIG_DIR":   filepath.Join(root, "config"),
		"DATA_DIR":     filepath.Join(root, "data"),
		"CACHE_DIR":    filepath.Join(root, "cache"),
		"LOG_DIR":      filepath.Join(root, "logs"),
		"BACKUP_DIR":   filepath.Join(root, "backups"),
		"DATABASE_DIR": filepath.Join(root, "database"),
	} {
		t.Setenv(name, path)
	}
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("DATABASE_URL", filepath.Join(root, "database", "server.db"))
	if _, err := config.LoadRuntime(); err != nil {
		t.Fatalf("config.Load() error = %v", err)
	}
	return root
}

func TestRunAdminRecoveryCreatesAndReplacesFirstRunSetupToken(t *testing.T) {
	setupMaintenanceTestConfig(t)
	store := admin.NewSetupTokenStore(paths.ConfigDir())
	readToken := func() string {
		t.Helper()
		output := captureCLIOutput(t, func() {
			if err := runAdminRecoveryWithTTY(true); err != nil {
				t.Fatalf("runAdminRecovery() error = %v", err)
			}
		})
		match := regexp.MustCompile(`Setup token \(shown once\): ([0-9a-f]{32})`).FindStringSubmatch(output)
		if len(match) != 2 || !strings.Contains(output, "/server/administration/setup") {
			t.Fatalf("first-run recovery output omitted the token or setup URL: %q", output)
		}
		return match[1]
	}

	first := readToken()
	if !store.Verify(first) {
		t.Fatal("first-run recovery did not persist the displayed setup token")
	}
	second := readToken()
	if first == second || store.Verify(first) || !store.Verify(second) {
		t.Fatal("recovery did not rotate the one-time setup token")
	}
}

func TestRunAdminRecoveryDoesNotDiscloseTokenWithoutInteractiveTTY(t *testing.T) {
	setupMaintenanceTestConfig(t)
	output := captureCLIOutput(t, func() {
		if err := runAdminRecoveryWithTTY(false); err != nil {
			t.Fatalf("runAdminRecoveryWithTTY(false) error = %v", err)
		}
	})
	if strings.Contains(output, "Setup token (shown once):") || strings.Contains(output, "Open http") {
		t.Fatalf("non-interactive first-run setup disclosed recovery details: %q", output)
	}
	data, err := os.ReadFile(filepath.Join(paths.ConfigDir(), "setup_token.txt"))
	if err != nil {
		t.Fatalf("read pending setup-token hash: %v", err)
	}
	if len(strings.TrimSpace(string(data))) != 64 {
		t.Fatalf("pending setup-token file contains %d characters, want a SHA-256 hash", len(strings.TrimSpace(string(data))))
	}
}

func TestSetupTokenRotationRequiresInteractiveTTY(t *testing.T) {
	setupMaintenanceTestConfig(t)
	output := captureCLIOutput(t, func() {
		err := HandleMaintenance("setup-token", "")
		if err == nil || err.Error() != "setup-token rotation requires an interactive TTY" {
			t.Fatalf("HandleMaintenance(setup-token) error = %v, want TTY requirement", err)
		}
	})
	if strings.Contains(output, "Setup token (shown once):") {
		t.Fatal("setup-token rotation disclosed a token without an interactive TTY")
	}
}

func TestWritePendingSetupTokenClassifiesStdoutFailuresAsIOErrors(t *testing.T) {
	writeErr := errors.New("terminal closed")
	for _, test := range []struct {
		name   string
		stdout io.Writer
	}{
		{name: "unavailable"},
		{name: "writer error", stdout: maintenanceErrorWriter{err: writeErr}},
		{name: "short write", stdout: maintenanceShortWriter{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := writePendingSetupToken(test.stdout, "0123456789abcdef0123456789abcdef")
			if err == nil {
				t.Fatal("writePendingSetupToken() succeeded")
			}
			if code := ExitCode(err); code != 74 {
				t.Fatalf("ExitCode(%v) = %d, want 74", err, code)
			}
			if test.name == "writer error" && !errors.Is(err, writeErr) {
				t.Fatalf("write error %v does not wrap %v", err, writeErr)
			}
		})
	}
}

type maintenanceErrorWriter struct {
	err error
}

func (w maintenanceErrorWriter) Write([]byte) (int, error) {
	return 0, w.err
}

type maintenanceShortWriter struct{}

func (maintenanceShortWriter) Write(data []byte) (int, error) {
	return len(data) - 1, nil
}

func TestMaintenanceModeAliasesPersistCanonicalConfiguration(t *testing.T) {
	setupMaintenanceTestConfig(t)
	output := captureCLIOutput(t, func() {
		if err := HandleMaintenance("mode", "dev"); err != nil {
			t.Fatalf("HandleMaintenance(mode, dev) error = %v", err)
		}
	})
	if !strings.Contains(output, "Server mode set to development") {
		t.Fatalf("mode output = %q, want canonical development mode", output)
	}
	data, err := os.ReadFile(paths.ConfigFile())
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	serverConfig, ok := document["server"].(map[string]any)
	if !ok || serverConfig["mode"] != "development" {
		t.Fatalf("persisted server mode = %#v, want development", document["server"])
	}
}

func TestMaintenanceModeResultClassifiesStdoutFailuresAsIOErrors(t *testing.T) {
	writeErr := errors.New("broken pipe")
	tests := []struct {
		name   string
		stdout io.Writer
	}{
		{name: "unavailable stdout"},
		{name: "writer error", stdout: maintenanceErrorWriter{err: writeErr}},
		{name: "short write", stdout: maintenanceShortWriter{}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := writeMaintenanceModeResult(test.stdout, "development")
			if err == nil {
				t.Fatal("writeMaintenanceModeResult() succeeded")
			}
			if code := ExitCode(err); code != 74 {
				t.Fatalf("ExitCode(%v) = %d, want 74", err, code)
			}
			if test.name == "writer error" && !errors.Is(err, writeErr) {
				t.Fatalf("write error %v does not wrap %v", err, writeErr)
			}
		})
	}
}

func TestAuthenticateMaintenanceAdminVerifiesCredentials(t *testing.T) {
	setupMaintenanceTestConfig(t)
	appConfig, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.New(context.Background(), appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(context.Background()); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	setupOutput := captureCLIOutput(t, func() {
		if err := runAdminRecoveryWithTTY(true); err != nil {
			t.Fatalf("create setup token: %v", err)
		}
	})
	match := regexp.MustCompile(`Setup token \(shown once\): ([0-9a-f]{32})`).FindStringSubmatch(setupOutput)
	if len(match) != 2 {
		_ = db.Close()
		t.Fatalf("setup output omitted its one-time token: %q", setupOutput)
	}
	service := admin.NewService(db, users.NewService(db), admin.NewSetupTokenStore(paths.ConfigDir()))
	if _, err := service.CreatePrimary(context.Background(), match[1], admin.CreateRequest{Username: "maintenance-admin", Password: "correct horse battery"}); err != nil {
		_ = db.Close()
		t.Fatalf("create primary administrator: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	authenticate := func(input string) error {
		t.Helper()
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(writer, input); err != nil {
			_ = reader.Close()
			_ = writer.Close()
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		previous := os.Stdin
		os.Stdin = reader
		defer func() {
			os.Stdin = previous
			_ = reader.Close()
		}()
		return authenticateMaintenanceAdmin()
	}
	if err := authenticate("maintenance-admin\ncorrect horse battery\n"); err != nil {
		t.Fatalf("valid administrator credentials: %v", err)
	}
	if err := authenticate("maintenance-admin\nincorrect password\n"); err == nil || err.Error() != "administrator authentication failed" {
		t.Fatalf("invalid administrator credentials error = %v", err)
	}
}

func TestAuthorizeRestoreAllowsFirstRunWithoutAdmins(t *testing.T) {
	setupMaintenanceTestConfig(t)
	if err := authorizeRestore(); err != nil {
		t.Fatalf("authorizeRestore() for an unconfigured first-run server = %v, want nil", err)
	}
}

func TestConfirmRestoreRequiresInteractiveTerminal(t *testing.T) {
	setupMaintenanceTestConfig(t)
	appConfig, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.New(context.Background(), appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(context.Background()); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec(context.Background(), "INSERT INTO admins (username, password) VALUES (?, ?)", "restore-admin", "test-only-hash"); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	previousStdin := os.Stdin
	os.Stdin = stdin
	t.Cleanup(func() {
		os.Stdin = previousStdin
		_ = stdin.Close()
	})
	if err := confirmRestore(); err == nil || !strings.Contains(err.Error(), "interactive terminal") {
		t.Fatalf("confirmRestore() error = %v, want interactive terminal requirement", err)
	}
}

func TestValidateRestoreConfirmationRequiresExactWord(t *testing.T) {
	for _, confirmation := range []string{"", "restore", "RESTORE filename"} {
		if err := validateRestoreConfirmation(confirmation); err == nil {
			t.Errorf("validateRestoreConfirmation(%q) accepted invalid confirmation", confirmation)
		}
	}
	if err := validateRestoreConfirmation("RESTORE"); err != nil {
		t.Fatalf("validateRestoreConfirmation(RESTORE) error = %v", err)
	}
}

func TestRestoreRejectsMissingArchiveBeforeAuthorization(t *testing.T) {
	setupMaintenanceTestConfig(t)
	oldArgs := os.Args
	os.Args = []string{"tachyonci"}
	t.Cleanup(func() { os.Args = oldArgs })
	err := runRestore("missing.tar.gz")
	if err == nil || !strings.Contains(err.Error(), "read backup") {
		t.Fatalf("runRestore(missing archive) error = %v, want archive read failure", err)
	}
}

func TestRestoreWithoutFilenameSelectsDefaultAndReportsEmptyBackupDirectory(t *testing.T) {
	setupMaintenanceTestConfig(t)
	oldArgs := os.Args
	os.Args = []string{"tachyonci"}
	t.Cleanup(func() { os.Args = oldArgs })
	err := HandleMaintenance("restore", "")
	if err == nil || !strings.Contains(err.Error(), "no full backup archives found") {
		t.Fatalf("HandleMaintenance(restore, empty) error = %v, want missing default archive", err)
	}
}

func TestRecordBackupRestoreWritesAuditEventToRestoredDatabase(t *testing.T) {
	setupMaintenanceTestConfig(t)
	appConfig, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	if !appConfig.Server.Logs.Audit.Enabled {
		t.Fatal("test configuration must enable audit logging")
	}
	if err := RecordBackupRestore("tachyonci_backup_2026-11-27_120000.tar.gz", 7, "restore-operator"); err != nil {
		t.Fatalf("RecordBackupRestore() error = %v", err)
	}
	db, err := database.New(context.Background(), appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var count int
	if err := db.QueryRow(context.Background(), `SELECT COUNT(*) FROM audit_log WHERE action = ? AND username = ?`, "backup.restored", "restore-operator").Scan(&count); err != nil {
		t.Fatalf("read restored audit event: %v", err)
	}
	if count != 1 {
		t.Fatalf("restored audit event count = %d, want 1", count)
	}
}

func TestReadBackupPasswordRequiresInteractiveTerminal(t *testing.T) {
	input, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = input
	t.Cleanup(func() {
		os.Stdin = oldStdin
		_ = input.Close()
	})
	if _, err := readBackupPassword("Password: "); err == nil || !strings.Contains(err.Error(), "stdin is not a terminal") {
		t.Fatalf("readBackupPassword() error = %v, want non-terminal rejection", err)
	}
}

func TestBackupCommandCreatesAndVerifiesArchive(t *testing.T) {
	setupMaintenanceTestConfig(t)
	if err := os.MkdirAll(paths.DataDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.DataDir(), "backup-fixture.txt"), []byte("backup fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldArgs := os.Args
	os.Args = []string{"tachyonci", "--maintenance", "backup"}
	t.Cleanup(func() { os.Args = oldArgs })
	output := captureCLIOutput(t, func() {
		if err := HandleMaintenance("backup", ""); err != nil {
			t.Fatalf("HandleMaintenance(backup) error = %v", err)
		}
	})
	if !strings.Contains(output, "Backup created and verified:") {
		t.Fatalf("backup command output = %q", output)
	}
	archives, err := backup.SelectVerificationSet(paths.BackupDir(), "")
	if err != nil || len(archives) != 1 {
		t.Fatalf("backup verification set = %v, error = %v; want exactly one archive", archives, err)
	}
	verified := captureCLIOutput(t, func() {
		if err := HandleMaintenance("backup", "test"); err != nil {
			t.Fatalf("HandleMaintenance(backup test) error = %v", err)
		}
	})
	if !strings.Contains(verified, "Verified 1 backup archive") {
		t.Fatalf("backup verification output = %q", verified)
	}
	if err := os.WriteFile(filepath.Join(paths.BackupDir(), "broken.tar.gz"), []byte("not a backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := backup.Verify(filepath.Join(paths.BackupDir(), "broken.tar.gz"), ""); err == nil {
		t.Fatal("backup.Verify() accepted the corrupt archive fixture")
	}
	var stdout, stderr strings.Builder
	if err := verifyBackupsTo([]string{"test", "broken.tar.gz"}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "broken.tar.gz") {
		t.Fatalf("verifyBackupsTo() error = %v, want corrupt archive failure", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("failed backup verification wrote diagnostics to stdout: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "Failed: broken.tar.gz:") {
		t.Fatalf("named backup verification stderr = %q, want per-archive failure", stderr.String())
	}
	appConfig, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.New(context.Background(), appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var auditCount int
	if err := db.QueryRow(context.Background(), `SELECT COUNT(*) FROM audit_log WHERE action = ? AND details LIKE ?`, "backup.verification_failed", "%broken.tar.gz%").Scan(&auditCount); err != nil {
		t.Fatalf("query failed backup verification audit: %v", err)
	}
	if auditCount != 1 {
		t.Fatalf("failed backup verification audit count = %d, want 1", auditCount)
	}
}

func TestWriteBackupSummaryClassifiesStdoutFailuresAsIOErrors(t *testing.T) {
	writeErr := errors.New("terminal closed")
	for _, test := range []struct {
		name   string
		stdout io.Writer
	}{
		{name: "unavailable"},
		{name: "writer error", stdout: maintenanceErrorWriter{err: writeErr}},
		{name: "short write", stdout: maintenanceShortWriter{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := writeBackupSummary(test.stdout, "/tmp/backup.tar.gz", 123)
			if err == nil {
				t.Fatal("writeBackupSummary() succeeded")
			}
			if code := ExitCode(err); code != 74 {
				t.Fatalf("ExitCode(%v) = %d, want 74", err, code)
			}
			if test.name == "writer error" && !errors.Is(err, writeErr) {
				t.Fatalf("write error %v does not wrap %v", err, writeErr)
			}
		})
	}
}

func TestWriteCommandDiagnosticClassifiesStderrFailuresAsIOErrors(t *testing.T) {
	writeErr := errors.New("terminal closed")
	for _, test := range []struct {
		name   string
		stderr io.Writer
	}{
		{name: "unavailable"},
		{name: "writer error", stderr: maintenanceErrorWriter{err: writeErr}},
		{name: "short write", stderr: maintenanceShortWriter{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := writeCommandDiagnostic(test.stderr, "WARNING: backup has an issue\n", "write backup warning")
			if err == nil {
				t.Fatal("writeCommandDiagnostic() succeeded")
			}
			if code := ExitCode(err); code != 74 {
				t.Fatalf("ExitCode(%v) = %d, want 74", err, code)
			}
			if test.name == "writer error" && !errors.Is(err, writeErr) {
				t.Fatalf("write error %v does not wrap %v", err, writeErr)
			}
		})
	}
}

func TestRestoreCommandVerifiesAndRestoresConfiguration(t *testing.T) {
	setupMaintenanceTestConfig(t)
	t.Setenv(backupPasswordEnvironmentName(), "archive-only-password")
	t.Setenv(backupPasswordNewEnvironmentName(), "new-scheduled-password")
	appConfig, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.New(context.Background(), appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	configPath := paths.ConfigFile()
	original, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	setServerPort := func(data []byte, port int) []byte {
		t.Helper()
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			t.Fatalf("parse configuration: %v", err)
		}
		if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
			t.Fatal("configuration root is not a mapping")
		}
		root := document.Content[0]
		var server *yaml.Node
		for index := 0; index+1 < len(root.Content); index += 2 {
			if root.Content[index].Value == "server" {
				server = root.Content[index+1]
				break
			}
		}
		if server == nil || server.Kind != yaml.MappingNode {
			t.Fatal("configuration has no server mapping")
		}
		for index := 0; index+1 < len(server.Content); index += 2 {
			if server.Content[index].Value == "port" {
				server.Content[index+1].Value = strconv.Itoa(port)
				encoded, err := yaml.Marshal(&document)
				if err != nil {
					t.Fatalf("encode configuration: %v", err)
				}
				return encoded
			}
		}
		t.Fatal("configuration has no server port")
		return nil
	}
	archivedConfig := setServerPort(original, 61001)
	if err := os.WriteFile(configPath, archivedConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	archivePath, createErr := backup.Create(backup.Options{
		ConfigDir: paths.ConfigDir(), DataDir: paths.DataDir(), DatabaseDir: paths.DatabaseDir(),
		BackupDir: paths.BackupDir(), AppVersion: "test", Driver: "sqlite", Filename: "restore-fixture.tar.gz.enc",
		Password: "archive-only-password", SQLiteSnapshot: db.SnapshotSQLite,
	})
	closeErr := db.Close()
	if createErr != nil {
		t.Fatalf("backup.Create() error = %v", createErr)
	}
	if closeErr != nil {
		t.Fatalf("close database after backup.Create(): %v", closeErr)
	}
	if err := os.WriteFile(configPath, setServerPort(archivedConfig, 61002), 0o600); err != nil {
		t.Fatal(err)
	}
	output := captureCLIOutput(t, func() {
		if err := runRestoreWithConfirmation(filepath.Base(archivePath), func() error { return nil }); err != nil {
			t.Fatalf("runRestore(valid archive) error = %v", err)
		}
	})
	t.Setenv(backupPasswordEnvironmentName(), "")
	if !strings.Contains(output, "Backup restored:") {
		t.Fatalf("restore output = %q", output)
	}
	restored, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(restored), "port: 61001") || strings.Contains(string(restored), "port: 61002") {
		t.Fatalf("restored configuration does not match the verified archive: %q", restored)
	}
	appConfig, err = config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	if appConfig.Server.Backup.Password != "new-scheduled-password" {
		loaded, found, loadErr := config.LoadBackupEncryptionPassword(appConfig.EncryptionKey)
		t.Fatalf("restored scheduled backup password = %q, want new scheduled password (secret loader returned %q, found %t, error %v)", appConfig.Server.Backup.Password, loaded, found, loadErr)
	}
}

func TestMaintenanceRecoveryUsesExistingAdminAndConfirmedRecovery(t *testing.T) {
	setupMaintenanceTestConfig(t)
	appConfig, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := database.New(ctx, appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	store := admin.NewSetupTokenStore(paths.ConfigDir())
	token, _, err := store.Ensure(0)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	service := admin.NewService(db, users.NewService(db), store)
	if _, err := service.CreatePrimary(ctx, token, admin.CreateRequest{Username: "primary-admin", Password: "Correct-Horse-4Battery"}); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	output := captureCLIOutput(t, func() {
		if err := runAdminRecoveryWithTTY(false); err == nil {
			t.Fatal("runAdminRecoveryWithTTY(false) succeeded for an installed server")
		}
	})
	if strings.Contains(output, "Setup token (shown once):") || !store.Verify(token) {
		t.Fatalf("non-interactive recovery disclosed a token or changed recovery state: %q", output)
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.WriteString("credentials\nRECOVER PRIMARY ADMIN\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = reader
	t.Cleanup(func() {
		os.Stdin = oldStdin
		_ = reader.Close()
	})
	recoveryOutput := captureCLIOutput(t, func() {
		if err := runAdminRecoveryWithTTY(true); err != nil {
			t.Fatalf("runAdminRecovery() with confirmed recovery error = %v", err)
		}
	})
	if !strings.Contains(recoveryOutput, "Setup token (shown once):") || !store.Verify(strings.TrimSpace(strings.Split(strings.Split(recoveryOutput, "Setup token (shown once): ")[1], "\n")[0])) {
		t.Fatalf("confirmed admin recovery did not issue a working one-time token: %q", recoveryOutput)
	}
}
