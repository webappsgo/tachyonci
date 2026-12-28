package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/securitykey"
	_ "modernc.org/sqlite"
)

func TestVolumeBytesReturnsFilesystemCapacity(t *testing.T) {
	bytes, err := VolumeBytes(t.TempDir())
	if err != nil {
		t.Fatalf("VolumeBytes() error = %v", err)
	}
	if bytes <= 0 {
		t.Fatalf("VolumeBytes() = %d, want positive capacity", bytes)
	}
}

func TestVolumeSpaceReturnsAvailableFilesystemCapacity(t *testing.T) {
	total, available, err := VolumeSpace(t.TempDir())
	if err != nil {
		t.Fatalf("VolumeSpace() error = %v", err)
	}
	if total <= 0 || available <= 0 || available > total {
		t.Fatalf("VolumeSpace() = (%d, %d), want positive available capacity within total", total, available)
	}
}

func TestBackupSpaceInsufficientUsesFreeSpaceAndThreshold(t *testing.T) {
	tests := []struct {
		name       string
		total      int64
		available  int64
		latestSize int64
		threshold  int
		wantSkip   bool
		wantUsed   int
	}{
		{name: "space and threshold are safe", total: 1000, available: 500, latestSize: 100, threshold: 90, wantUsed: 50},
		{name: "less than two prior archive sizes free", total: 1000, available: 199, latestSize: 100, threshold: 90, wantSkip: true, wantUsed: 80},
		{name: "usage above configured threshold", total: 1000, available: 100, latestSize: 100, threshold: 89, wantSkip: true, wantUsed: 90},
		{name: "usage equal to threshold is allowed", total: 1000, available: 100, latestSize: 0, threshold: 90, wantUsed: 90},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotSkip, gotUsed := backupSpaceInsufficient(test.total, test.available, test.latestSize, test.threshold)
			if gotSkip != test.wantSkip || gotUsed != test.wantUsed {
				t.Fatalf("backupSpaceInsufficient() = (%t, %d), want (%t, %d)", gotSkip, gotUsed, test.wantSkip, test.wantUsed)
			}
		})
	}
}

func TestScheduledBackupSpaceSkipRecordsAuditEvent(t *testing.T) {
	directory := t.TempDir()
	var action, details string
	success := true
	err := checkScheduledBackupSpace(Options{
		BackupDir:       directory,
		DiskThreshold:   40,
		CheckDiskSpace:  true,
		FilesystemSpace: func(string) (int64, int64, error) { return 1000, 500, nil },
		Audit: func(_ context.Context, gotAction, gotDetails string, gotSuccess bool) error {
			action, details, success = gotAction, gotDetails, gotSuccess
			return nil
		},
	})
	if err == nil || action != "backup.skipped_disk_full" || success || !strings.Contains(details, "disk_usage_percent=50") {
		t.Fatalf("checkScheduledBackupSpace() = (%v), audit=(%q, %q, %t); want failed skip audit at 50%% usage", err, action, details, success)
	}
}

func TestRetentionCleanupAuditIncludesDeletedAndRemainingBackups(t *testing.T) {
	directory := t.TempDir()
	writeFixture(t, filepath.Join(directory, paths.ProjectName+"_backup_2026-12-19.tar.gz"), "valid")
	var action, details string
	err := recordRetentionCleanup(Options{
		BackupDir: directory,
		Audit: func(_ context.Context, gotAction, gotDetails string, success bool) error {
			if !success {
				t.Error("retention cleanup audit reported failure")
			}
			action, details = gotAction, gotDetails
			return nil
		},
	}, []string{filepath.Join(directory, "deleted.tar.gz")})
	if err != nil || action != "backup.retention_cleanup" || !strings.Contains(details, "deleted.tar.gz") || !strings.Contains(details, "remaining=1") {
		t.Fatalf("recordRetentionCleanup() = (%q, %q, %v), want deleted filename and remaining count", action, details, err)
	}
}

func TestNewestFullUsesFilenameTimeAndModificationTimeAsTieBreaker(t *testing.T) {
	directory := t.TempDir()
	older := filepath.Join(directory, paths.ProjectName+"_backup_2026-11-26_120000.tar.gz")
	newer := filepath.Join(directory, paths.ProjectName+"_backup_2026-11-27_100000.tar.gz")
	tied := filepath.Join(directory, paths.ProjectName+"_backup_2026-11-27_100000.tar.gz.enc")
	dateOnly := filepath.Join(directory, paths.ProjectName+"_backup_2026-11-27.tar.gz")
	for _, filename := range []string{older, newer, tied, dateOnly} {
		writeFixture(t, filename, "archive")
	}
	now := time.Now()
	if err := os.Chtimes(older, now, now); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(newer, now.Add(-time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tied, now, now); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(dateOnly, now.Add(time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := NewestFull(directory)
	if err != nil {
		t.Fatalf("NewestFull() error = %v", err)
	}
	if got != dateOnly {
		t.Fatalf("NewestFull() = %q, want same-date archive with later modification time %q", got, dateOnly)
	}
}

func TestSelectVerificationSetUsesNewestFullAndPresentIncrementals(t *testing.T) {
	directory := t.TempDir()
	older := paths.ProjectName + "_backup_2026-11-26_120000.tar.gz"
	newer := paths.ProjectName + "_backup_2026-11-27_100000.tar.gz"
	daily := paths.ProjectName + "-daily.tar.gz.enc"
	hourly := paths.ProjectName + "-hourly.tar.gz"
	for _, name := range []string{older, newer, daily, hourly, "unrelated.tar.gz"} {
		writeFixture(t, filepath.Join(directory, name), "invalid archive")
	}
	got, err := SelectVerificationSet(directory, "")
	if err != nil {
		t.Fatalf("SelectVerificationSet(default) error = %v", err)
	}
	want := []string{newer, daily, hourly}
	if len(got) != len(want) {
		t.Fatalf("SelectVerificationSet(default) = %v, want %v", got, want)
	}
	for index, name := range want {
		if filepath.Base(got[index]) != name {
			t.Errorf("selected[%d] = %q, want %q", index, filepath.Base(got[index]), name)
		}
	}
	got, err = SelectVerificationSet(directory, daily)
	if err != nil || len(got) != 1 || filepath.Base(got[0]) != daily {
		t.Fatalf("SelectVerificationSet(named) = %v, %v; want only %q", got, err, daily)
	}
}

func TestVerifySetReportsEverySelectedFailure(t *testing.T) {
	directory := t.TempDir()
	full := paths.ProjectName + "_backup_2026-11-27_100000.tar.gz"
	daily := paths.ProjectName + "-daily.tar.gz"
	writeFixture(t, filepath.Join(directory, full), "not a gzip archive")
	writeFixture(t, filepath.Join(directory, daily), "not a gzip archive")
	results, err := VerifySet(directory, "", "", Options{})
	if err == nil || len(results) != 2 {
		t.Fatalf("VerifySet() = (%+v, %v), want two per-file failures", results, err)
	}
	for _, result := range results {
		if result.Verified || result.Reason == "" {
			t.Errorf("verification result = %+v, want failed result with reason", result)
		}
	}
}

func TestCreateRestoreFullBackupRedactsOperatorToken(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "source-config")
	databaseDir := filepath.Join(root, "source-db")
	dataDir := filepath.Join(root, "source-data")
	backupDir := filepath.Join(root, "backups")
	for _, dir := range []string{configDir, databaseDir, filepath.Join(configDir, "server.d"), filepath.Join(dataDir, "assets")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 8080\n")
	writeFixture(t, filepath.Join(configDir, "secrets.yml"), "server:\n  token: adm_private-token\n  database:\n    password: keep-secret\n")
	writeFixture(t, filepath.Join(configDir, "server.d", "branding.yml"), "server:\n  branding:\n    title: Example\n")
	writeFixture(t, filepath.Join(dataDir, "assets", "logo.svg"), "<svg>backup logo</svg>")
	db, err := sql.Open("sqlite", filepath.Join(databaseDir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT); INSERT INTO settings VALUES ('title', 'Example');`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	usersDB, err := sql.Open("sqlite", filepath.Join(databaseDir, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := usersDB.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL); INSERT INTO users VALUES (1, 'backup-owner');`); err != nil {
		_ = usersDB.Close()
		t.Fatal(err)
	}
	if err := usersDB.Close(); err != nil {
		t.Fatal(err)
	}

	filename, err := Create(Options{
		ConfigDir: configDir, DataDir: dataDir, DatabaseDir: databaseDir, BackupDir: backupDir,
		Filename: "manual.tar.gz", AppVersion: "test-version", Driver: "sqlite",
		SQLiteSnapshot: func(_ context.Context, name, target string) error {
			data, err := os.ReadFile(filepath.Join(databaseDir, name))
			if err != nil {
				return err
			}
			return os.WriteFile(target, data, 0o600)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(filename, ""); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	manifest, files, err := readArchive(filename, "")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Type != "full" || manifest.AppVersion != "test-version" {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	if string(files["assets/logo.svg"]) != "<svg>backup logo</svg>" {
		t.Fatalf("branding asset missing from backup: %q", files["assets/logo.svg"])
	}
	if err := verifySQLiteBytes(files["server.db"]); err != nil {
		t.Fatalf("server database missing or invalid in backup: %v", err)
	}
	if err := verifySQLiteBytes(files["users.db"]); err != nil {
		t.Fatalf("users database missing or invalid in backup: %v", err)
	}
	if strings.Contains(string(files["secrets.yml"]), "adm_private-token") || !strings.Contains(string(files["secrets.yml"]), "keep-secret") {
		t.Fatalf("operator token was not selectively redacted: %s", files["secrets.yml"])
	}

	restoreConfig := filepath.Join(root, "restored-config")
	restoreDatabase := filepath.Join(root, "restored-db")
	restoreData := filepath.Join(root, "restored-data")
	if err := Restore(filename, "", Options{ConfigDir: restoreConfig, DataDir: restoreData, DatabaseDir: restoreDatabase}); err != nil {
		t.Fatal(err)
	}
	for _, restored := range []string{
		filepath.Join(restoreConfig, "server.yml"),
		filepath.Join(restoreConfig, "secrets.yml"),
		filepath.Join(restoreConfig, "server.d", "branding.yml"),
		filepath.Join(restoreDatabase, "server.db"),
		filepath.Join(restoreDatabase, "users.db"),
		filepath.Join(restoreData, "assets", "logo.svg"),
	} {
		if _, err := os.Stat(restored); err != nil {
			t.Errorf("restored file %s: %v", restored, err)
		}
	}
	restoredUsers, err := sql.Open("sqlite", filepath.Join(restoreDatabase, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	var restoredUsername string
	if err := restoredUsers.QueryRow(`SELECT username FROM users WHERE id = 1`).Scan(&restoredUsername); err != nil || restoredUsername != "backup-owner" {
		_ = restoredUsers.Close()
		t.Fatalf("restored users database row = %q, error = %v", restoredUsername, err)
	}
	if err := restoredUsers.Close(); err != nil {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(filepath.Join(restoreConfig, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretData), "adm_private-token") {
		t.Fatalf("restored secrets contain the operator token: %s", secretData)
	}
}

func TestSnapshotSQLiteRequiresOwningStoreCallback(t *testing.T) {
	if _, err := snapshotSQLite("server.db", Options{}); err == nil || !strings.Contains(err.Error(), "SQLite snapshot callback is required") {
		t.Fatalf("snapshotSQLite() error = %v, want required owner callback", err)
	}
}

func TestBackupRestoreIncludesSecurityKeypairAndKeyserverState(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	databaseDir := filepath.Join(root, "database")
	backupDir := filepath.Join(root, "backups")
	for _, dir := range []string{configDir, databaseDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 8080\n")
	secret := []byte("01234567890123456789012345678901")
	manager, err := securitykey.NewManager(configDir, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Generate("Example Security <security@example.com>"); err != nil {
		t.Fatal(err)
	}
	archive, err := Create(Options{
		ConfigDir: configDir, DatabaseDir: databaseDir, BackupDir: backupDir, SecurityKeyManager: manager,
		AppSecretsProvider: func(context.Context) ([]byte, error) {
			return json.Marshal([]AppSecretRecord{{Name: "installation_secret", Value: base64.StdEncoding.EncodeToString(secret), Version: 1, UpdatedAt: "2026-12-18T12:00:00Z"}})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest, files, err := readArchive(archive, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"app_secrets.json", "security/pgp.pub.asc", "security/pgp.priv.asc.enc", "security/keypair.json", "security/keyservers.state"} {
		if _, ok := files[name]; !ok {
			t.Errorf("backup is missing %s", name)
		}
	}
	if len(manifest.Contents) == 0 {
		t.Fatal("backup manifest has no content entries")
	}
	restoredConfig := filepath.Join(root, "restored")
	if err := os.MkdirAll(restoredConfig, 0o700); err != nil {
		t.Fatal(err)
	}
	restoredManager, err := securitykey.NewManager(restoredConfig, secret)
	if err != nil {
		t.Fatal(err)
	}
	secretsRestored := false
	if err := Restore(archive, "", Options{
		ConfigDir: restoredConfig, DatabaseDir: filepath.Join(root, "restored-db"), SecurityKeyManager: restoredManager,
		SecurityKeyManagerFactory: func(secrets []AppSecretRecord) (*securitykey.Manager, error) {
			if len(secrets) != 1 || secrets[0].Name != "installation_secret" {
				return nil, fmt.Errorf("unexpected secrets: %+v", secrets)
			}
			return securitykey.NewManagerFromEncodedSecret(restoredConfig, secrets[0].Value)
		},
		AppSecretsRestorer: func(_ context.Context, data []byte) error {
			var secrets []AppSecretRecord
			if err := json.Unmarshal(data, &secrets); err != nil {
				return err
			}
			secretsRestored = len(secrets) == 1 && secrets[0].Name == "installation_secret"
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	if !secretsRestored {
		t.Fatal("restore did not apply the backup's application-secret records")
	}
	if _, _, _, err := restoredManager.ExportBackupKeyMaterial(); err != nil {
		t.Fatalf("restored keypair is invalid: %v", err)
	}
	if _, err := os.Stat(filepath.Join(restoredConfig, "security", "keyservers.state")); err != nil {
		t.Fatalf("restored keyserver state is missing: %v", err)
	}
}

func TestCollectEntriesUsesDatabaseStoreSnapshotCallback(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	databaseDir := filepath.Join(root, "db")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(databaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 8080\n")
	for _, name := range []string{"server.db", "users.db"} {
		writeFixture(t, filepath.Join(databaseDir, name), "database placeholder")
	}
	calls := make(map[string]bool)
	entries, _, err := collectEntries(Options{
		ConfigDir: configDir, DatabaseDir: databaseDir,
		AppSecretsProvider: func(context.Context) ([]byte, error) {
			return json.Marshal([]AppSecretRecord{
				{Name: "installation_secret", Value: "encoded-secret", Version: 1, UpdatedAt: "2026-12-18T12:00:00Z"},
				{Name: "cookie_signing_key", Value: "encoded-cookie", Version: 1, UpdatedAt: "2026-12-18T12:00:00Z"},
			})
		},
		SQLiteSnapshot: func(_ context.Context, name, target string) error {
			calls[name] = true
			return os.WriteFile(target, []byte(name), 0o600)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || !calls["server.db"] || !calls["users.db"] {
		t.Fatalf("snapshot callback calls = %v, want server.db and users.db", calls)
	}
	got := make(map[string]string)
	for _, entry := range entries {
		if entry.name == "server.db" || entry.name == "users.db" {
			got[entry.name] = string(entry.data)
		}
	}
	if got["server.db"] != "server.db" || got["users.db"] != "users.db" {
		t.Fatalf("database snapshot entries = %v", got)
	}
	for _, entry := range entries {
		if entry.name == "app_secrets.json" {
			var secrets []AppSecretRecord
			if err := json.Unmarshal(entry.data, &secrets); err != nil {
				t.Fatalf("decode application secrets: %v", err)
			}
			if len(secrets) != 2 || secrets[0].Name != "installation_secret" || secrets[0].Value != "encoded-secret" || entry.info.Mode().Perm() != 0o600 {
				t.Fatalf("application-secret archive entry = (%v, %o)", secrets, entry.info.Mode().Perm())
			}
			return
		}
	}
	t.Fatal("backup is missing app_secrets.json")
}

func TestRestoreEnforcesConfiguredLimitsBeforeWriting(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 8080\n")
	filename, err := Create(Options{
		ConfigDir: configDir, DatabaseDir: filepath.Join(root, "db"), BackupDir: backupDir,
		Filename: "limits.tar.gz", AppVersion: "test", Driver: "sqlite",
	})
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name   string
		limits RestoreLimits
	}{
		{name: "archive size", limits: RestoreLimits{MaxArchiveSize: 1}},
		{name: "expanded size", limits: RestoreLimits{MaxExpandedSize: 1}},
		{name: "file count", limits: RestoreLimits{MaxFiles: 1}},
		{name: "path length", limits: RestoreLimits{MaxPathLength: 1}},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			restoreConfig := filepath.Join(root, check.name, "config")
			restoreDatabase := filepath.Join(root, check.name, "db")
			err := Restore(filename, "", Options{
				ConfigDir: restoreConfig, DatabaseDir: restoreDatabase,
				RestoreLimits: check.limits,
			})
			if err == nil || !strings.Contains(err.Error(), "ERR_RESTORE_LIMIT") {
				t.Fatalf("Restore() error = %v, want ERR_RESTORE_LIMIT", err)
			}
			if _, statErr := os.Stat(restoreConfig); !os.IsNotExist(statErr) {
				t.Fatalf("restore wrote destination before rejecting limits: stat error = %v", statErr)
			}
		})
	}
}

func TestRestoreRejectsNewerBackupBeforeChangingDestination(t *testing.T) {
	root := t.TempDir()
	sourceConfig := filepath.Join(root, "source-config")
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(sourceConfig, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(sourceConfig, "server.yml"), "server:\n  port: 9090\n")
	filename, err := Create(Options{
		ConfigDir: sourceConfig, DatabaseDir: filepath.Join(root, "source-db"), BackupDir: backupDir,
		Filename: "newer.tar.gz", AppVersion: "2.0.0", Driver: "sqlite",
	})
	if err != nil {
		t.Fatal(err)
	}
	restoreConfig := filepath.Join(root, "live-config")
	restoreDatabase := filepath.Join(root, "live-db")
	if err := os.MkdirAll(restoreConfig, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(restoreConfig, "preserved.txt")
	writeFixture(t, marker, "live state")
	err = Restore(filename, "", Options{
		ConfigDir: restoreConfig, DatabaseDir: restoreDatabase, AppVersion: "1.9.0",
	})
	if err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Fatalf("Restore() error = %v, want newer-version refusal", err)
	}
	data, err := os.ReadFile(marker)
	if err != nil || string(data) != "live state" {
		t.Fatalf("live marker after refused restore = %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(restoreConfig, "server.yml")); !os.IsNotExist(err) {
		t.Fatalf("newer backup changed live configuration before refusal: stat error = %v", err)
	}
}

func TestEncryptedBackupRequiresMatchingPassword(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server: {}\n")
	filename, err := Create(Options{
		ConfigDir: configDir, DatabaseDir: filepath.Join(root, "db"), BackupDir: filepath.Join(root, "backups"),
		Filename: "encrypted.tar.gz.enc", Password: "backup-only-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(filename, "wrong-password"); err == nil {
		t.Fatal("Verify() succeeded with a wrong password")
	}
	if err := Verify(filename, "backup-only-password"); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
}

func TestRestorePreparationFailureDoesNotWriteLiveFiles(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "source-config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  mode: source\n")
	archivePath, err := Create(Options{
		ConfigDir: configDir, DatabaseDir: filepath.Join(root, "source-db"),
		BackupDir: filepath.Join(root, "backups"), Filename: "restore-callback.tar.gz.enc",
		Password: "archive-password",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	restoreConfig := filepath.Join(root, "live-config")
	if err := os.MkdirAll(restoreConfig, 0o700); err != nil {
		t.Fatal(err)
	}
	serverConfig := filepath.Join(restoreConfig, "server.yml")
	writeFixture(t, serverConfig, "server:\n  mode: live\n")
	err = Restore(archivePath, "archive-password", Options{
		ConfigDir: restoreConfig, DatabaseDir: filepath.Join(root, "live-db"),
		PrepareRestoreFiles: func(map[string][]byte) error {
			return fmt.Errorf("invalid scheduled backup password")
		},
	})
	if err == nil || !strings.Contains(err.Error(), "prepare restore files") {
		t.Fatalf("Restore() error = %v, want prepare callback failure", err)
	}
	data, err := os.ReadFile(serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "mode: live") {
		t.Fatalf("restore changed live configuration before validation: %s", data)
	}
}

func TestSafeArchivePathRejectsTraversalAndAbsoluteNames(t *testing.T) {
	for _, path := range []string{"../outside", "a/../../outside", "/etc/passwd", `a\\b`} {
		if safeArchivePath(path) {
			t.Errorf("safeArchivePath(%q) = true", path)
		}
	}
	for _, path := range []string{"server.yml", "server.d/settings.yml", "data/artifact.bin"} {
		if !safeArchivePath(path) {
			t.Errorf("safeArchivePath(%q) = false", path)
		}
	}
}

func TestCreateDailyUsesOneCumulativeDifferentialAndRestoreAppliesDeletes(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	databaseDir := filepath.Join(root, "db")
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 8080\n")
	writeFixture(t, filepath.Join(configDir, "server.d", "removed.yml"), "setting: old\n")
	opts := Options{ConfigDir: configDir, DatabaseDir: databaseDir, BackupDir: backupDir}

	firstFull, firstIncremental, err := CreateDaily(opts)
	if err != nil {
		t.Fatal(err)
	}
	if firstIncremental != "" {
		t.Fatalf("first CreateDaily() incremental = %q, want none", firstIncremental)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 9090\n")
	if err := os.Remove(filepath.Join(configDir, "server.d", "removed.yml")); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.d", "added.yml"), "setting: new\n")
	secondFull, incremental, err := CreateDaily(opts)
	if err != nil {
		t.Fatal(err)
	}
	if secondFull == firstFull || incremental == "" {
		t.Fatalf("second CreateDaily() = (%q, %q), want a new full and incremental", secondFull, incremental)
	}
	manifest, changed, err := readArchive(incremental, "")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Type != "incremental" || manifest.BaseBackup != filepath.Base(firstFull) {
		t.Fatalf("incremental base metadata = (%q, %q), want incremental based on %q", manifest.Type, manifest.BaseBackup, filepath.Base(firstFull))
	}
	baseData, err := os.ReadFile(firstFull)
	if err != nil {
		t.Fatal(err)
	}
	baseHash := sha256.Sum256(baseData)
	if manifest.BaseSHA256 != "sha256:"+hex.EncodeToString(baseHash[:]) {
		t.Fatalf("BaseSHA256 = %q, want hash of base archive", manifest.BaseSHA256)
	}
	if _, ok := changed["server.yml"]; !ok {
		t.Fatal("incremental omitted changed server.yml")
	}
	if _, ok := changed["server.d/added.yml"]; !ok {
		t.Fatal("incremental omitted added file")
	}
	if len(manifest.Deleted) != 1 || manifest.Deleted[0] != "server.d/removed.yml" {
		t.Fatalf("Deleted = %v, want [server.d/removed.yml]", manifest.Deleted)
	}
	if _, ok := changed["server.db"]; ok {
		t.Fatal("unchanged database unexpectedly appears in incremental")
	}
	if err := Verify(incremental, ""); err != nil {
		t.Fatalf("Verify(incremental) error = %v", err)
	}
	dependsOnBase, err := IsIncrementalBase(firstFull)
	if err != nil || !dependsOnBase {
		t.Fatalf("IsIncrementalBase(%q) = (%t, %v), want true", firstFull, dependsOnBase, err)
	}
	dependents, err := IncrementalDependents(firstFull)
	if err != nil || len(dependents) != 1 || dependents[0] != filepath.Base(incremental) {
		t.Fatalf("IncrementalDependents(%q) = (%v, %v), want [%s]", firstFull, dependents, err, filepath.Base(incremental))
	}

	restoreConfig := filepath.Join(root, "restored-config")
	restoreDatabase := filepath.Join(root, "restored-db")
	if err := Restore(incremental, "", Options{ConfigDir: restoreConfig, DatabaseDir: restoreDatabase}); err != nil {
		t.Fatal(err)
	}
	serverYAML, err := os.ReadFile(filepath.Join(restoreConfig, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverYAML), "9090") {
		t.Fatalf("restored server.yml does not contain incremental state: %s", serverYAML)
	}
	if _, err := os.Stat(filepath.Join(restoreConfig, "server.d", "added.yml")); err != nil {
		t.Errorf("incremental added file missing after restore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(restoreConfig, "server.d", "removed.yml")); !os.IsNotExist(err) {
		t.Errorf("deleted file remains after restore, stat error = %v", err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 7070\n")
	_, thirdIncremental, err := CreateDaily(opts)
	if err != nil {
		t.Fatal(err)
	}
	thirdManifest, _, err := readArchive(thirdIncremental, "")
	if err != nil {
		t.Fatal(err)
	}
	if thirdManifest.BaseBackup != filepath.Base(secondFull) {
		t.Fatalf("third incremental base = %q, want newest full %q", thirdManifest.BaseBackup, filepath.Base(secondFull))
	}
}

func TestCreateDailyCarriesChangedDatabaseAsWholeSQLiteFile(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	databaseDir := filepath.Join(root, "db")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(databaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server: {}\n")
	databasePath := filepath.Join(databaseDir, "server.db")
	db, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE values_table (value TEXT); INSERT INTO values_table VALUES ('base');`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	opts := Options{
		ConfigDir: configDir, DatabaseDir: databaseDir, BackupDir: filepath.Join(root, "backups"),
		SQLiteSnapshot: func(_ context.Context, name, target string) error {
			data, err := os.ReadFile(filepath.Join(databaseDir, name))
			if err != nil {
				return err
			}
			return os.WriteFile(target, data, 0o600)
		},
	}
	if _, _, err := CreateDaily(opts); err != nil {
		t.Fatal(err)
	}
	db, err = sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO values_table VALUES ('incremental');`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	_, incremental, err := CreateDaily(opts)
	if err != nil {
		t.Fatal(err)
	}
	manifest, changed, err := readArchive(incremental, "")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Type != "incremental" || len(changed["server.db"]) == 0 {
		t.Fatal("changed SQLite database was not stored whole in the incremental")
	}
	restoredDB := filepath.Join(root, "restored-db")
	if err := Restore(incremental, "", Options{ConfigDir: filepath.Join(root, "restored-config"), DatabaseDir: restoredDB}); err != nil {
		t.Fatal(err)
	}
	db, err = sql.Open("sqlite", filepath.Join(restoredDB, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM values_table WHERE value = 'incremental'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("restored database has %d incremental rows, want 1", count)
	}
}

func TestCreateDailyAllowsAnEmptyDifferential(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server: {}\n")
	opts := Options{ConfigDir: configDir, DatabaseDir: filepath.Join(root, "db"), BackupDir: filepath.Join(root, "backups")}
	if _, _, err := CreateDaily(opts); err != nil {
		t.Fatal(err)
	}
	_, incremental, err := CreateDaily(opts)
	if err != nil {
		t.Fatal(err)
	}
	manifest, files, err := readArchive(incremental, "")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Type != "incremental" || len(files) != 0 || len(manifest.Files) != 0 {
		t.Fatalf("empty incremental = type %q, %d content files, %d records", manifest.Type, len(files), len(manifest.Files))
	}
	if err := Verify(incremental, ""); err != nil {
		t.Fatalf("Verify(empty incremental) error = %v", err)
	}
}

func TestIncrementalVerificationReportsMissingAndCorruptBase(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 8080\n")
	opts := Options{ConfigDir: configDir, DatabaseDir: filepath.Join(root, "db"), BackupDir: filepath.Join(root, "backups")}
	base, _, err := CreateDaily(opts)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 9090\n")
	_, incremental, err := CreateDaily(opts)
	if err != nil {
		t.Fatal(err)
	}
	baseData, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte(nil), baseData...)
	corrupt[len(corrupt)-1] ^= 0xff
	if err := os.WriteFile(base, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Verify(incremental, ""); err == nil || !strings.Contains(err.Error(), "ERR_BASE_CORRUPT") {
		t.Fatalf("Verify() corrupt base error = %v", err)
	}
	if err := os.Remove(base); err != nil {
		t.Fatal(err)
	}
	if err := Verify(incremental, ""); err == nil || !strings.Contains(err.Error(), "ERR_BASE_MISSING") {
		t.Fatalf("Verify() missing base error = %v", err)
	}
}

func TestCreateDailySkipsIncrementalOnBackupPasswordChange(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 8080\n")
	opts := Options{ConfigDir: configDir, DatabaseDir: filepath.Join(root, "db"), BackupDir: filepath.Join(root, "backups"), Password: "old-password"}
	if _, _, err := CreateDaily(opts); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 9090\n")
	_, oldIncremental, err := CreateDaily(opts)
	if err != nil {
		t.Fatal(err)
	}
	if oldIncremental == "" {
		t.Fatal("same-password run did not create an incremental")
	}
	oldData, err := os.ReadFile(oldIncremental)
	if err != nil {
		t.Fatal(err)
	}
	opts.Password = "new-password"
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 10000\n")
	_, changedPasswordIncremental, err := CreateDaily(opts)
	if err != nil {
		t.Fatal(err)
	}
	if changedPasswordIncremental != "" {
		t.Fatalf("password-change run incremental = %q, want skipped", changedPasswordIncremental)
	}
	newData, err := os.ReadFile(oldIncremental)
	if err != nil {
		t.Fatal(err)
	}
	if string(oldData) != string(newData) {
		t.Fatal("password-change run replaced the prior valid incremental")
	}
}

func TestCreateDailyRecordsIncrementalUpdateAudit(t *testing.T) {
	root := t.TempDir()
	configDir, backupDir := filepath.Join(root, "config"), filepath.Join(root, "backups")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	writeFixture(t, configFile, "server:\n  port: 8080\n")
	opts := Options{ConfigDir: configDir, DatabaseDir: filepath.Join(root, "db"), BackupDir: backupDir}
	if _, _, err := CreateDaily(opts); err != nil {
		t.Fatalf("CreateDaily(first run) error = %v", err)
	}
	writeFixture(t, configFile, "server:\n  port: 9090\n")
	type backupAudit struct {
		action  string
		details string
	}
	var events []backupAudit
	opts.Audit = func(_ context.Context, gotAction, gotDetails string, success bool) error {
		if !success {
			t.Errorf("backup audit %q reported failure", gotAction)
		}
		events = append(events, backupAudit{action: gotAction, details: gotDetails})
		return nil
	}
	full, incremental, err := CreateDaily(opts)
	if err != nil || incremental == "" {
		t.Fatalf("CreateDaily(second run) = (%q, %v), want incremental", incremental, err)
	}
	if len(events) != 3 || events[0].action != "backup.created" || !strings.Contains(events[0].details, filepath.Base(full)) {
		t.Fatalf("daily backup audit events = %+v, want full and incremental creation followed by daily update", events)
	}
	if events[1].action != "backup.created" || !strings.Contains(events[1].details, filepath.Base(incremental)) {
		t.Fatalf("daily incremental audit = %+v, want created event for %s", events[1], filepath.Base(incremental))
	}
	if events[2].action != "backup.daily_updated" || !strings.Contains(events[2].details, filepath.Base(incremental)) || !strings.Contains(events[2].details, "changes=1") {
		t.Fatalf("daily update audit = %+v, want filename and one change", events[2])
	}
}

func TestVerifySetReportsPasswordMismatchAndContinues(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server: {}\n")
	oldOpts := Options{
		ConfigDir: configDir, DatabaseDir: filepath.Join(root, "db"), BackupDir: backupDir,
		Password: "old-password",
	}
	if _, _, err := CreateDaily(oldOpts); err != nil {
		t.Fatalf("CreateDaily(first run) error = %v", err)
	}
	if _, daily, err := CreateDaily(oldOpts); err != nil || daily == "" {
		t.Fatalf("CreateDaily(old password) = (%q, %v), want incremental", daily, err)
	}
	newOpts := oldOpts
	newOpts.Filename = paths.ProjectName + "_backup_2099-12-19_120000.tar.gz.enc"
	newOpts.Password = "new-password"
	if _, err := Create(newOpts); err != nil {
		t.Fatalf("Create(new full archive) error = %v", err)
	}

	results, err := VerifySet(backupDir, "", "new-password", Options{})
	if err == nil || len(results) != 2 {
		t.Fatalf("VerifySet() = (%+v, %v), want one success and one password mismatch", results, err)
	}
	if !results[0].Verified || results[0].Filename != newOpts.Filename {
		t.Errorf("newest full result = %+v, want verified %q", results[0], newOpts.Filename)
	}
	if results[1].Verified || results[1].Reason != "password_mismatch" {
		t.Errorf("old daily result = %+v, want password_mismatch", results[1])
	}
}

func TestRetentionKeepsBaseOfRetainedIncremental(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 8080\n")
	opts := Options{ConfigDir: configDir, DatabaseDir: filepath.Join(root, "db"), BackupDir: backupDir, MaxBackups: 1, MaxTotalSize: "off"}
	base, _, err := CreateDaily(opts)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 9090\n")
	newest, incremental, err := CreateDaily(opts)
	if err != nil {
		t.Fatal(err)
	}
	if incremental == "" {
		t.Fatal("expected a daily incremental")
	}
	if _, err := os.Stat(base); err != nil {
		t.Fatalf("retention removed incremental base %s: %v", base, err)
	}
	if _, err := os.Stat(newest); err != nil {
		t.Fatalf("retention removed newest full %s: %v", newest, err)
	}
}

func TestRetentionSelectsYearlyMonthlyWeeklyThenDaily(t *testing.T) {
	backupDir := t.TempDir()
	dates := []string{"2022-01-01", "2023-01-01", "2024-01-01", "2025-02-01", "2025-02-02", "2025-02-09", "2025-02-16"}
	pathsByDate := make(map[string]string, len(dates))
	for _, date := range dates {
		name := fmt.Sprintf("%s_backup_%s.tar.gz", paths.ProjectName, date)
		path := filepath.Join(backupDir, name)
		writeFixture(t, path, "archive")
		pathsByDate[date] = path
	}
	removed, err := ApplyRetention(Options{BackupDir: backupDir, MaxBackups: 1, KeepYearly: 1, KeepMonthly: 1, KeepWeekly: 1, MaxTotalSize: "off"})
	if err != nil {
		t.Fatal(err)
	}
	for _, date := range []string{"2024-01-01", "2025-02-01", "2025-02-09", "2025-02-16"} {
		if _, err := os.Stat(pathsByDate[date]); err != nil {
			t.Errorf("selected %s backup was removed: %v", date, err)
		}
	}
	for _, date := range []string{"2022-01-01", "2023-01-01", "2025-02-02"} {
		if _, err := os.Stat(pathsByDate[date]); !os.IsNotExist(err) {
			t.Errorf("unselected %s backup remains, stat error = %v", date, err)
		}
	}
	if len(removed) != 3 {
		t.Fatalf("ApplyRetention removed %d files, want 3: %v", len(removed), removed)
	}
}

func TestRetentionSizeCapKeepsProtectedOutputAndWarnsWhenTheCapCannotBeMet(t *testing.T) {
	backupDir := t.TempDir()
	oldPath := filepath.Join(backupDir, paths.ProjectName+"_backup_2020-01-01.tar.gz")
	newPath := filepath.Join(backupDir, paths.ProjectName+"_backup_2025-01-01.tar.gz")
	writeFixture(t, oldPath, strings.Repeat("o", 64))
	writeFixture(t, newPath, strings.Repeat("n", 64))
	var logs bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previousOutput) })
	removed, err := ApplyRetention(Options{BackupDir: backupDir, MaxBackups: 1, MaxTotalSize: "1B", ProtectedFiles: []string{newPath}})
	if err != nil {
		t.Fatalf("ApplyRetention() error = %v, want protected restore set warning", err)
	}
	if len(removed) != 1 || removed[0] != filepath.Base(oldPath) {
		t.Errorf("ApplyRetention() removed %v, want only count-pruned archive %s", removed, filepath.Base(oldPath))
	}
	if _, statErr := os.Stat(newPath); statErr != nil {
		t.Errorf("protected output was removed: %v", statErr)
	}
	if !strings.Contains(logs.String(), "backup.cap_exceeded_protected_restore_set") {
		t.Errorf("retention warning = %q, want protected restore set warning", logs.String())
	}
}

func TestCreateHourlyReplacesVerifiedCumulativeArchive(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 8080\n")
	opts := Options{ConfigDir: configDir, DatabaseDir: filepath.Join(root, "db"), BackupDir: backupDir, MaxTotalSize: "off"}
	base, _, err := CreateDaily(opts)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server:\n  port: 9090\n")
	firstHourly, err := CreateHourly(opts)
	if err != nil {
		t.Fatal(err)
	}
	if firstHourly == "" {
		t.Fatal("CreateHourly() returned no archive despite an available full base")
	}
	if err := Verify(firstHourly, ""); err != nil {
		t.Fatalf("Verify(first hourly) error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 10000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secondHourly, err := CreateHourly(opts)
	if err != nil {
		t.Fatal(err)
	}
	if firstHourly != secondHourly {
		t.Fatalf("hourly replacement path changed from %q to %q", firstHourly, secondHourly)
	}
	manifest, changed, err := readArchive(secondHourly, "")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.BaseBackup != filepath.Base(base) || !strings.Contains(string(changed["server.yml"]), "10000") {
		t.Fatalf("hourly archive is not cumulative against the full base: base=%q content=%q", manifest.BaseBackup, changed["server.yml"])
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	var hourlyCount int
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), paths.ProjectName+"-hourly") {
			hourlyCount++
		}
	}
	if hourlyCount != 1 {
		t.Fatalf("found %d hourly files after replacement, want 1", hourlyCount)
	}
}

func TestSweepStagingBackupsRemovesOnlyUnverifiedArtifacts(t *testing.T) {
	root := t.TempDir()
	configDir, backupDir := filepath.Join(root, "config"), filepath.Join(root, "backups")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(configDir, "server.yml"), "server: {}\n")
	validStage := filepath.Join(backupDir, ".tachyonci-stage-0123456789abcdef01234567.tar.gz")
	_, err := Create(Options{
		ConfigDir: configDir, DatabaseDir: filepath.Join(root, "db"), BackupDir: backupDir,
		Filename: filepath.Base(validStage),
	})
	if err != nil {
		t.Fatalf("Create(valid staged backup) error = %v", err)
	}
	partialStage := filepath.Join(backupDir, ".tachyonci-stage-111111111111111111111111.tar.gz.enc")
	writeFixture(t, partialStage, "partial archive")
	unrelated := filepath.Join(backupDir, ".tachyonci-stage-not-a-generated-name")
	writeFixture(t, unrelated, "unrelated")
	if err := sweepStagingBackups(Options{BackupDir: backupDir}); err != nil {
		t.Fatalf("sweepStagingBackups() error = %v", err)
	}
	if _, err := os.Stat(partialStage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unverified staging file stat error = %v, want not-exist", err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatalf("unrelated file was changed by staging sweep: %v", err)
	}
	if _, err := os.Stat(validStage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("verified staging file stat error = %v, want it promoted", err)
	}
	recovered, err := NewestFull(backupDir)
	if err != nil || recovered == "" {
		t.Fatalf("NewestFull() = (%q, %v), want preserved verified staged archive", recovered, err)
	}
	if err := Verify(recovered, ""); err != nil {
		t.Fatalf("recovered archive verification error = %v", err)
	}
}

func writeFixture(t *testing.T, filename, content string) {
	t.Helper()
	if err := os.WriteFile(filename, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
