package database

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestAppSecretBackupRoundTripAndRemotePreservation(t *testing.T) {
	ctx := context.Background()
	newDB := func() *Database {
		t.Helper()
		sqlDB, err := (&SQLiteDriver{}).Connect(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sqlDB.Close() })
		if err := (&SQLiteDriver{}).Migrate(ctx, sqlDB); err != nil {
			t.Fatal(err)
		}
		return &Database{primary: sqlDB, dbType: "sqlite"}
	}
	source := newDB()
	if _, _, err := source.GetOrCreateAppSecret(ctx, "installation_secret", 32); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(ctx, `UPDATE app_secrets SET version = 7, updated_at = '2026-12-18T12:00:00Z' WHERE name = 'installation_secret'`); err != nil {
		t.Fatal(err)
	}
	archiveData, err := source.ExportAppSecretsJSON(ctx)
	if err != nil {
		t.Fatalf("ExportAppSecretsJSON() error = %v", err)
	}
	var records []AppSecretBackupRecord
	if err := json.Unmarshal(archiveData, &records); err != nil || len(records) != 1 {
		t.Fatalf("exported records = %v, error = %v", records, err)
	}
	target := newDB()
	imported, err := target.ImportAppSecretsIfEmpty(ctx, records)
	if err != nil || !imported {
		t.Fatalf("ImportAppSecretsIfEmpty() = (%t, %v), want (true, nil)", imported, err)
	}
	var value string
	var version int64
	var updated string
	if err := target.QueryRow(ctx, `SELECT value, version, updated_at FROM app_secrets WHERE name = ?`, "installation_secret").Scan(&value, &version, &updated); err != nil {
		t.Fatal(err)
	}
	if value != records[0].Value || version != 7 || updated != "2026-12-18T12:00:00Z" {
		t.Fatalf("restored app secret = (%q, %d, %q), want (%q, 7, timestamp)", value, version, updated, records[0].Value)
	}
	if _, _, err := target.GetOrCreateAppSecret(ctx, "live_secret", 32); err != nil {
		t.Fatal(err)
	}
	imported, err = target.ImportAppSecretsIfEmpty(ctx, records)
	if err != nil || imported {
		t.Fatalf("ImportAppSecretsIfEmpty() with live rows = (%t, %v), want (false, nil)", imported, err)
	}
}

func TestRemoteAppSecretStatementsUseCanonicalServerTableNames(t *testing.T) {
	testCases := []struct {
		dialect string
		query   string
		want    string
	}{
		{"postgres", "ALTER TABLE app_secrets ADD COLUMN version BIGINT", "ALTER TABLE srv_app_secrets ADD COLUMN version BIGINT"},
		{"mysql", "INSERT INTO app_secret_revocations (name) VALUES (?)", "INSERT INTO srv_app_secret_revocations (name) VALUES (?)"},
		{"mssql", "MERGE dbo.app_secrets AS target", "MERGE dbo.srv_app_secrets AS target"},
	}
	for _, testCase := range testCases {
		t.Run(testCase.dialect, func(t *testing.T) {
			got, err := resolveAppSecretSQL(testCase.dialect, testCase.query)
			if err != nil {
				t.Fatalf("resolveAppSecretSQL() error = %v", err)
			}
			if got != testCase.want {
				t.Errorf("resolveAppSecretSQL() = %q, want %q", got, testCase.want)
			}
		})
	}
}

func TestGetOrCreateAppSecretPersistsSharedRandomValue(t *testing.T) {
	sqlDB, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := (&SQLiteDriver{}).Migrate(context.Background(), sqlDB); err != nil {
		t.Fatal(err)
	}
	db := &Database{primary: sqlDB, dbType: "sqlite"}

	first, created, err := db.GetOrCreateAppSecret(context.Background(), "installation_secret", 32)
	if err != nil {
		t.Fatalf("first GetOrCreateAppSecret() error = %v", err)
	}
	if !created || len(first) != 32 {
		t.Fatalf("first result created=%t length=%d; want true and 32", created, len(first))
	}
	second, created, err := db.GetOrCreateAppSecret(context.Background(), "installation_secret", 32)
	if err != nil {
		t.Fatalf("second GetOrCreateAppSecret() error = %v", err)
	}
	if created || string(second) != string(first) {
		t.Fatal("existing application secret was not returned unchanged")
	}
	if _, _, err := db.GetOrCreateAppSecret(context.Background(), "installation_secret", 64); err == nil {
		t.Fatal("GetOrCreateAppSecret() accepted a stored secret with the wrong size")
	}
}

func TestGetOrCreateAppSecretRejectsInvalidArguments(t *testing.T) {
	db := &Database{}
	for _, tc := range []struct {
		name string
		size int
	}{
		{name: "", size: 32},
		{name: "secret", size: 0},
		{name: "secret", size: 4097},
	} {
		if _, _, err := db.GetOrCreateAppSecret(context.Background(), tc.name, tc.size); err == nil {
			t.Errorf("GetOrCreateAppSecret(%q, %d) error = nil", tc.name, tc.size)
		}
	}
}

func TestSQLiteAppSecretMigrationPreservesLegacyValues(t *testing.T) {
	ctx := context.Background()
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(ctx, `CREATE TABLE app_secrets (
		name TEXT PRIMARY KEY,
		secret_value TEXT NOT NULL,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO app_secrets (name, secret_value, created_at) VALUES (?, ?, ?)", "installation_secret", "c2VjcmV0", "2026-01-02T03:04:05Z"); err != nil {
		t.Fatal(err)
	}
	if err := (&SQLiteDriver{}).Migrate(ctx, db); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	var value, updatedAt string
	var version int
	if err := db.QueryRowContext(ctx, "SELECT value, version, updated_at FROM app_secrets WHERE name = ?", "installation_secret").Scan(&value, &version, &updatedAt); err != nil {
		t.Fatal(err)
	}
	if value != "c2VjcmV0" || version != 1 || updatedAt != "2026-01-02T03:04:05.000Z" {
		t.Fatalf("migrated secret = (%q, %d, %q), want preserved value, version 1, legacy timestamp", value, version, updatedAt)
	}
	var revocationTableCount int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'app_secret_revocations'").Scan(&revocationTableCount); err != nil {
		t.Fatal(err)
	}
	if revocationTableCount != 1 {
		t.Fatal("app_secret_revocations table was not created")
	}
}

func TestInitializeGeneratedAppSecretsCreatesCompleteSetAtomically(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := (&SQLiteDriver{}).Migrate(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	db := &Database{primary: sqlDB, dbType: "sqlite"}
	wantNames := []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"}
	values, created, err := db.InitializeGeneratedAppSecrets(ctx)
	if err != nil {
		t.Fatalf("InitializeGeneratedAppSecrets() error = %v", err)
	}
	if len(values) != len(wantNames) || len(created) != len(wantNames) {
		t.Fatalf("initialized %d values and %d creation flags, want %d", len(values), len(created), len(wantNames))
	}
	for _, name := range wantNames {
		if len(values[name]) != 32 || !created[name] {
			t.Errorf("%s initialized with %d bytes and created=%t, want 32 bytes and true", name, len(values[name]), created[name])
		}
	}
	secondValues, secondCreated, err := db.InitializeGeneratedAppSecrets(ctx)
	if err != nil {
		t.Fatalf("second InitializeGeneratedAppSecrets() error = %v", err)
	}
	for _, name := range wantNames {
		if string(secondValues[name]) != string(values[name]) || secondCreated[name] {
			t.Errorf("second initialization replaced %s or reported it created", name)
		}
	}
}

func TestAppSecretEnumerationAndRevocationPreserveEveryHeldVersion(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := (&SQLiteDriver{}).Migrate(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	db := &Database{primary: sqlDB, dbType: "sqlite"}
	values, _, err := db.InitializeGeneratedAppSecrets(ctx)
	if err != nil {
		t.Fatalf("initialize generated secrets: %v", err)
	}
	allValues, err := db.ListAppSecretValues(ctx)
	if err != nil {
		t.Fatalf("ListAppSecretValues(): %v", err)
	}
	if len(allValues) != len(values) {
		t.Fatalf("ListAppSecretValues() returned %d rows, want all %d initialized rows", len(allValues), len(values))
	}
	for name := range values {
		if allValues[name] == "" {
			t.Errorf("ListAppSecretValues() omitted %s", name)
		}
	}
	reportedVersions := map[string]int64{
		"installation_secret": 2,
		"cookie_signing_key":  3,
		"csrf_token_secret":   4,
	}
	if err := db.RecordAppSecretRevocations(ctx, "node-a", reportedVersions); err != nil {
		t.Fatalf("RecordAppSecretRevocations(): %v", err)
	}
	for name := range reportedVersions {
		var count int
		if err := sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secret_revocations WHERE node_id = 'node-a' AND name = ?`, name).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 2 {
			t.Errorf("recorded %d revoked %s versions, want reported and current", count, name)
		}
	}
	if err := db.RecordAppSecretRevocations(ctx, "node-b", nil); err != nil {
		t.Fatalf("record revocations without heartbeat versions: %v", err)
	}
	var count int
	if err := sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secret_revocations WHERE node_id = 'node-b'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != len(values) {
		t.Fatalf("recorded %d current secret versions for no-heartbeat node, want %d", count, len(values))
	}
}

func TestFileBackedAppSecretsUseIndependentServerStore(t *testing.T) {
	ctx := context.Background()
	db, err := New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), ServerDatabase), MaxConns: 4, MaxIdleConn: 2,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if !db.SQLiteStoresAvailable() {
		t.Fatal("file-backed SQLite stores are unavailable")
	}
	db.mu.Lock()
	compatibilityDB := db.primary
	db.primary = nil
	db.mu.Unlock()
	if err := compatibilityDB.Close(); err != nil {
		t.Fatalf("close compatibility connection: %v", err)
	}

	first, created, err := db.GetOrCreateAppSecret(ctx, "installation_secret", 32)
	if err != nil {
		t.Fatalf("first GetOrCreateAppSecret() error = %v", err)
	}
	if !created || len(first) != 32 {
		t.Fatalf("first result created=%t length=%d; want true and 32", created, len(first))
	}
	second, created, err := db.GetOrCreateAppSecret(ctx, "installation_secret", 32)
	if err != nil || created || string(second) != string(first) {
		t.Fatalf("second GetOrCreateAppSecret() = (%d bytes, %t, %v), want stored secret", len(second), created, err)
	}
	if err := db.SetAppSecretValue(ctx, "dns_validated_at", "2026-12-07T00:00:00Z"); err != nil {
		t.Fatalf("SetAppSecretValue() error = %v", err)
	}
	if value, found, err := db.GetAppSecretValue(ctx, "dns_validated_at"); err != nil || !found || value != "2026-12-07T00:00:00Z" {
		t.Fatalf("GetAppSecretValue() = (%q, %t, %v), want stored value", value, found, err)
	}
	if err := db.DeleteAppSecretValue(ctx, "dns_validated_at"); err != nil {
		t.Fatalf("DeleteAppSecretValue() error = %v", err)
	}
	if value, found, err := db.GetAppSecretValue(ctx, "dns_validated_at"); err != nil || found || value != "" {
		t.Fatalf("GetAppSecretValue() after delete = (%q, %t, %v), want missing", value, found, err)
	}
}

func TestFileBackedAppSecretRotationUsesServerStoreAfterCompatibilityClose(t *testing.T) {
	ctx := context.Background()
	db, err := New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), ServerDatabase), MaxConns: 4, MaxIdleConn: 2,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, _, err := db.InitializeGeneratedAppSecrets(ctx); err != nil {
		t.Fatalf("InitializeGeneratedAppSecrets() error = %v", err)
	}
	db.mu.Lock()
	compatibilityDB := db.primary
	db.primary = nil
	db.mu.Unlock()
	if err := compatibilityDB.Close(); err != nil {
		t.Fatalf("close compatibility connection: %v", err)
	}

	now := time.Now().UTC()
	current, found, err := db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if err != nil || !found {
		t.Fatalf("GetAppSecretRecord() = (%+v, %t, %v)", current, found, err)
	}
	intent := `{"actor":"scheduler","reason":"scheduled rotation","source":"local","started_at":"2026-12-20T00:00:00Z"}`
	if _, err := db.RotateAppSecret(ctx, "cookie_signing_key", 32, current.Version, 7*24*time.Hour, intent, now); err != nil {
		t.Fatalf("RotateAppSecret() after compatibility close: %v", err)
	}

	if err := db.BeginAppSecretRotationIntent(ctx, "installation_secret", intent, now); err != nil {
		t.Fatalf("BeginAppSecretRotationIntent() after compatibility close: %v", err)
	}
	if err := db.AbortAppSecretRotationIntent(ctx, "installation_secret", intent); err != nil {
		t.Fatalf("AbortAppSecretRotationIntent() after compatibility close: %v", err)
	}
	if err := db.BeginAppSecretRotationIntent(ctx, "encryption_key", intent, now); err != nil {
		t.Fatalf("BeginAppSecretRotationIntent(encryption_key): %v", err)
	}
	if err := db.CommitAppSecretRotationPrevious(ctx, "encryption_key", "enc:v1:wrapped-old-key", intent, 30*24*time.Hour, now); err != nil {
		t.Fatalf("CommitAppSecretRotationPrevious() after compatibility close: %v", err)
	}
	if err := db.CompleteAppSecretRotationIntent(ctx, "encryption_key", intent); err != nil {
		t.Fatalf("CompleteAppSecretRotationIntent() after compatibility close: %v", err)
	}
	if err := db.RetireExpiredAppSecretPrevious(ctx, "encryption_key", now.Add(31*24*time.Hour)); err != nil {
		t.Fatalf("RetireExpiredAppSecretPrevious() after compatibility close: %v", err)
	}
	for _, name := range []string{"encryption_key_rotation_audit", "encryption_key_previous", "encryption_key_previous_until"} {
		if value, found, err := db.GetAppSecretValue(ctx, name); err != nil || found || value != "" {
			t.Errorf("GetAppSecretValue(%q) = (%q, %t, %v), want missing", name, value, found, err)
		}
	}
}

func TestPruneClusterNodeRecordsRevocationsAtomically(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := (&SQLiteDriver{}).Migrate(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	db := &Database{primary: sqlDB, dbType: "postgres"}
	for _, statement := range []string{
		`CREATE TABLE srv_app_secrets (name TEXT PRIMARY KEY, version INTEGER NOT NULL)`,
		`CREATE TABLE srv_app_secret_revocations (name TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, revoked_at TEXT NOT NULL, PRIMARY KEY(name, version, node_id))`,
		`CREATE TABLE srv_nodes (id TEXT PRIMARY KEY, last_heartbeat DATETIME)`,
	} {
		if _, err := sqlDB.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	for index, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO srv_app_secrets (name, version) VALUES (?, ?)`, name, index+1); err != nil {
			t.Fatal(err)
		}
	}
	cutoff := time.Now().UTC()
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO srv_nodes (id, last_heartbeat) VALUES (?, ?)`, "stale-node", cutoff.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	removed, err := db.PruneClusterNode(ctx, "stale-node", map[string]int64{"installation_secret": 4}, cutoff)
	if err != nil || !removed {
		t.Fatalf("PruneClusterNode() = (%t, %v), want removal", removed, err)
	}
	var count int
	if err := sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_app_secret_revocations WHERE node_id = 'stale-node' AND name = 'installation_secret'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("recorded %d installation_secret revocations, want reported and current versions", count)
	}
	if err := sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_nodes WHERE id = 'stale-node'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("stale node count = %d, error = %v", count, err)
	}
}

func TestRemoveClusterNodeWithRevocationsRollsBackTogether(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	db := &Database{primary: sqlDB, dbType: "postgres"}
	for _, statement := range []string{
		`CREATE TABLE srv_app_secrets (name TEXT PRIMARY KEY, version INTEGER NOT NULL)`,
		`CREATE TABLE srv_nodes (id TEXT PRIMARY KEY)`,
	} {
		if _, err := sqlDB.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	for index, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO srv_app_secrets (name, version) VALUES (?, ?)`, name, index+1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO srv_nodes (id) VALUES ('leaving-node')`); err != nil {
		t.Fatal(err)
	}
	reported := map[string]int64{"installation_secret": 4, "cookie_signing_key": 5, "csrf_token_secret": 6}
	if err := db.RemoveClusterNodeWithRevocations(ctx, "leaving-node", reported); err == nil {
		t.Fatal("RemoveClusterNodeWithRevocations() succeeded without the revocation table")
	}
	var count int
	if err := sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_nodes WHERE id = 'leaving-node'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("node count after failed revocation = %d, error = %v, want rollback", count, err)
	}
	if _, err := sqlDB.ExecContext(ctx, `CREATE TABLE srv_app_secret_revocations (name TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, revoked_at TEXT NOT NULL, PRIMARY KEY(name, version, node_id))`); err != nil {
		t.Fatal(err)
	}
	if err := db.RemoveClusterNodeWithRevocations(ctx, "leaving-node", reported); err != nil {
		t.Fatalf("RemoveClusterNodeWithRevocations() after schema repair: %v", err)
	}
	if err := sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_nodes WHERE id = 'leaving-node'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("node count after removal = %d, error = %v, want 0", count, err)
	}
	if err := sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_app_secret_revocations WHERE node_id = 'leaving-node'`).Scan(&count); err != nil || count != 6 {
		t.Fatalf("revocation count = %d, error = %v, want reported and current versions for all three secrets", count, err)
	}
}
