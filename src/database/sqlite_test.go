package database

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

func databaseTempDir(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.TempDir(), paths.ProjectOrg)
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, paths.InternalName+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestSQLiteConnectCreatesPrivateDatabaseFile(t *testing.T) {
	path := filepath.Join(databaseTempDir(t), "private.db")
	db, err := (&SQLiteDriver{}).Connect(path)
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%q) error = %v", path, err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("database permissions = %#o, want %#o", got, 0o600)
	}
}

func TestTestConnectionDoesNotCreateSQLiteDatabase(t *testing.T) {
	path := filepath.Join(databaseTempDir(t), "missing.db")
	err := CheckConnection(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: path})
	if err == nil {
		t.Fatal("TestConnection() succeeded for a missing SQLite database")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("TestConnection() created or changed missing SQLite database: stat error %v", err)
	}
}

func TestSQLiteUserActivityMigrationCopiesLegacyTimestamp(t *testing.T) {
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(context.Background(), `CREATE TABLE user_activity (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, event_type TEXT NOT NULL, occurred_at INTEGER NOT NULL, result TEXT NOT NULL)`); err != nil {
		t.Fatalf("create legacy activity table: %v", err)
	}
	if _, err := db.ExecContext(context.Background(), `INSERT INTO user_activity (id, user_id, event_type, occurred_at, result) VALUES (1, 7, 'login', 12345, 'success')`); err != nil {
		t.Fatalf("insert legacy activity: %v", err)
	}
	if err := ensureSQLiteUserActivityTimestamp(context.Background(), db, false); err != nil {
		t.Fatalf("migrate legacy activity timestamp: %v", err)
	}
	var createdAt int64
	if err := db.QueryRowContext(context.Background(), `SELECT created_at FROM user_activity WHERE id = 1`).Scan(&createdAt); err != nil {
		t.Fatalf("read migrated activity timestamp: %v", err)
	}
	if createdAt != 12345 {
		t.Fatalf("created_at = %d, want legacy timestamp 12345", createdAt)
	}
}

func TestSQLiteMigrationCreatesPlatformTablesAndIsRepeatable(t *testing.T) {
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	driver := &SQLiteDriver{}
	ctx := context.Background()
	if got := driver.GetType(); got != "sqlite" {
		t.Fatalf("GetType() = %q, want sqlite", got)
	}
	if err := driver.Migrate(ctx, db); err != nil {
		t.Fatalf("first Migrate() error = %v", err)
	}
	if err := driver.Migrate(ctx, db); err != nil {
		t.Fatalf("second Migrate() error = %v", err)
	}

	for _, table := range []string{"app_secrets", "security_reports", "security_thanks", "users", "admins", "tokens", "projects", "builds", "audit_log", "notification_configs", "project_credentials", "reauth_proofs"} {
		var count int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type = ? AND name = ?", "table", table).Scan(&count); err != nil {
			t.Fatalf("query table %q: %v", table, err)
		}
		if count != 1 {
			t.Errorf("table %q count = %d, want 1", table, count)
		}
	}
	var legacyTableCount int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?", "usr_reauth_proofs").Scan(&legacyTableCount); err != nil {
		t.Fatalf("query legacy reauthentication table: %v", err)
	}
	if legacyTableCount != 0 {
		t.Fatalf("fresh SQLite schema created legacy remote table usr_reauth_proofs")
	}
	rows, err := db.QueryContext(ctx, "PRAGMA table_info(builds)")
	if err != nil {
		t.Fatalf("inspect builds schema: %v", err)
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			t.Fatalf("scan builds schema: %v", err)
		}
		columns[name] = true
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close builds schema: %v", err)
	}
	for _, column := range []string{"commit_message", "commit_author", "branch", "repository_url", "container_image", "failure_reason"} {
		if !columns[column] {
			t.Errorf("builds table is missing repository metadata column %q", column)
		}
	}
}

func TestSQLiteMigrationDoesNotCreateRemoteClusterTables(t *testing.T) {
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := (&SQLiteDriver{}).Migrate(context.Background(), db); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	for _, table := range []string{"nodes", "node_tokens", "cluster_join_tokens", "cluster_state"} {
		var count int
		if err := db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM sqlite_master WHERE type = ? AND name = ?", "table", table).Scan(&count); err != nil {
			t.Fatalf("query table %q: %v", table, err)
		}
		if count != 0 {
			t.Errorf("SQLite created remote-only table %q", table)
		}
	}
}

func TestSQLiteMigrationCreatesCanonicalPrivacyRequestTables(t *testing.T) {
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := (&SQLiteDriver{}).Migrate(context.Background(), db); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if err := (&SQLiteDriver{}).Migrate(context.Background(), db); err != nil {
		t.Fatalf("repeat Migrate() error = %v", err)
	}
	want := map[string][]string{
		"privacy_requests": {"id", "kind", "user_id", "subject_ref", "status", "active_key", "attempts", "claimed_at", "claimed_by", "error_code", "file_path", "file_size", "run_after", "status_hash", "status_expires_at", "status_used_at", "created_at", "updated_at", "finished_at"},
		"privacy_subjects": {"subject_ref", "user_id", "created_at"},
	}
	for table, columns := range want {
		rows, err := db.QueryContext(context.Background(), "PRAGMA table_info("+table+")")
		if err != nil {
			t.Fatalf("inspect %s schema: %v", table, err)
		}
		got := make(map[string]bool)
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, columnType string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = rows.Close()
				t.Fatalf("scan %s schema: %v", table, err)
			}
			got[name] = true
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("close %s schema: %v", table, err)
		}
		for _, column := range columns {
			if !got[column] {
				t.Errorf("%s is missing canonical privacy column %q", table, column)
			}
		}
	}
}

func TestSQLitePrivacyRequestsEnforceCanonicalConstraints(t *testing.T) {
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := (&SQLiteDriver{}).Migrate(context.Background(), db); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	insert := `INSERT INTO privacy_requests (id, kind, subject_ref, status, active_key, run_after, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	if _, err := db.ExecContext(context.Background(), insert, "request-a", "export", "subject-a", "queued", "subject-a:export", 1, 1, 1); err != nil {
		t.Fatalf("insert valid privacy request: %v", err)
	}
	if _, err := db.ExecContext(context.Background(), insert, "request-b", "export", "subject-a", "queued", "subject-a:export", 1, 1, 1); err == nil {
		t.Fatal("duplicate active request key was accepted")
	}
	if _, err := db.ExecContext(context.Background(), insert, "request-c", "deletion", "subject-b", "queued", "subject-b:delete", 1, 1, 1); err == nil {
		t.Fatal("noncanonical privacy request kind was accepted")
	}
	if _, err := db.ExecContext(context.Background(), insert, "request-d", "delete", "subject-c", "unknown", "subject-c:delete", 1, 1, 1); err == nil {
		t.Fatal("noncanonical privacy request status was accepted")
	}
}

func TestSQLiteMigrationAddsBuildMetadataToExistingDatabase(t *testing.T) {
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec("CREATE TABLE builds (id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, build_number INTEGER NOT NULL, status TEXT)"); err != nil {
		t.Fatalf("create legacy builds table: %v", err)
	}
	if err := (&SQLiteDriver{}).Migrate(context.Background(), db); err != nil {
		t.Fatalf("Migrate() legacy database error = %v", err)
	}
	if err := (&SQLiteDriver{}).Migrate(context.Background(), db); err != nil {
		t.Fatalf("second Migrate() legacy database error = %v", err)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('builds') WHERE name IN (?, ?, ?, ?, ?, ?)", "commit_message", "commit_author", "branch", "repository_url", "container_image", "failure_reason").Scan(&count); err != nil {
		t.Fatalf("count migrated build columns: %v", err)
	}
	if count != 6 {
		t.Fatalf("migrated metadata column count = %d, want 6", count)
	}
}

func TestSQLiteMigrationAddsUserVerificationColumnRepeatably(t *testing.T) {
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	driver := &SQLiteDriver{}
	ctx := context.Background()
	if err := driver.Migrate(ctx, db); err != nil {
		t.Fatalf("initial Migrate() error = %v", err)
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE users DROP COLUMN verified`); err != nil {
		t.Fatalf("remove verification column to model an existing database: %v", err)
	}
	for range 2 {
		if err := driver.Migrate(ctx, db); err != nil {
			t.Fatalf("Migrate() error while restoring verification column: %v", err)
		}
	}
	var columns int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = 'verified'`).Scan(&columns); err != nil {
		t.Fatalf("count migrated verification columns: %v", err)
	}
	if columns != 1 {
		t.Fatalf("verified column count = %d, want 1", columns)
	}
}

func TestSQLiteMigrationAddsResearcherLanguageWithEnglishDefault(t *testing.T) {
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE security_reports (tracking_id TEXT PRIMARY KEY)`); err != nil {
		t.Fatalf("create legacy security reports table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO security_reports (tracking_id) VALUES ('sec_legacy')`); err != nil {
		t.Fatalf("insert legacy security report: %v", err)
	}
	for range 2 {
		if err := ensureSQLiteResearcherLanguage(context.Background(), db); err != nil {
			t.Fatalf("ensure researcher language column: %v", err)
		}
	}
	var language string
	if err := db.QueryRow(`SELECT researcher_language FROM security_reports WHERE tracking_id = 'sec_legacy'`).Scan(&language); err != nil {
		t.Fatalf("read migrated researcher language: %v", err)
	}
	if language != "en" {
		t.Fatalf("legacy researcher language = %q, want en", language)
	}
}

func TestSQLiteMigrationAddsAuditCategoryAndSeverity(t *testing.T) {
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE audit_log (
		id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		user_id INTEGER NOT NULL, username TEXT NOT NULL, action TEXT NOT NULL,
		resource TEXT NOT NULL, resource_id INTEGER, details TEXT, ip_address TEXT,
		user_agent TEXT, success INTEGER DEFAULT 1, error TEXT
	)`); err != nil {
		t.Fatalf("create legacy audit table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO audit_log (user_id, username, action, resource, success)
		VALUES (1, 'operator', 'user.login', 'user', 0)`); err != nil {
		t.Fatalf("insert legacy audit event: %v", err)
	}
	if err := (&SQLiteDriver{}).Migrate(context.Background(), db); err != nil {
		t.Fatalf("Migrate() legacy database error = %v", err)
	}
	var category, severity string
	if err := db.QueryRow("SELECT category, severity FROM audit_log WHERE id = 1").Scan(&category, &severity); err != nil {
		t.Fatalf("query migrated audit event: %v", err)
	}
	if category != "authentication" || severity != "warn" {
		t.Fatalf("migrated category/severity = %q/%q, want authentication/warn", category, severity)
	}
}

func TestSQLiteMigrationMovesLegacyAdminOutOfUsersTable(t *testing.T) {
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE users (
		id INTEGER PRIMARY KEY, username TEXT, email TEXT, password_hash TEXT,
		is_admin INTEGER, created_at TEXT
	)`); err != nil {
		t.Fatalf("create legacy users table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (id, username, email, password_hash, is_admin, created_at)
		VALUES (1, 'legacy-admin', 'legacy@example.test', 'legacy-hash', 1, '2024-01-01 00:00:00')`); err != nil {
		t.Fatalf("insert legacy administrator: %v", err)
	}
	if err := (&SQLiteDriver{}).Migrate(context.Background(), db); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	var username, password, role string
	if err := db.QueryRow(`SELECT username, password, role FROM admins WHERE id = 1`).Scan(&username, &password, &role); err != nil {
		t.Fatalf("query migrated administrator: %v", err)
	}
	if username != "legacy-admin" || password != "legacy-hash" || role != "admin" {
		t.Fatalf("migrated administrator = (%q, %q, %q)", username, password, role)
	}
	var isAdmin int
	if err := db.QueryRow(`SELECT is_admin FROM users WHERE id = 1`).Scan(&isAdmin); err != nil {
		t.Fatalf("query legacy user role: %v", err)
	}
	if isAdmin != 0 {
		t.Fatalf("legacy users.is_admin = %d, want 0", isAdmin)
	}
	var accountStatus string
	var deletedAt, purgeAfter sql.NullInt64
	if err := db.QueryRow(`SELECT account_status, deleted_at, purge_after FROM users WHERE id = 1`).Scan(&accountStatus, &deletedAt, &purgeAfter); err != nil {
		t.Fatalf("query migrated user moderation columns: %v", err)
	}
	if accountStatus != "active" || deletedAt.Valid || purgeAfter.Valid {
		t.Fatalf("migrated user moderation state = (%q, %v, %v), want active with no deletion timestamps", accountStatus, deletedAt, purgeAfter)
	}
}
