package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func openSplitMigrationTestDatabase(t *testing.T) *sql.DB {
	t.Helper()
	ctx := context.Background()
	serverPath := filepath.Join(t.TempDir(), ServerDatabase)
	db, err := (&SQLiteDriver{}).Connect(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if err := AttachSQLiteUsersDatabase(ctx, db, serverPath); err != nil {
		t.Fatal(err)
	}
	if err := (&SQLiteDriver{}).Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "PRAGMA foreign_keys = OFF"); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestSQLiteUserLoginStateColumnsMigrateInAttachedUsersDatabase(t *testing.T) {
	ctx := context.Background()
	serverPath := filepath.Join(t.TempDir(), ServerDatabase)
	db, err := (&SQLiteDriver{}).Connect(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if err := AttachSQLiteUsersDatabase(ctx, db, serverPath); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE users.users (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if err := ensureUserModerationColumns(ctx, db); err != nil {
		t.Fatalf("ensure user login state columns: %v", err)
	}
	columns := make(map[string]bool)
	rows, err := db.QueryContext(ctx, "PRAGMA users.table_info(users)")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		t.Fatal(err)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"last_login", "failed_attempts", "locked_until"} {
		if !columns[name] {
			t.Errorf("users.%s was not added", name)
		}
	}
	if exists, err := sqliteObjectExists(ctx, db, "main", "table", "users"); err != nil || exists {
		t.Fatalf("migration created a server.db users table = %t, error = %v", exists, err)
	}
}

func TestLegacySQLiteUserTableMovesOnlyAfterVerifiedCopy(t *testing.T) {
	ctx := context.Background()
	db := openSplitMigrationTestDatabase(t)
	if _, err := db.ExecContext(ctx, `CREATE TABLE "projects" (
		id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, name TEXT NOT NULL,
		repository_url TEXT NOT NULL, branch TEXT DEFAULT 'main', pipeline_config TEXT,
		auto_detect INTEGER DEFAULT 1, storage_connection_id TEXT NOT NULL DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP, UNIQUE(user_id, name))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE INDEX legacy_projects_name_idx ON projects(name)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO main.projects (id, user_id, name, repository_url) VALUES (7, 2, 'legacy', 'https://example.test/legacy.git')`); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacySQLiteUsersTable(ctx, db, "projects"); err != nil {
		t.Fatalf("migrateLegacySQLiteUsersTable() error = %v", err)
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users.projects WHERE id = 7 AND name = 'legacy'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("copied user project count = %d, error = %v", count, err)
	}
	exists, err := sqliteObjectExists(ctx, db, "main", "table", "projects")
	if err != nil || exists {
		t.Fatalf("legacy project table remains = %t, error = %v", exists, err)
	}
	exists, err = sqliteObjectExists(ctx, db, "users", "index", "legacy_projects_name_idx")
	if err != nil || !exists {
		t.Fatalf("copied index exists = %t, error = %v", exists, err)
	}
	attached, err := SQLiteUsersDatabaseAttached(ctx, db)
	if err != nil || !attached {
		t.Fatalf("SQLiteUsersDatabaseAttached() = %t, %v", attached, err)
	}
}

func TestLegacySQLiteUserTableRetainsSourceWhenRowsDiffer(t *testing.T) {
	ctx := context.Background()
	db := openSplitMigrationTestDatabase(t)
	if _, err := db.ExecContext(ctx, `CREATE TABLE projects (
		id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL,
		repository_url TEXT NOT NULL, branch TEXT DEFAULT 'main', pipeline_config TEXT,
		auto_detect INTEGER DEFAULT 1, storage_connection_id TEXT NOT NULL DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP, UNIQUE(user_id, name))`); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO main.projects (id, user_id, name, repository_url) VALUES (3, 1, 'legacy', 'https://example.test/old.git')`,
		`INSERT INTO users.projects (id, user_id, name, repository_url) VALUES (3, 1, 'changed', 'https://example.test/new.git')`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrateLegacySQLiteUsersTable(ctx, db, "projects"); err == nil {
		t.Fatal("migrateLegacySQLiteUsersTable() did not detect differing rows")
	}
	exists, err := sqliteObjectExists(ctx, db, "main", "table", "projects")
	if err != nil || !exists {
		t.Fatalf("unverified legacy project table exists = %t, error = %v", exists, err)
	}
}

func TestSQLiteSplitHelpersQuoteIdentifiersAndRejectUnknownSchemas(t *testing.T) {
	ctx := context.Background()
	db := openSplitMigrationTestDatabase(t)
	if got := quoteSQLiteIdentifiers([]string{"simple", `quoted"name`}); got != `"simple", "quoted""name"` {
		t.Fatalf("quoteSQLiteIdentifiers() = %q", got)
	}
	for _, schema := range []string{"temp", "attached"} {
		if _, err := sqliteObjectExists(ctx, db, schema, "table", "projects"); err == nil {
			t.Errorf("sqliteObjectExists() accepted schema %q", schema)
		}
		if _, err := sqliteTableColumns(ctx, db, schema, "projects"); err == nil {
			t.Errorf("sqliteTableColumns() accepted schema %q", schema)
		}
		if err := checkSQLiteForeignKeys(ctx, db, schema); err == nil {
			t.Errorf("checkSQLiteForeignKeys() accepted schema %q", schema)
		}
	}
	if _, err := sqliteRowsDiffer(ctx, db, "temp", "main", "projects", []string{"id"}); err == nil {
		t.Fatal("sqliteRowsDiffer() accepted an unknown schema")
	}
	if err := migrateLegacySQLiteUsersTable(ctx, db, "missing_table"); err != nil {
		t.Fatalf("migrateLegacySQLiteUsersTable() for absent table = %v", err)
	}
}

func TestQualifySQLiteCreateTablePreservesIdentifierSyntax(t *testing.T) {
	for _, statement := range []string{
		`CREATE TABLE "projects" (id INTEGER PRIMARY KEY)`,
		"CREATE TABLE `projects` (id INTEGER PRIMARY KEY)",
		`CREATE TABLE [projects] (id INTEGER PRIMARY KEY)`,
		`CREATE TABLE projects (id INTEGER PRIMARY KEY)`,
		`CREATE TABLE IF NOT EXISTS "projects" (id INTEGER PRIMARY KEY)`,
	} {
		got, ok := qualifySQLiteCreateTable(statement, "projects")
		if !ok || !strings.HasPrefix(got, `CREATE TABLE`) || !strings.Contains(got, `users."projects"`) {
			t.Errorf("qualifySQLiteCreateTable(%q) = %q, %t", statement, got, ok)
		}
	}
}
