package database

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/tachyonci/src/paths"
)

func TestSQLiteRoleReferenceRebuildPreservesRowsIndexesTriggersAndForeignKeys(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	t.Setenv("BACKUP_DIR", filepath.Join(root, "backups"))
	serverPath := filepath.Join(root, "server.db")
	db, err := (&SQLiteDriver{}).Connect(serverPath)
	if err != nil {
		t.Fatalf("connect SQLite: %v", err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close SQLite database: %v", err)
		}
	}()
	if err := AttachSQLiteUsersDatabase(ctx, db, serverPath); err != nil {
		t.Fatalf("attach users database: %v", err)
	}
	statements := []string{
		`CREATE TABLE users.server_roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, permissions_json TEXT NOT NULL, builtin INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
		`INSERT INTO users.server_roles (id, name, permissions_json, builtin, created_at, updated_at) VALUES (1, 'user', '["read"]', 1, 0, 0)`,
		`CREATE TABLE users.users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, role TEXT NOT NULL, role_id INTEGER REFERENCES server_roles(id))`,
		`INSERT INTO users.users (id, username, role, role_id) VALUES (7, 'legacy-user', 'user', 1)`,
		`CREATE UNIQUE INDEX users.idx_users_role_rebuild_username ON users(username)`,
		`CREATE TRIGGER users.users_role_rebuild_trigger AFTER UPDATE OF role_id ON users BEGIN SELECT 1; END`,
	}
	for _, statement := range statements {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatalf("execute migration fixture %q: %v", statement, err)
		}
	}
	if err := rebuildSQLiteRoleReference(ctx, db); err != nil {
		t.Fatalf("rebuild users.role_id: %v", err)
	}
	var username, role string
	var roleID int64
	if err := db.QueryRowContext(ctx, `SELECT username, role, role_id FROM users.users WHERE id = 7`).Scan(&username, &role, &roleID); err != nil {
		t.Fatalf("read migrated user: %v", err)
	}
	if username != "legacy-user" || role != "user" || roleID != 1 {
		t.Fatalf("migrated user = (%q, %q, %d)", username, role, roleID)
	}
	var notNull int
	rows, err := db.QueryContext(ctx, `PRAGMA users.table_info(users)`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var cid, columnNotNull, primary int
		var name, kind string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &kind, &columnNotNull, &defaultValue, &primary); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		if name == "role_id" {
			notNull = columnNotNull
		}
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if notNull != 1 {
		t.Fatalf("users.role_id NOT NULL = %d, want 1", notNull)
	}
	for _, object := range []struct{ kind, name string }{
		{"index", "idx_users_role_rebuild_username"},
		{"trigger", "users_role_rebuild_trigger"},
	} {
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users.sqlite_master WHERE type = ? AND name = ?`, object.kind, object.name).Scan(&count); err != nil || count != 1 {
			t.Errorf("preserved %s %q count = %d, error=%v", object.kind, object.name, count, err)
		}
	}
	if err := checkSQLiteForeignKeys(ctx, db, "users"); err != nil {
		t.Fatalf("foreign-key check after rebuild: %v", err)
	}
	backupDir := filepath.Join(paths.BackupDir(), "premigration")
	entries, err := os.ReadDir(backupDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("pre-migration snapshots = %d, error=%v", len(entries), err)
	}
	info, err := entries[0].Info()
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot permissions = %v, error=%v; want 0600", info, err)
	}
	snapshot, err := sql.Open("sqlite", filepath.Join(backupDir, entries[0].Name()))
	if err != nil {
		t.Fatalf("open snapshot: %v", err)
	}
	defer func() {
		if err := snapshot.Close(); err != nil {
			t.Errorf("close pre-migration snapshot: %v", err)
		}
	}()
	var snapshotUsers int
	if err := snapshot.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&snapshotUsers); err != nil || snapshotUsers != 1 {
		t.Fatalf("snapshot users = %d, error=%v; want 1", snapshotUsers, err)
	}
}

func TestSQLiteRoleCatalogueUsesAutoincrementingIDs(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	serverPath := filepath.Join(root, "server.db")
	db, err := (&SQLiteDriver{}).Connect(serverPath)
	if err != nil {
		t.Fatalf("connect SQLite: %v", err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close SQLite database: %v", err)
		}
	}()
	if err := AttachSQLiteUsersDatabase(ctx, db, serverPath); err != nil {
		t.Fatalf("attach users database: %v", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE users.users (id INTEGER PRIMARY KEY, role TEXT NOT NULL)`); err != nil {
		t.Fatalf("create users table: %v", err)
	}
	if err := ensureRoleCatalogueSchema(ctx, db, "sqlite"); err != nil {
		t.Fatalf("install role catalogue: %v", err)
	}
	for _, role := range []string{"custom-first", "custom-second"} {
		if _, err := db.ExecContext(ctx, `INSERT INTO users.server_roles (name, permissions_json) VALUES (?, '[]')`, role); err != nil {
			t.Fatalf("insert %s role: %v", role, err)
		}
	}
	var firstID, secondID int64
	if err := db.QueryRowContext(ctx, `SELECT id FROM users.server_roles WHERE name = 'custom-first'`).Scan(&firstID); err != nil {
		t.Fatalf("read first role ID: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT id FROM users.server_roles WHERE name = 'custom-second'`).Scan(&secondID); err != nil {
		t.Fatalf("read second role ID: %v", err)
	}
	if firstID <= 0 || secondID <= firstID {
		t.Fatalf("role IDs = (%d, %d), want positive and increasing IDs", firstID, secondID)
	}
}

func TestReplaceRoleAutoIDRemovesSQLiteAutoincrementSyntax(t *testing.T) {
	statement := `CREATE TABLE usr_server_roles (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)`
	for _, sqlType := range []string{"SERIAL", "INT AUTO_INCREMENT", "INT IDENTITY(1,1)"} {
		got := replaceRoleAutoID(statement, sqlType)
		want := `CREATE TABLE usr_server_roles (id ` + sqlType + ` PRIMARY KEY, name TEXT NOT NULL)`
		if got != want {
			t.Errorf("replaceRoleAutoID(..., %q) = %q, want %q", sqlType, got, want)
		}
	}
}
