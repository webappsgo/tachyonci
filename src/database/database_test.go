package database

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestDatabaseSQLiteLifecycleAndQueries(t *testing.T) {
	ctx := context.Background()
	db, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if got := db.GetType(); got != "sqlite" {
		t.Fatalf("GetType() = %q, want sqlite", got)
	}
	var tableCount int
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM users.sqlite_master WHERE type = 'table' AND name = 'users'").Scan(&tableCount); err != nil || tableCount != 1 {
		t.Fatalf("startup migration users database table count = %d, error = %v", tableCount, err)
	}
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM main.sqlite_master WHERE type = 'table' AND name = 'users'").Scan(&tableCount); err != nil || tableCount != 0 {
		t.Fatalf("startup migration server database users table count = %d, error = %v", tableCount, err)
	}
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'captcha_challenges'").Scan(&tableCount); err != nil || tableCount != 1 {
		t.Fatalf("startup migration captcha_challenges table count = %d, error = %v", tableCount, err)
	}
	if err := db.Ping(ctx); err != nil {
		t.Fatalf("Ping() error = %v", err)
	}
	if stats, available := db.ConnectionStats(); !available || stats.OpenConnections == 0 {
		t.Fatalf("ConnectionStats() = (%+v, %t), want an open primary pool", stats, available)
	}
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	var foreignKeys int
	if err := db.QueryRow(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil || foreignKeys != 1 {
		t.Fatalf("SQLite foreign key enforcement = %d, error = %v", foreignKeys, err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO projects (user_id, name, repository_url) VALUES (999, 'orphan', 'https://example.test/repo.git')`); err == nil {
		t.Fatal("user database accepted a project without its owner")
	}
	if _, err := db.Exec(ctx, `INSERT INTO audit_log (user_id, username, action, resource) VALUES (999, 'deleted-subject', 'user.export', 'account')`); err != nil {
		t.Fatalf("server audit log rejected an opaque deleted-user subject: %v", err)
	}

	if _, err := db.Exec(ctx, "CREATE TABLE sample (id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
		t.Fatalf("create sample table: %v", err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO sample(value) VALUES (?)", "parameterized value"); err != nil {
		t.Fatalf("insert sample row: %v", err)
	}
	var value string
	if err := db.QueryRow(ctx, "SELECT value FROM sample WHERE id = ?", 1).Scan(&value); err != nil {
		t.Fatalf("QueryRow() scan error = %v", err)
	}
	if value != "parameterized value" {
		t.Fatalf("stored value = %q", value)
	}
	rows, err := db.Query(ctx, "SELECT value FROM sample WHERE value = ?", value)
	if err != nil {
		t.Fatalf("Query() error = %v", err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		t.Fatal("Query() returned no matching row")
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close query rows: %v", err)
	}

	tx, err := db.BeginTx(ctx, &sql.TxOptions{})
	if err != nil {
		t.Fatalf("BeginTx() error = %v", err)
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO sample(value) VALUES (?)", "rolled back"); err != nil {
		t.Fatalf("transaction insert: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback() error = %v", err)
	}
	var count int
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM sample").Scan(&count); err != nil || count != 1 {
		t.Fatalf("row count after rollback = %d, error = %v", count, err)
	}
}

func TestHasTokenPrefixReadsSQLiteUsersDatabase(t *testing.T) {
	for _, dsn := range []string{":memory:", filepath.Join(t.TempDir(), "server.db")} {
		t.Run(dsn, func(t *testing.T) {
			ctx := context.Background()
			db, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: dsn, MaxConns: 2, MaxIdleConn: 1})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			if _, err := db.Exec(ctx, `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix) VALUES ('user', 1, 'lookup-test', 'hash', 'usr_test')`); err != nil {
				t.Fatalf("insert token in users database: %v", err)
			}
			found, err := db.HasTokenPrefix(ctx, "usr_test")
			if err != nil || !found {
				t.Fatalf("HasTokenPrefix() = %v, %v; want true, nil", found, err)
			}
		})
	}
}

func TestFileBackedSQLiteRoutesQueriesToIndependentStores(t *testing.T) {
	ctx := context.Background()
	db, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open split SQLite database: %v", err)
	}
	primary := db.primary
	if err := primary.Close(); err != nil {
		t.Fatalf("close compatibility connection: %v", err)
	}
	db.primary = nil
	t.Cleanup(func() { _ = db.Close() })
	if !db.SQLiteStoresAvailable() {
		t.Fatal("split SQLite stores are unavailable")
	}
	if _, err := db.Exec(ctx, `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix) VALUES ('user', 1, 'split-route', 'hash', 'usr_route')`); err != nil {
		t.Fatalf("write users database after compatibility connection closed: %v", err)
	}
	var tokenCount int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM tokens WHERE name = ?`, "split-route").Scan(&tokenCount); err != nil || tokenCount != 1 {
		t.Fatalf("read users database after compatibility connection closed: count=%d error=%v", tokenCount, err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO audit_log (user_id, username, action, resource) VALUES (1, 'operator', 'test', 'split-route')`); err != nil {
		t.Fatalf("write server database after compatibility connection closed: %v", err)
	}
	var auditCount int
	if err := db.Read(ctx, func(q ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM tokens WHERE name = ?`, "split-route").Scan(&auditCount)
	}); err != nil || auditCount != 1 {
		t.Fatalf("route Read() to users database: count=%d error=%v", auditCount, err)
	}
}

func TestDatabaseSQLiteMovesLegacyUserTablesToUsersDatabase(t *testing.T) {
	ctx := context.Background()
	serverPath := filepath.Join(t.TempDir(), "server.db")
	legacy, err := (&SQLiteDriver{}).Connect(serverPath)
	if err != nil {
		t.Fatalf("connect legacy SQLite database: %v", err)
	}
	if err := (&SQLiteDriver{}).Migrate(ctx, legacy); err != nil {
		_ = legacy.Close()
		t.Fatalf("migrate legacy SQLite database: %v", err)
	}
	if _, err := legacy.ExecContext(ctx, `INSERT INTO users (username, email, password_hash, role_id) VALUES ('legacy-user', 'legacy@example.test', 'hash', 3)`); err != nil {
		_ = legacy.Close()
		t.Fatalf("insert legacy user: %v", err)
	}
	if _, err := legacy.ExecContext(ctx, `INSERT INTO projects (name, repository_url, user_id) VALUES ('legacy-project', 'https://example.test/repo.git', 1)`); err != nil {
		_ = legacy.Close()
		t.Fatalf("insert legacy project: %v", err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatalf("close legacy SQLite database: %v", err)
	}

	db, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: serverPath, MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open split SQLite database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var username, project string
	if err := db.QueryRow(ctx, `SELECT username FROM users WHERE id = 1`).Scan(&username); err != nil || username != "legacy-user" {
		t.Fatalf("migrated user = %q, error = %v", username, err)
	}
	if err := db.QueryRow(ctx, `SELECT name FROM projects WHERE user_id = 1`).Scan(&project); err != nil || project != "legacy-project" {
		t.Fatalf("migrated project = %q, error = %v", project, err)
	}
	var roleCount int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM server_roles WHERE id = 3 AND name = 'user'`).Scan(&roleCount); err != nil || roleCount != 1 {
		t.Fatalf("migrated built-in role count = %d, error = %v", roleCount, err)
	}
	var mainTables, userTables int
	if err := db.ReadSQLiteFile(ctx, ServerDatabase, func(q ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('users', 'projects', 'server_roles')`).Scan(&mainTables)
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.ReadSQLiteFile(ctx, UsersDatabase, func(q ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('users', 'projects', 'server_roles')`).Scan(&userTables)
	}); err != nil {
		t.Fatal(err)
	}
	if mainTables != 0 || userTables != 3 {
		t.Fatalf("legacy tables after migration: main=%d users=%d, want 0 and 3", mainTables, userTables)
	}
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("repeat split migration: %v", err)
	}
}

func TestDatabaseSQLiteMovesLegacyInvitesToUsersDatabase(t *testing.T) {
	ctx := context.Background()
	serverPath := filepath.Join(t.TempDir(), "server.db")
	legacy, err := (&SQLiteDriver{}).Connect(serverPath)
	if err != nil {
		t.Fatalf("connect legacy SQLite database: %v", err)
	}
	if _, err := legacy.ExecContext(ctx, `CREATE TABLE invites (id INTEGER PRIMARY KEY, code_hash TEXT NOT NULL, invite_type TEXT NOT NULL, role TEXT NOT NULL, username TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '', max_uses INTEGER NOT NULL DEFAULT 1, use_count INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL, created_by INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, revoked_at INTEGER)`); err != nil {
		_ = legacy.Close()
		t.Fatalf("create legacy invites table: %v", err)
	}
	if _, err := legacy.ExecContext(ctx, `INSERT INTO invites (id, code_hash, invite_type, role, username, max_uses, use_count, expires_at, created_by, created_at) VALUES (1, 'digest', 'user', 'user', 'legacy-invite', 1, 0, 2000000000, 7, 100)`); err != nil {
		_ = legacy.Close()
		t.Fatalf("insert legacy invite: %v", err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatalf("close legacy SQLite database: %v", err)
	}

	db, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: serverPath, MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open split SQLite databases: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var username string
	if err := db.QueryRow(ctx, `SELECT username FROM invites WHERE id = 1`).Scan(&username); err != nil || username != "legacy-invite" {
		t.Fatalf("migrated invite username = %q, error = %v", username, err)
	}
	var legacyCount, usersCount int
	if err := db.ReadSQLiteFile(ctx, ServerDatabase, func(q ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='invites'`).Scan(&legacyCount)
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.ReadSQLiteFile(ctx, UsersDatabase, func(q ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='invites'`).Scan(&usersCount)
	}); err != nil {
		t.Fatal(err)
	}
	if legacyCount != 0 || usersCount != 1 {
		t.Fatalf("invite table locations = main:%d users:%d, want main:0 users:1", legacyCount, usersCount)
	}
}

func TestSQLiteClusterStateIsUnavailable(t *testing.T) {
	ctx := context.Background()
	db, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, found, err := db.GetClusterState(ctx, "cluster.api_key_hash"); err == nil || found {
		t.Fatalf("SQLite cluster state = found %v, error %v; want unavailable", found, err)
	}
	if err := db.SetClusterState(ctx, "cluster.api_key_hash", "sha256-hash"); err == nil {
		t.Fatal("SQLite cluster-state write unexpectedly succeeded")
	}
	if err := db.DeleteClusterState(ctx, "cluster.api_key_hash"); err == nil {
		t.Fatal("SQLite cluster-state delete unexpectedly succeeded")
	}
}

func TestAppSecretValuesSupportReadUpsertAndDelete(t *testing.T) {
	ctx := context.Background()
	db, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if value, found, err := db.GetAppSecretValue(ctx, "dns_validated_at"); err != nil || found || value != "" {
		t.Fatalf("initial GetAppSecretValue() = (%q, %t, %v), want empty, false, nil", value, found, err)
	}
	if err := db.SetAppSecretValue(ctx, "dns_validated_at", "2026-12-03T12:00:00Z"); err != nil {
		t.Fatalf("SetAppSecretValue() error = %v", err)
	}
	if err := db.SetAppSecretValue(ctx, "dns_validated_at", "2026-12-04T12:00:00Z"); err != nil {
		t.Fatalf("SetAppSecretValue() update error = %v", err)
	}
	if value, found, err := db.GetAppSecretValue(ctx, "dns_validated_at"); err != nil || !found || value != "2026-12-04T12:00:00Z" {
		t.Fatalf("updated GetAppSecretValue() = (%q, %t, %v), want latest timestamp", value, found, err)
	}
	if err := db.DeleteAppSecretValue(ctx, "dns_validated_at"); err != nil {
		t.Fatalf("DeleteAppSecretValue() error = %v", err)
	}
	if value, found, err := db.GetAppSecretValue(ctx, "dns_validated_at"); err != nil || found || value != "" {
		t.Fatalf("deleted GetAppSecretValue() = (%q, %t, %v), want empty, false, nil", value, found, err)
	}
}

func TestSQLiteMigrationAddsProjectAndArtifactStoragePins(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE projects (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL, repository_url TEXT NOT NULL, branch TEXT, pipeline_config TEXT, auto_detect INTEGER, created_at DATETIME)`,
		`CREATE TABLE artifacts (id INTEGER PRIMARY KEY, build_id INTEGER NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL, size INTEGER NOT NULL, content_type TEXT, hash TEXT NOT NULL, storage_type TEXT NOT NULL, storage_path TEXT NOT NULL, compressed INTEGER, expires_at DATETIME, created_at DATETIME)`,
	} {
		if _, err := legacy.ExecContext(ctx, statement); err != nil {
			_ = legacy.Close()
			t.Fatalf("create legacy schema: %v", err)
		}
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: path, MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("New() legacy database error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, table := range []string{"projects", "artifacts"} {
		rows, err := db.Query(ctx, "PRAGMA table_info("+table+")")
		if err != nil {
			t.Fatalf("inspect %s columns: %v", table, err)
		}
		found := false
		stateFound := table != "artifacts"
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, columnType string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = rows.Close()
				t.Fatalf("scan %s columns: %v", table, err)
			}
			found = found || name == "storage_connection_id"
			stateFound = stateFound || name == "storage_state"
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("close %s columns: %v", table, err)
		}
		if !found {
			t.Errorf("legacy %s table is missing storage_connection_id", table)
		}
		if !stateFound {
			t.Errorf("legacy %s table is missing storage_state", table)
		}
	}
}

func TestDatabaseRejectsUnsupportedAndUnavailableConnections(t *testing.T) {
	ctx := context.Background()
	if _, err := New(ctx, config.DatabaseConfig{Type: "unknown"}); err == nil || !strings.Contains(err.Error(), "unsupported database type") {
		t.Fatalf("New(unknown) error = %v", err)
	}
	db := &Database{}
	if _, err := db.Query(ctx, "SELECT 1"); err == nil || !strings.Contains(err.Error(), "all database connections failed") {
		t.Fatalf("Query() without connections error = %v", err)
	}
	if db.QueryRow(ctx, "SELECT 1") != nil {
		t.Fatal("QueryRow() should return nil without a configured connection")
	}
	if _, err := db.Exec(ctx, "SELECT 1"); err == nil || !strings.Contains(err.Error(), "no primary") {
		t.Fatalf("Exec() without primary error = %v", err)
	}
	if _, err := db.BeginTx(ctx, nil); err == nil || !strings.Contains(err.Error(), "no primary") {
		t.Fatalf("BeginTx() without primary error = %v", err)
	}
	if err := db.Ping(ctx); err == nil || !strings.Contains(err.Error(), "no database connection") {
		t.Fatalf("Ping() without primary error = %v", err)
	}
	if err := db.Migrate(ctx); err == nil || !strings.Contains(err.Error(), "unsupported database type") {
		t.Fatalf("Migrate() without supported type error = %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close() on empty database error = %v", err)
	}
}

func TestWithPrimarySessionReleasesReservedConnection(t *testing.T) {
	ctx := context.Background()
	db, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.WithPrimarySession(ctx, func(sessionCtx context.Context, conn *sql.Conn) error {
		var value int
		if err := conn.QueryRowContext(sessionCtx, "SELECT 42").Scan(&value); err != nil {
			return err
		}
		if value != 42 {
			return errors.New("session query did not return 42")
		}
		return nil
	}); err != nil {
		t.Fatalf("WithPrimarySession() error = %v", err)
	}
	if stats, ok := db.ConnectionStats(); !ok || stats.InUse != 0 {
		t.Fatalf("connection stats after session = (%+v, %t), want no connection in use", stats, ok)
	}
}

func TestDatabaseMigrationTimeoutIsFiveMinutes(t *testing.T) {
	ctx, cancel := withDatabaseMigrationTimeout(context.Background())
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("migration context has no deadline")
	}
	remaining := time.Until(deadline)
	if remaining <= 4*time.Minute+59*time.Second || remaining > 5*time.Minute {
		t.Fatalf("migration timeout remaining = %s, want approximately 5 minutes", remaining)
	}
}

func TestDatabaseMigrationTimeoutPreservesShorterParentDeadline(t *testing.T) {
	parent, cancelParent := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelParent()
	ctx, cancel := withDatabaseMigrationTimeout(parent)
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("migration context has no deadline")
	}
	parentDeadline, _ := parent.Deadline()
	if !deadline.Equal(parentDeadline) {
		t.Fatalf("migration deadline = %s, want parent deadline %s", deadline, parentDeadline)
	}
}

func TestReadQueriesFallBackToReplicasAndCache(t *testing.T) {
	primary := openDatabaseTestConnection(t)
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	replica := openDatabaseTestConnection(t)
	cache := openDatabaseTestConnection(t)
	d := &Database{primary: primary, replicas: []*sql.DB{replica}, cache: cache}
	rows, err := d.Query(context.Background(), "SELECT 1")
	if err != nil {
		t.Fatalf("Query() did not fall back to replica: %v", err)
	}
	if !rows.Next() {
		t.Fatal("replica query returned no rows")
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}

	cacheOnly := &Database{cache: cache}
	var value int
	if err := cacheOnly.QueryRow(context.Background(), "SELECT 2").Scan(&value); err != nil || value != 2 {
		t.Fatalf("QueryRow() cache fallback = (%d, %v), want (2, nil)", value, err)
	}
	if _, err := cacheOnly.Query(context.Background(), "SELECT 3"); err != nil {
		t.Fatalf("Query() cache fallback: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close() = %v", err)
	}
}

func TestSuccessfulWritesReplicateToReplicaAndCache(t *testing.T) {
	primary := openDatabaseTestConnection(t)
	replica := openDatabaseTestConnection(t)
	cache := openDatabaseTestConnection(t)
	for _, connection := range []*sql.DB{primary, replica, cache} {
		if _, err := connection.Exec("CREATE TABLE replicated (value INTEGER NOT NULL)"); err != nil {
			t.Fatal(err)
		}
	}
	d := &Database{primary: primary, replicas: []*sql.DB{replica}, cache: cache}
	if _, err := d.Exec(context.Background(), "INSERT INTO replicated(value) VALUES (?)", 7); err != nil {
		t.Fatalf("Exec() = %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		var replicaValue, cacheValue int
		replicaErr := replica.QueryRow("SELECT value FROM replicated").Scan(&replicaValue)
		cacheErr := cache.QueryRow("SELECT value FROM replicated").Scan(&cacheValue)
		if replicaErr == nil && cacheErr == nil && replicaValue == 7 && cacheValue == 7 {
			if err := d.Close(); err != nil {
				t.Fatalf("Close() = %v", err)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("successful write was not replicated to all configured connections")
}

func openDatabaseTestConnection(t *testing.T) *sql.DB {
	t.Helper()
	connection, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	connection.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = connection.Close() })
	return connection
}

func TestMSSQLConnectorRegistersPureGoDriver(t *testing.T) {
	connection, err := (MSSQLConnector{}).Connect("sqlserver://localhost:1433?database=tachyonci_test&encrypt=disable")
	if err != nil {
		t.Fatalf("Connect() = %v", err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	if connection == nil {
		t.Fatal("Connect() returned a nil database connection")
	}
}

func TestDatabaseDoesNotExposeRawConnection(t *testing.T) {
	if _, exists := reflect.TypeOf((*Database)(nil)).MethodByName("DB"); exists {
		t.Fatal("Database exposes its raw connection handle")
	}
}
