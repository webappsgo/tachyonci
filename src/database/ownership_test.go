package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestSQLiteAttachedUsersDatabaseKeepsUnqualifiedQueriesUsable(t *testing.T) {
	ctx := context.Background()
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("connect SQLite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(ctx, `ATTACH DATABASE ':memory:' AS users`); err != nil {
		t.Fatalf("attach users database: %v", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE users.users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)`); err != nil {
		t.Fatalf("create users table: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO users.users (id, username) VALUES (1, 'owner')`); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	var username string
	if err := db.QueryRowContext(ctx, `SELECT username FROM users WHERE id = 1`).Scan(&username); err != nil || username != "owner" {
		t.Fatalf("unqualified user query = %q, error = %v", username, err)
	}
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(users)`)
	if err != nil {
		t.Fatalf("inspect attached users table: %v", err)
	}
	defer func() { _ = rows.Close() }()
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatalf("scan attached users table: %v", err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read attached users table: %v", err)
	}
	if !columns["id"] || !columns["username"] {
		t.Fatalf("attached users columns = %v", columns)
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE users ADD COLUMN email TEXT`); err != nil {
		t.Fatalf("alter attached users table: %v", err)
	}
}

func TestSQLiteFeatureDataTablesAreCreatedInAttachedUsersDatabase(t *testing.T) {
	ctx := context.Background()
	serverPath := filepath.Join(t.TempDir(), ServerDatabase)
	db, err := (&SQLiteDriver{}).Connect(serverPath)
	if err != nil {
		t.Fatalf("connect SQLite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := AttachSQLiteUsersDatabase(ctx, db, serverPath); err != nil {
		t.Fatalf("attach users database: %v", err)
	}
	if err := (&SQLiteDriver{}).Migrate(ctx, db); err != nil {
		t.Fatalf("migrate split SQLite databases: %v", err)
	}
	for _, table := range []string{"reauth_proofs", "privacy_requests", "privacy_subjects"} {
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users.sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&count); err != nil {
			t.Fatalf("query users table %q: %v", table, err)
		}
		if count != 1 {
			t.Errorf("users table %q count = %d, want 1", table, count)
		}
	}
	for _, table := range []string{"user_data_requests", "user_data_status_capabilities"} {
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users.sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&count); err != nil {
			t.Fatalf("query legacy users table %q: %v", table, err)
		}
		if count != 0 {
			t.Errorf("legacy users table %q count = %d, want 0 for a fresh database", table, count)
		}
	}
}

func TestSQLiteLegacyPrivacyTablesAndRowsSurviveRepeatedMigration(t *testing.T) {
	ctx := context.Background()
	serverPath := filepath.Join(t.TempDir(), ServerDatabase)
	db, err := (&SQLiteDriver{}).Connect(serverPath)
	if err != nil {
		t.Fatalf("connect SQLite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := AttachSQLiteUsersDatabase(ctx, db, serverPath); err != nil {
		t.Fatalf("attach users database: %v", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE users.user_data_requests (legacy_key TEXT PRIMARY KEY, user_id INTEGER, payload BLOB NOT NULL)`); err != nil {
		t.Fatalf("create pre-existing legacy request table: %v", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE users.user_data_status_capabilities (legacy_key TEXT PRIMARY KEY, request_id TEXT, payload BLOB NOT NULL)`); err != nil {
		t.Fatalf("create pre-existing legacy capability table: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO users.user_data_requests (legacy_key, payload) VALUES ('request-1', X'010203')`); err != nil {
		t.Fatalf("insert pre-existing legacy request: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO users.user_data_status_capabilities (legacy_key, payload) VALUES ('capability-1', X'040506')`); err != nil {
		t.Fatalf("insert pre-existing legacy capability: %v", err)
	}

	for run := 1; run <= 2; run++ {
		if err := (&SQLiteDriver{}).Migrate(ctx, db); err != nil {
			t.Fatalf("migration %d: %v", run, err)
		}
		for _, fixture := range []struct {
			table string
			key   string
			bytes []byte
		}{
			{"user_data_requests", "request-1", []byte{1, 2, 3}},
			{"user_data_status_capabilities", "capability-1", []byte{4, 5, 6}},
		} {
			var got []byte
			query := `SELECT payload FROM users.` + `"` + fixture.table + `" WHERE legacy_key = ?`
			if err := db.QueryRowContext(ctx, query, fixture.key).Scan(&got); err != nil {
				t.Fatalf("migration %d read %s: %v", run, fixture.table, err)
			}
			if string(got) != string(fixture.bytes) {
				t.Errorf("migration %d %s payload = %v, want %v", run, fixture.table, got, fixture.bytes)
			}
		}
	}
}

func TestResolveTableNameUsesCanonicalOwnershipPrefixes(t *testing.T) {
	testCases := []struct {
		dialect string
		table   string
		want    string
	}{
		{"sqlite", "users", "users"},
		{"libsql", "users", "usr_users"},
		{"libsql", "audit_log", "srv_audit_log"},
		{"turso", "projects", "usr_projects"},
		{"turso", "config", "srv_config"},
		{"postgres", "users", "usr_users"},
		{"postgres", "server_roles", "usr_server_roles"},
		{"postgres", "invites", "usr_invites"},
		{"postgresql", "audit_log", "srv_audit_log"},
		{"mysql", "password_resets", "usr_password_resets"},
		{"mysql", "reauth_proofs", "usr_reauth_proofs"},
		{"mysql", "custom_domains", "usr_custom_domains"},
		{"mysql", "app_secrets", "srv_app_secrets"},
		{"postgres", "secrets", "srv_secrets"},
		{"mysql", "secrets", "srv_secrets"},
		{"mssql", "secrets", "dbo.srv_secrets"},
		{"mariadb", "scheduler_history", "srv_scheduler_history"},
		{"mssql", "admins", "dbo.usr_admins"},
		{"sqlserver", "rate_limits", "dbo.srv_rate_limits"},
	}
	for _, test := range testCases {
		t.Run(test.dialect+"/"+test.table, func(t *testing.T) {
			got, err := ResolveTableName(test.dialect, test.table)
			if err != nil {
				t.Fatalf("ResolveTableName() error = %v", err)
			}
			if got != test.want {
				t.Fatalf("ResolveTableName() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestResolveTableNameRejectsRemoteOnlyTablesForSingleInstanceDatabases(t *testing.T) {
	for _, dialect := range []string{"sqlite", "libsql", "turso"} {
		for _, table := range []string{"cluster_state", "cluster_join_tokens", "nodes", "secrets"} {
			if got, err := ResolveTableName(dialect, table); err == nil || got != "" {
				t.Errorf("ResolveTableName(%q, %s) = %q, %v; want unavailable", dialect, table, got, err)
			}
		}
	}
}

func TestResolveTableNameRejectsUnknownAndLegacyNames(t *testing.T) {
	for _, table := range []string{"unknown_table", "usr_users", "usr_totp_secrets", "user_data_requests", "user_data_status_capabilities", "users; DROP TABLE users"} {
		if got, err := ResolveTableName("postgres", table); err == nil || got != "" {
			t.Errorf("ResolveTableName(%q) = %q, %v; want an error", table, got, err)
		}
	}
	if got, err := ResolveTableName("oracle", "users"); err == nil || got != "" {
		t.Errorf("ResolveTableName() = %q, %v; want unsupported dialect error", got, err)
	}
}

func TestResolveTableNameCoversRegisteredUserTables(t *testing.T) {
	for _, registration := range OwnershipRegistry() {
		if registration.Database != UsersDatabase || registration.Legacy {
			continue
		}
		got, err := ResolveTableName("postgres", registration.Table)
		if err != nil {
			t.Errorf("ResolveTableName(%q): %v", registration.Table, err)
			continue
		}
		if want := "usr_" + registration.Table; got != want {
			t.Errorf("ResolveTableName(%q) = %q, want %q", registration.Table, got, want)
		}
	}
}

func TestResolveTableNameCoversRegisteredServerTables(t *testing.T) {
	for _, registration := range OwnershipRegistry() {
		if registration.Database != ServerDatabase || registration.Legacy {
			continue
		}
		got, err := ResolveTableName("postgres", registration.Table)
		if err != nil {
			t.Errorf("ResolveTableName(%q): %v", registration.Table, err)
			continue
		}
		if want := "srv_" + registration.Table; got != want {
			t.Errorf("ResolveTableName(%q) = %q, want %q", registration.Table, got, want)
		}
	}
}

func TestSQLiteOwnershipRegistryCoversEverySubjectTable(t *testing.T) {
	ctx := context.Background()
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("connect SQLite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := (&SQLiteDriver{}).Migrate(ctx, db); err != nil {
		t.Fatalf("migrate SQLite: %v", err)
	}
	if err := ValidateSQLiteOwnershipRegistry(ctx, db); err != nil {
		t.Fatalf("validate ownership registry: %v", err)
	}

	for _, table := range OwnershipRegistry() {
		if table.Database != UsersDatabase && table.Database != ServerDatabase {
			t.Errorf("table %q has invalid database owner %q", table.Table, table.Database)
		}
		if table.OwnerColumn == "" || table.CleanupAction == "" {
			t.Errorf("table %q is missing subject owner or cleanup action: %+v", table.Table, table)
		}
		if (table.ReferenceColumn == "") != (table.TargetKind == "") || (table.ReferenceColumn == "") != (table.ReferenceAction == "") {
			t.Errorf("table %q has incomplete cleanup reference metadata: %+v", table.Table, table)
		}
	}
	if registration := ownershipRegistrations["privacy_requests"]; registration.ReferenceColumn != "file_path" || registration.TargetKind != "file" || registration.ReferenceAction != "delete-export-file" {
		t.Errorf("privacy request cleanup reference = (%q, %q, %q), want file_path/file/delete-export-file", registration.ReferenceColumn, registration.TargetKind, registration.ReferenceAction)
	}
	if registration, ok := OwnershipRegistrationFor("privacy_requests"); !ok || registration.ReferenceAction != "delete-export-file" {
		t.Errorf("privacy request registration lookup = (%+v, %t), want registered delete-export-file action", registration, ok)
	}
	if registration := ownershipRegistrations["user_avatar_settings"]; registration.ReferenceColumn != "avatar_url" || registration.TargetKind != "file" || registration.ReferenceAction != "delete-avatar-files" {
		t.Errorf("user avatar cleanup reference = (%q, %q, %q), want avatar_url/file/delete-avatar-files", registration.ReferenceColumn, registration.TargetKind, registration.ReferenceAction)
	}
	if registration := ownershipRegistrations["artifacts"]; registration.ReferenceColumn != "storage_path" || registration.TargetKind != "provider" || registration.ReferenceAction != "delete-artifact-object" {
		t.Errorf("artifact cleanup reference = (%q, %q, %q), want storage_path/provider/delete-artifact-object", registration.ReferenceColumn, registration.TargetKind, registration.ReferenceAction)
	}
	if registration := ownershipRegistrations["audit_log"]; registration.Database != ServerDatabase || registration.ReferenceColumn != "user_id" || registration.TargetKind != "database" || registration.ReferenceAction != "delete-audit-mirror-rows" {
		t.Errorf("audit_log cleanup reference = (%q, %q, %q, %q), want server.db/user_id/database/delete-audit-mirror-rows", registration.Database, registration.ReferenceColumn, registration.TargetKind, registration.ReferenceAction)
	}
}

func TestSQLiteOwnershipRegistryRejectsUnregisteredSubjectTable(t *testing.T) {
	ctx := context.Background()
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("connect SQLite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := (&SQLiteDriver{}).Migrate(ctx, db); err != nil {
		t.Fatalf("migrate SQLite: %v", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE unregistered_subject_data (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL)`); err != nil {
		t.Fatalf("create unregistered subject table: %v", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE unregistered_subject_fk (account_id INTEGER REFERENCES users(id))`); err != nil {
		t.Fatalf("create unregistered foreign-key table: %v", err)
	}
	if err := ValidateSQLiteOwnershipRegistry(ctx, db); err == nil || !strings.Contains(err.Error(), `unregistered_subject_data`) {
		t.Fatalf("ownership validation error = %v, want unregistered table name", err)
	}
	if _, err := db.ExecContext(ctx, `DROP TABLE unregistered_subject_data`); err != nil {
		t.Fatalf("remove unregistered owner-column table: %v", err)
	}
	if err := ValidateSQLiteOwnershipRegistry(ctx, db); err == nil || !strings.Contains(err.Error(), `unregistered_subject_fk`) {
		t.Fatalf("ownership validation error = %v, want unregistered foreign-key table name", err)
	}
}
