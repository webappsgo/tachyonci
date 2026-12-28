package database

import (
	"strings"
	"testing"
)

func TestBindSQLPlaceholders(t *testing.T) {
	tests := []struct {
		name         string
		databaseType string
		query        string
		want         string
	}{
		{
			name:         "postgres",
			databaseType: "postgres",
			query:        "SELECT * FROM users WHERE id = ? AND email = ?",
			want:         "SELECT * FROM usr_users WHERE id = $1 AND email = $2",
		},
		{
			name:         "mssql alias",
			databaseType: "mssql",
			query:        "SELECT * FROM dbo.usr_users WHERE id = ? AND email = ?",
			want:         "SELECT * FROM dbo.usr_users WHERE id = @p1 AND email = @p2",
		},
		{
			name:         "sqlserver driver name",
			databaseType: "SQLSERVER",
			query:        "SELECT * FROM dbo.usr_users WHERE id = ?",
			want:         "SELECT * FROM dbo.usr_users WHERE id = @p1",
		},
		{
			name:         "quoted values and identifiers",
			databaseType: "mssql",
			query:        "SELECT '?' AS [question?], \"quoted?\" FROM users WHERE id = ?",
			want:         "SELECT '?' AS [question?], \"quoted?\" FROM dbo.usr_users WHERE id = @p1",
		},
		{
			name:         "escaped quotes",
			databaseType: "postgres",
			query:        "SELECT 'it''s ?' AS value, \"escaped\"\"?\" FROM users WHERE id = ?",
			want:         "SELECT 'it''s ?' AS value, \"escaped\"\"?\" FROM usr_users WHERE id = $1",
		},
		{
			name:         "postgres dollar quoted string",
			databaseType: "postgresql",
			query:        "SELECT $body$? and $tag$ text$body$, ?",
			want:         "SELECT $body$? and $tag$ text$body$, $1",
		},
		{
			name:         "comments",
			databaseType: "mssql",
			query:        "SELECT ? -- ? ignored\nFROM users /* ? ignored */ WHERE id = ?",
			want:         "SELECT @p1 -- ? ignored\nFROM dbo.usr_users /* ? ignored */ WHERE id = @p2",
		},
		{
			name:         "sqlite",
			databaseType: "sqlite",
			query:        "SELECT * FROM users WHERE id = ?",
			want:         "SELECT * FROM users WHERE id = ?",
		},
		{
			name:         "libsql",
			databaseType: "libsql",
			query:        "SELECT * FROM usr_users WHERE id = ?",
			want:         "SELECT * FROM usr_users WHERE id = ?",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := BindSQLPlaceholders(test.databaseType, test.query); got != test.want {
				t.Fatalf("BindSQLPlaceholders(%q, %q) = %q, want %q", test.databaseType, test.query, got, test.want)
			}
		})
	}
}

func TestRemoteSchemaStatementBindsPostgresMetadataPlaceholders(t *testing.T) {
	statement, err := resolveRemoteSchemaStatement(
		"postgres",
		"SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND tablename = ? AND indexname = ?",
		[]any{"usr_users", "idx_users_source_external"},
	)
	if err != nil {
		t.Fatalf("resolveRemoteSchemaStatement() error = %v", err)
	}
	want := "SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND tablename = $1 AND indexname = $2"
	if statement != want {
		t.Fatalf("resolved PostgreSQL schema statement = %q, want %q", statement, want)
	}
}

func TestResolveSQLTableNamesUsesOwnershipAndPreservesSQLText(t *testing.T) {
	tests := []struct {
		name    string
		dialect string
		query   string
		want    string
	}{
		{
			name:    "remote tables in query and join",
			dialect: "postgres",
			query:   "SELECT u.id FROM users u JOIN projects p ON p.user_id = u.id WHERE u.name = 'users' -- users\n",
			want:    "SELECT u.id FROM usr_users u JOIN usr_projects p ON p.user_id = u.id WHERE u.name = 'users' -- users\n",
		},
		{
			name:    "remote comma list and statement clauses",
			dialect: "mysql",
			query:   "DELETE FROM users, projects WHERE users.id = projects.user_id",
			want:    "DELETE FROM usr_users, usr_projects WHERE users.id = projects.user_id",
		},
		{
			name:    "DDL references",
			dialect: "postgres",
			query:   "CREATE TABLE IF NOT EXISTS users (project_id INTEGER REFERENCES projects(id)); ALTER TABLE users ADD COLUMN enabled BOOLEAN",
			want:    "CREATE TABLE IF NOT EXISTS usr_users (project_id INTEGER REFERENCES usr_projects(id)); ALTER TABLE usr_users ADD COLUMN enabled BOOLEAN",
		},
		{
			name:    "remote index target",
			dialect: "postgres",
			query:   "CREATE INDEX IF NOT EXISTS idx_invites_expiration ON invites(expires_at)",
			want:    "CREATE INDEX IF NOT EXISTS idx_invites_expiration ON usr_invites(expires_at)",
		},
		{
			name:    "mssql index target",
			dialect: "mssql",
			query:   "CREATE INDEX idx_invites ON invites(expires_at)",
			want:    "CREATE INDEX idx_invites ON dbo.usr_invites(expires_at)",
		},
		{
			name:    "mssql schema qualification",
			dialect: "mssql",
			query:   "SELECT * FROM dbo.users JOIN admins ON admins.id = users.id",
			want:    "SELECT * FROM dbo.usr_users JOIN dbo.usr_admins ON admins.id = users.id",
		},
		{
			name:    "already canonical and sqlite names",
			dialect: "postgres",
			query:   "SELECT * FROM dbo.usr_users JOIN srv_config ON 1 = 1",
			want:    "SELECT * FROM dbo.usr_users JOIN srv_config ON 1 = 1",
		},
		{
			name:    "sqlite keeps logical names",
			dialect: "sqlite",
			query:   "SELECT * FROM users JOIN projects ON projects.user_id = users.id",
			want:    "SELECT * FROM users JOIN projects ON projects.user_id = users.id",
		},
		{
			name:    "remote libsql prefixes tables and preserves question marks",
			dialect: "libsql",
			query:   "SELECT * FROM users JOIN config ON config.id = users.id WHERE users.id = ?",
			want:    "SELECT * FROM usr_users JOIN srv_config ON config.id = users.id WHERE users.id = ?",
		},
		{
			name:    "remote turso prefixes tables and preserves question marks",
			dialect: "turso",
			query:   "SELECT * FROM users JOIN config ON config.id = users.id WHERE users.id = ?",
			want:    "SELECT * FROM usr_users JOIN srv_config ON config.id = users.id WHERE users.id = ?",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ResolveSQLTableNames(test.dialect, test.query)
			if err != nil {
				t.Fatalf("ResolveSQLTableNames() error = %v", err)
			}
			if got != test.want {
				t.Fatalf("ResolveSQLTableNames() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestResolveSQLTableNamesRejectsUnavailableLocalClusterState(t *testing.T) {
	if got, err := ResolveSQLTableNames("sqlite", "SELECT value FROM cluster_state"); err == nil || got != "" {
		t.Fatalf("ResolveSQLTableNames() = %q, %v; want local cluster-state rejection", got, err)
	}
}

func TestDatabaseForSQLQueryUsesCreateIndexTableOwnership(t *testing.T) {
	owner, ok := databaseForSQLQuery("CREATE INDEX idx_user_email ON users(email)")
	if !ok || owner != UsersDatabase {
		t.Fatalf("databaseForSQLQuery() = (%q, %t), want (%q, true)", owner, ok, UsersDatabase)
	}
}

func TestResolveRemoteTableReferencesPreservesRegisteredColumnNames(t *testing.T) {
	query := `CREATE TABLE notification_configs (config JSONB NOT NULL, notification_logs TEXT, project_id INTEGER REFERENCES projects(id))`
	want := `CREATE TABLE usr_notification_configs (config JSONB NOT NULL, notification_logs TEXT, project_id INTEGER REFERENCES usr_projects(id))`
	got, err := resolveRemoteTableReferences("postgres", query)
	if err != nil {
		t.Fatalf("resolveRemoteTableReferences() error = %v", err)
	}
	if got != want {
		t.Fatalf("resolveRemoteTableReferences() = %q, want %q", got, want)
	}
}

func TestInviteSchemaMigrationsUseTheUsersStore(t *testing.T) {
	statement := `CREATE TABLE IF NOT EXISTS invites (id BIGINT AUTO_INCREMENT PRIMARY KEY, created_by BIGINT NOT NULL DEFAULT 0)`
	for _, dialect := range []string{"postgres", "mysql"} {
		got, err := resolveRemoteTableReferences(dialect, statement)
		if err != nil {
			t.Fatalf("resolve %s invite migration: %v", dialect, err)
		}
		if !strings.Contains(got, "usr_invites") {
			t.Errorf("%s invite migration = %q, want usr_invites", dialect, got)
		}
	}
	got, err := routeSQLiteMigration(`CREATE TABLE IF NOT EXISTS invites (id INTEGER PRIMARY KEY)`)
	if err != nil {
		t.Fatalf("route SQLite invite migration: %v", err)
	}
	if !strings.Contains(got, `users."invites"`) {
		t.Errorf("SQLite invite migration = %q, want attached users schema", got)
	}
	mssql, err := buildMSSQLSchema([]string{statement})
	if err != nil {
		t.Fatalf("build SQL Server invite migration: %v", err)
	}
	if !strings.Contains(strings.Join(mssql, "\n"), "dbo.usr_invites") {
		t.Errorf("SQL Server invite migration = %q, want dbo.usr_invites", strings.Join(mssql, "\n"))
	}
}
