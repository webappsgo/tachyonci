package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
)

type mssqlPlaceholderExecTestConn struct{ query string }

func (c *mssqlPlaceholderExecTestConn) Prepare(string) (driver.Stmt, error) { return nil, nil }
func (*mssqlPlaceholderExecTestConn) Close() error                          { return nil }
func (*mssqlPlaceholderExecTestConn) Begin() (driver.Tx, error)             { return nil, nil }
func (c *mssqlPlaceholderExecTestConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.query = query
	return driver.RowsAffected(1), nil
}

func TestBuildMSSQLSchemaRendersGuardedTablesAndIndexes(t *testing.T) {
	statements, err := buildMSSQLSchema([]string{
		"CREATE TABLE IF NOT EXISTS users (id BIGINT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(32) NOT NULL, KEY idx_users_name (name)) ENGINE=InnoDB",
		"CREATE TABLE IF NOT EXISTS secrets (`key` VARCHAR(255) PRIMARY KEY, value_enc MEDIUMTEXT NOT NULL) ENGINE=InnoDB",
		"CREATE TABLE IF NOT EXISTS tokens (token_hash TEXT NOT NULL, INDEX idx_tokens_hash(token_hash(64))) ENGINE=InnoDB",
	})
	if err != nil {
		t.Fatalf("buildMSSQLSchema() error = %v", err)
	}
	joined := strings.Join(statements, "\n")
	for _, expected := range []string{
		"IF OBJECT_ID(N'dbo.usr_users', N'U') IS NULL CREATE TABLE dbo.usr_users",
		"[id] BIGINT IDENTITY(1,1) PRIMARY KEY",
		"[name] NVARCHAR(255) NOT NULL",
		"IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'idx_users_name'",
		"CREATE INDEX [idx_users_name] ON dbo.usr_users ([name])",
		"[key] NVARCHAR(255) PRIMARY KEY",
		"[token_hash] NVARCHAR(255) NOT NULL",
		"CREATE INDEX [idx_tokens_hash] ON dbo.usr_tokens ([token_hash])",
	} {
		if !strings.Contains(joined, expected) {
			t.Errorf("buildMSSQLSchema() output missing %q:\n%s", expected, joined)
		}
	}
}

func TestBuildMSSQLFullSchemaBoundsIndexedTokenHash(t *testing.T) {
	statements, err := buildMSSQLSchema(mysqlMigrationStatements())
	if err != nil {
		t.Fatalf("buildMSSQLSchema() error = %v", err)
	}
	for _, statement := range statements {
		if strings.Contains(statement, "CREATE TABLE dbo.usr_tokens") && !strings.Contains(statement, "[token_hash] NVARCHAR(255) NOT NULL") {
			t.Fatalf("SQL Server token hash column is not indexable: %s", statement)
		}
	}
}

func TestConvertMSSQLAddColumnIsGuarded(t *testing.T) {
	statement, err := convertMSSQLAddColumn("ALTER TABLE users ADD COLUMN IF NOT EXISTS display_name VARCHAR(100) NULL")
	if err != nil {
		t.Fatalf("convertMSSQLAddColumn() error = %v", err)
	}
	want := "IF COL_LENGTH(N'dbo.usr_users', N'display_name') IS NULL ALTER TABLE dbo.usr_users ADD [display_name] NVARCHAR(MAX) NULL"
	if statement != want {
		t.Errorf("convertMSSQLAddColumn() = %q, want %q", statement, want)
	}
}

func TestConvertMSSQLLegacyAdminInsert(t *testing.T) {
	statement := `INSERT IGNORE INTO admins (username, password, email, role, enabled, created_at, updated_at, source)
		SELECT username, password_hash, email, 'admin', TRUE, UNIX_TIMESTAMP(created_at), UNIX_TIMESTAMP(created_at), 'local'
		FROM users WHERE is_admin = TRUE ORDER BY id`
	converted, err := convertMSSQLStatement(statement)
	if err != nil {
		t.Fatalf("convertMSSQLStatement() error = %v", err)
	}
	for _, expected := range []string{
		"INSERT INTO dbo.usr_admins",
		"FROM dbo.usr_users AS source",
		"DATEDIFF_BIG(SECOND, '1970-01-01', source.[created_at])",
		"WHERE source.[is_admin] = 1",
		"NOT EXISTS (SELECT 1 FROM dbo.usr_admins AS existing WHERE existing.[username] = source.[username])",
	} {
		if !strings.Contains(converted, expected) {
			t.Errorf("converted migration is missing %q:\n%s", expected, converted)
		}
	}
	if strings.Contains(strings.ToUpper(converted), "INSERT IGNORE") || strings.Contains(converted, "UNIX_TIMESTAMP") {
		t.Errorf("converted migration still contains MySQL-only syntax:\n%s", converted)
	}
}

func TestConvertMSSQLUnixTimestampColumn(t *testing.T) {
	got := convertMSSQLTypes("DATED = UNIX_TIMESTAMP(source.created_at)", false)
	want := "DATED = DATEDIFF_BIG(SECOND, '1970-01-01', source.created_at)"
	if got != want {
		t.Errorf("convertMSSQLTypes() = %q, want %q", got, want)
	}
}

func TestConvertMSSQLRemovesMySQLOnUpdateClause(t *testing.T) {
	got := convertMSSQLTypes("updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP", false)
	want := "updated_at DATETIME2 DEFAULT SYSUTCDATETIME()"
	if got != want {
		t.Errorf("convertMSSQLTypes() = %q, want %q", got, want)
	}
}

type mssqlSchemaMigrationRecorder struct{ statements []string }

func (r *mssqlSchemaMigrationRecorder) ExecContext(_ context.Context, query string, _ ...any) (sql.Result, error) {
	r.statements = append(r.statements, query)
	return driver.RowsAffected(1), nil
}

func (*mssqlSchemaMigrationRecorder) QueryContext(context.Context, string, ...any) (*sql.Rows, error) {
	return nil, errors.New("unexpected schema query")
}

func (*mssqlSchemaMigrationRecorder) QueryRowContext(context.Context, string, ...any) *sql.Row {
	return nil
}

func (*mssqlSchemaMigrationRecorder) BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error) {
	return nil, errors.New("unexpected schema transaction")
}

func TestMSSQLNodeUptimeColumnMigrationIsGuardedAndCanonical(t *testing.T) {
	recorder := &mssqlSchemaMigrationRecorder{}
	if err := ensureMSSQLPostMigrationColumns(context.Background(), recorder); err != nil {
		t.Fatalf("ensureMSSQLPostMigrationColumns() error = %v", err)
	}
	for _, statement := range recorder.statements {
		if strings.Contains(statement, "dbo.srv_nodes") && strings.Contains(statement, "N'uptime_seconds'") {
			if !strings.Contains(statement, "COL_LENGTH(N'dbo.srv_nodes', N'uptime_seconds') IS NULL") || !strings.Contains(statement, "ALTER TABLE dbo.srv_nodes ADD [uptime_seconds] BIGINT NOT NULL DEFAULT 0") {
				t.Fatalf("MSSQL node uptime migration = %q", statement)
			}
			return
		}
	}
	t.Fatal("MSSQL post-migration columns did not include nodes.uptime_seconds")
}

func TestMSSQLPlaceholderConnectionBindsDirectQueries(t *testing.T) {
	underlying := &mssqlPlaceholderExecTestConn{}
	connection := mssqlPlaceholderConn{Conn: underlying}
	_, err := connection.ExecContext(context.Background(), `UPDATE users SET email = ? WHERE id = ?`, []driver.NamedValue{
		{Ordinal: 1, Value: "user@example.test"},
		{Ordinal: 2, Value: int64(7)},
	})
	if err != nil {
		t.Fatalf("ExecContext() error = %v", err)
	}
	want := `UPDATE dbo.usr_users SET email = @p1 WHERE id = @p2`
	if underlying.query != want {
		t.Errorf("ExecContext() query = %q, want %q", underlying.query, want)
	}
}
