package database

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

type mysqlSchemaExecStub struct {
	statement  string
	statements []string
	err        error
}

func (s *mysqlSchemaExecStub) ExecContext(_ context.Context, statement string, _ ...any) (sql.Result, error) {
	s.statement = statement
	s.statements = append(s.statements, statement)
	return nil, s.err
}

func (*mysqlSchemaExecStub) QueryContext(context.Context, string, ...any) (*sql.Rows, error) {
	return nil, errors.New("unexpected schema query")
}

func (*mysqlSchemaExecStub) QueryRowContext(context.Context, string, ...any) *sql.Row {
	return nil
}

func (*mysqlSchemaExecStub) BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error) {
	return nil, errors.New("unexpected schema transaction")
}

func TestMySQLDuplicateColumnMigrationErrorIsIgnoredByCode(t *testing.T) {
	duplicate := &mysql.MySQLError{Number: 1060, Message: "duplicate column name"}
	db := &mysqlSchemaExecStub{err: duplicate}
	result, err := execRemoteSchema(context.Background(), db, "mysql", "ALTER TABLE users ADD COLUMN display_name VARCHAR(100)")
	if err != nil {
		t.Fatalf("duplicate-column migration error = %v, want nil", err)
	}
	if result == nil {
		t.Fatal("duplicate-column migration returned a nil result")
	}
	if db.statement != "ALTER TABLE usr_users ADD COLUMN display_name VARCHAR(100)" {
		t.Errorf("resolved migration = %q", db.statement)
	}
}

func TestMySQLMigrationDoesNotIgnoreOtherOrNonColumnErrors(t *testing.T) {
	for _, statement := range []string{
		"ALTER TABLE users ADD COLUMN display_name VARCHAR(100)",
		"CREATE TABLE users (id BIGINT)",
	} {
		db := &mysqlSchemaExecStub{err: &mysql.MySQLError{Number: 1062, Message: "duplicate entry"}}
		if _, err := execRemoteSchema(context.Background(), db, "mysql", statement); err == nil {
			t.Errorf("execRemoteSchema(%q) ignored non-1060 error", statement)
		}
	}
	db := &mysqlSchemaExecStub{err: &mysql.MySQLError{Number: 1060, Message: "duplicate column name"}}
	if _, err := execRemoteSchema(context.Background(), db, "mysql", "CREATE TABLE users (id BIGINT)"); err == nil {
		t.Error("CREATE TABLE error 1060 was ignored")
	}
}

func TestMySQLRemoteNodeColumnMigrationsUseTypedDuplicateHandling(t *testing.T) {
	db := &mysqlSchemaExecStub{err: &mysql.MySQLError{Number: 1060, Message: "duplicate column name"}}
	if err := ensureRemoteNodeColumns(context.Background(), db, "mysql"); err != nil {
		t.Fatalf("ensureRemoteNodeColumns() error = %v", err)
	}
	if err := ensureRemoteJoinTokenColumns(context.Background(), db, "mysql"); err != nil {
		t.Fatalf("ensureRemoteJoinTokenColumns() error = %v", err)
	}
	foundUptime := false
	foundNode := false
	foundToken := false
	for _, statement := range db.statements {
		if strings.Contains(statement, "IF NOT EXISTS") {
			t.Errorf("MySQL migration uses unsupported guarded-column syntax: %q", statement)
		}
		if strings.Contains(statement, "ALTER TABLE srv_nodes ") {
			foundNode = true
			if strings.Contains(statement, " uptime_seconds ") {
				foundUptime = true
			}
		}
		if strings.Contains(statement, "ALTER TABLE srv_cluster_join_tokens ") {
			foundToken = true
		}
	}
	if !foundNode || !foundUptime || !foundToken {
		t.Fatalf("remote migration statements missing node, uptime, or token column: %q", db.statements)
	}
}
