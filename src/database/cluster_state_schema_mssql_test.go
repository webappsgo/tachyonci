package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestMSSQLClusterStateMigrationKeepsFreshPrimaryKeyColumnsUntouched(t *testing.T) {
	var statements []string
	db := sql.OpenDB(mssqlSchemaConnector{statements: &statements})
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)

	if err := migrateClusterStateSchema(context.Background(), db, "mssql"); err != nil {
		t.Fatalf("migrate fresh MSSQL cluster state schema: %v", err)
	}
	for _, statement := range statements {
		if strings.Contains(statement, "ALTER COLUMN [key]") || strings.Contains(statement, "ALTER COLUMN node_id") {
			t.Errorf("fresh primary key column was altered: %s", statement)
		}
		if strings.Contains(statement, "DROP CONSTRAINT") || strings.Contains(statement, "ADD CONSTRAINT PK_srv_cluster_state") {
			t.Errorf("canonical fresh primary key was replaced: %s", statement)
		}
	}
}

type mssqlSchemaConnector struct {
	statements *[]string
}

func (c mssqlSchemaConnector) Connect(context.Context) (driver.Conn, error) {
	return &mssqlSchemaConn{statements: c.statements}, nil
}

func (c mssqlSchemaConnector) Driver() driver.Driver {
	return mssqlSchemaDriver{}
}

type mssqlSchemaDriver struct{}

func (mssqlSchemaDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("connector must open MSSQL schema test connections")
}

type mssqlSchemaConn struct {
	statements *[]string
}

func (c *mssqlSchemaConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statements are not used by MSSQL schema migration")
}

func (*mssqlSchemaConn) Close() error { return nil }

func (*mssqlSchemaConn) Begin() (driver.Tx, error) {
	return mssqlSchemaTx{}, nil
}

type mssqlSchemaTx struct{}

func (mssqlSchemaTx) Commit() error   { return nil }
func (mssqlSchemaTx) Rollback() error { return nil }

func (c *mssqlSchemaConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	*c.statements = append(*c.statements, query)
	return driver.RowsAffected(1), nil
}

func (*mssqlSchemaConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	switch {
	case strings.Contains(query, "SELECT DATA_TYPE, IS_NULLABLE"):
		return &mssqlSchemaRows{
			columns: []string{"DATA_TYPE", "IS_NULLABLE"},
			values:  [][]driver.Value{{"bigint", "NO"}},
		}, nil
	case strings.Contains(query, "sys.default_constraints"):
		return &mssqlSchemaRows{
			columns: []string{"name", "definition"},
			values:  [][]driver.Value{{"DF_srv_cluster_state_updated_at", "(datediff_big(second, '1970-01-01', sysutcdatetime()))"}},
		}, nil
	case strings.Contains(query, "INFORMATION_SCHEMA.COLUMNS"):
		return &mssqlSchemaRows{
			columns: []string{"COLUMN_NAME"},
			values:  [][]driver.Value{{"key"}, {"node_id"}, {"value"}, {"updated_at"}},
		}, nil
	case strings.Contains(query, "sys.key_constraints"):
		return &mssqlSchemaRows{
			columns: []string{"column_name", "constraint_name"},
			values:  [][]driver.Value{{"key", "PK_srv_cluster_state"}, {"node_id", "PK_srv_cluster_state"}},
		}, nil
	default:
		return nil, errors.New("unexpected MSSQL schema query")
	}
}

type mssqlSchemaRows struct {
	columns []string
	values  [][]driver.Value
	index   int
}

func (r *mssqlSchemaRows) Columns() []string { return r.columns }

func (*mssqlSchemaRows) Close() error { return nil }

func (r *mssqlSchemaRows) Next(destination []driver.Value) error {
	if r.index == len(r.values) {
		return io.EOF
	}
	copy(destination, r.values[r.index])
	r.index++
	return nil
}

var _ driver.Connector = mssqlSchemaConnector{}
var _ driver.ExecerContext = (*mssqlSchemaConn)(nil)
var _ driver.QueryerContext = (*mssqlSchemaConn)(nil)
