package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"testing"

	mysql "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	mssql "github.com/microsoft/go-mssqldb"
)

type serializationRetryState struct {
	beginCount     int
	commitCount    int
	callbackCount  int
	serializableTx bool
	firstCommitErr error
}

type serializationRetryConnector struct{ state *serializationRetryState }

func (c serializationRetryConnector) Connect(context.Context) (driver.Conn, error) {
	return serializationRetryConnection(c), nil
}

func (serializationRetryConnector) Driver() driver.Driver {
	return serializationRetryDriver{}
}

type serializationRetryDriver struct{}

func (serializationRetryDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("serialization retry connector must be used")
}

type serializationRetryConnection struct{ state *serializationRetryState }

func (serializationRetryConnection) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("statement preparation is not used")
}

func (serializationRetryConnection) Close() error { return nil }

func (serializationRetryConnection) Begin() (driver.Tx, error) {
	return nil, errors.New("context-aware transactions are required")
}

func (c serializationRetryConnection) BeginTx(_ context.Context, options driver.TxOptions) (driver.Tx, error) {
	c.state.beginCount++
	c.state.serializableTx = c.state.serializableTx && options.Isolation == driver.IsolationLevel(sql.LevelSerializable)
	if c.state.beginCount == 1 {
		c.state.serializableTx = options.Isolation == driver.IsolationLevel(sql.LevelSerializable)
	}
	return serializationRetryTransaction(c), nil
}

type serializationRetryTransaction struct{ state *serializationRetryState }

func (t serializationRetryTransaction) Commit() error {
	t.state.commitCount++
	if t.state.commitCount == 1 {
		if t.state.firstCommitErr != nil {
			return fmt.Errorf("wrapped initial commit failure: %w", t.state.firstCommitErr)
		}
		return fmt.Errorf("wrapped deadlock: %w", &pgconn.PgError{Code: "40001"})
	}
	return nil
}

func (serializationRetryTransaction) Rollback() error { return nil }

func TestIsSerializationErrorUsesTypedDriverCodes(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "postgres serialization", err: &pgconn.PgError{Code: "40001"}, want: true},
		{name: "mysql deadlock", err: &mysql.MySQLError{Number: 1213}, want: true},
		{name: "SQL Server deadlock", err: mssql.Error{Number: 1205}, want: true},
		{name: "SQL Server deadlock pointer", err: &mssql.Error{Number: 1205}, want: true},
		{name: "SQLite busy", err: errors.New("database is locked (SQLITE_BUSY)"), want: true},
		{name: "unrelated error code", err: mssql.Error{Number: 1206}, want: false},
		{name: "text is not a driver code", err: errors.New("SQLSTATE 40001"), want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isSerializationError(test.err); got != test.want {
				t.Fatalf("isSerializationError(%T) = %t, want %t", test.err, got, test.want)
			}
		})
	}
}

func TestWithSerializableRetryRetriesSQLiteBusy(t *testing.T) {
	state := &serializationRetryState{firstCommitErr: errors.New("database is locked (SQLITE_BUSY)")}
	db := sql.OpenDB(serializationRetryConnector{state: state})
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	err := WithSerializableRetry(context.Background(), db, 3, func(*sql.Tx) error {
		state.callbackCount++
		return nil
	})
	if err != nil {
		t.Fatalf("WithSerializableRetry() error = %v", err)
	}
	if state.beginCount != 2 || state.commitCount != 2 || state.callbackCount != 2 {
		t.Fatalf("attempt counts = begin %d, commit %d, callback %d; want 2 each", state.beginCount, state.commitCount, state.callbackCount)
	}
}

func TestWithSerializableRetryRetriesCommitDeadlock(t *testing.T) {
	state := &serializationRetryState{}
	db := sql.OpenDB(serializationRetryConnector{state: state})
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	err := WithSerializableRetry(context.Background(), db, 3, func(*sql.Tx) error {
		state.callbackCount++
		return nil
	})
	if err != nil {
		t.Fatalf("WithSerializableRetry() error = %v", err)
	}
	if state.beginCount != 2 || state.commitCount != 2 || state.callbackCount != 2 {
		t.Fatalf("attempt counts = begin %d, commit %d, callback %d; want 2 each", state.beginCount, state.commitCount, state.callbackCount)
	}
	if !state.serializableTx {
		t.Fatal("transaction did not request serializable isolation")
	}
}
