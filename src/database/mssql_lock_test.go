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

type mssqlLockState struct {
	lockResult       int64
	releaseResult    int64
	locked           bool
	released         bool
	callbackRan      bool
	connectionClosed bool
}

type mssqlLockConnector struct{ state *mssqlLockState }

func (c mssqlLockConnector) Connect(context.Context) (driver.Conn, error) {
	return mssqlLockConnection(c), nil
}

func (c mssqlLockConnector) Driver() driver.Driver { return mssqlLockDriver{} }

type mssqlLockDriver struct{}

func (mssqlLockDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("connector must be used")
}

type mssqlLockConnection struct{ state *mssqlLockState }

func (c mssqlLockConnection) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statements are not supported")
}

func (c mssqlLockConnection) Close() error {
	c.state.connectionClosed = true
	return nil
}

func (mssqlLockConnection) Begin() (driver.Tx, error) {
	return nil, errors.New("transactions are not supported")
}

func (c mssqlLockConnection) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	switch {
	case strings.Contains(query, "sp_getapplock"):
		if len(args) != 2 || args[0].Value != mssqlInitializationLockResource || args[1].Value != int64(60000) {
			return nil, errors.New("unexpected application lock arguments")
		}
		c.state.locked = true
		return &mssqlLockRows{value: c.state.lockResult}, nil
	case strings.Contains(query, "sp_releaseapplock"):
		if !c.state.locked || len(args) != 1 || args[0].Value != mssqlInitializationLockResource {
			return nil, errors.New("unexpected application lock release")
		}
		c.state.released = true
		return &mssqlLockRows{value: c.state.releaseResult}, nil
	default:
		return nil, errors.New("unexpected query")
	}
}

type mssqlLockRows struct {
	value int64
	done  bool
}

func (mssqlLockRows) Columns() []string { return []string{"result"} }

func (r mssqlLockRows) Close() error { return nil }

func (r *mssqlLockRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	dest[0] = r.value
	r.done = true
	return nil
}

func TestWithMSSQLInitializationLockUsesAndReleasesSessionLock(t *testing.T) {
	state := &mssqlLockState{lockResult: 0, releaseResult: 0}
	db := sql.OpenDB(mssqlLockConnector{state: state})
	defer func() { _ = db.Close() }()

	err := withMSSQLInitializationLock(context.Background(), db, func(_ context.Context, conn *sql.Conn) error {
		if !state.locked {
			t.Fatal("initialization callback ran before acquiring the lock")
		}
		state.callbackRan = true
		return nil
	})
	if err != nil {
		t.Fatalf("withMSSQLInitializationLock() error = %v", err)
	}
	if !state.callbackRan || !state.released {
		t.Fatalf("callback ran=%t, lock released=%t", state.callbackRan, state.released)
	}
}

func TestWithMSSQLInitializationLockRejectsNegativeLockResult(t *testing.T) {
	state := &mssqlLockState{lockResult: -1}
	db := sql.OpenDB(mssqlLockConnector{state: state})
	defer func() { _ = db.Close() }()

	err := withMSSQLInitializationLock(context.Background(), db, func(context.Context, *sql.Conn) error {
		state.callbackRan = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "returned -1") {
		t.Fatalf("withMSSQLInitializationLock() error = %v, want negative lock result", err)
	}
	if state.callbackRan || state.released {
		t.Fatalf("callback ran=%t, lock released=%t after failed acquisition", state.callbackRan, state.released)
	}
}

func TestWithMSSQLInitializationLockReleasesAfterInitializationFailure(t *testing.T) {
	state := &mssqlLockState{lockResult: 1, releaseResult: 0}
	db := sql.OpenDB(mssqlLockConnector{state: state})
	defer func() { _ = db.Close() }()
	initializationErr := errors.New("initialization failed")

	err := withMSSQLInitializationLock(context.Background(), db, func(context.Context, *sql.Conn) error {
		return initializationErr
	})
	if !errors.Is(err, initializationErr) {
		t.Fatalf("withMSSQLInitializationLock() error = %v, want wrapped initialization error", err)
	}
	if !state.released {
		t.Fatal("session lock was not released after initialization failed")
	}
}

func TestWithMSSQLInitializationLockDiscardsSessionWhenReleaseFails(t *testing.T) {
	state := &mssqlLockState{lockResult: 0, releaseResult: -1}
	db := sql.OpenDB(mssqlLockConnector{state: state})
	defer func() { _ = db.Close() }()

	err := withMSSQLInitializationLock(context.Background(), db, func(context.Context, *sql.Conn) error {
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "release SQL Server initialization lock") {
		t.Fatalf("withMSSQLInitializationLock() error = %v, want release failure", err)
	}
	if !state.connectionClosed {
		t.Fatal("session with a potentially held application lock was returned to the pool")
	}
}
