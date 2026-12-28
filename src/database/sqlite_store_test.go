package database

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestSQLiteStoreConcurrentReadersAndWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db with spaces", "server.db")
	store, err := OpenSQLiteStore(path, 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`CREATE TABLE entries (id INTEGER PRIMARY KEY, value INTEGER NOT NULL)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var failures atomic.Int64
	var workers sync.WaitGroup
	for i := 0; i < 20; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for ctx.Err() == nil {
				err := store.Write(ctx, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx, `INSERT INTO entries(value) VALUES (1)`)
					return err
				})
				if err != nil && ctx.Err() == nil {
					failures.Add(1)
				}
			}
		}()
	}
	for i := 0; i < 20; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for ctx.Err() == nil {
				err := store.Read(ctx, func(q ReadQuerier) error {
					var count int
					return q.QueryRow(`SELECT COUNT(*) FROM entries`).Scan(&count)
				})
				if err != nil && ctx.Err() == nil {
					failures.Add(1)
				}
			}
		}()
	}
	workers.Wait()
	if got := failures.Load(); got != 0 {
		t.Fatalf("concurrent database operations failed %d times", got)
	}
}

func TestSQLiteStoreRollsBackFailedCallbacksAndCommits(t *testing.T) {
	store, err := OpenSQLiteStore(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`CREATE TABLE parent (id INTEGER PRIMARY KEY)`)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`CREATE TABLE child (parent_id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	callbackErr := errors.New("callback failed")
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO parent(id) VALUES (1)`)
		if err != nil {
			return err
		}
		return callbackErr
	}); !errors.Is(err, callbackErr) {
		t.Fatalf("callback error = %v, want %v", err, callbackErr)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO child(parent_id) VALUES (9)`)
		return err
	}); err == nil {
		t.Fatal("deferred foreign key violation committed successfully")
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO parent(id) VALUES (2)`)
		return err
	}); err != nil {
		t.Fatalf("write after failed callback and commit: %v", err)
	}
}

func TestSQLiteDatabaseDoesNotStoreClusterState(t *testing.T) {
	serverPath := filepath.Join(t.TempDir(), "server.db")
	db, err := New(context.Background(), config.DatabaseConfig{
		Type: "sqlite", DSN: serverPath, MaxConns: 4, MaxIdleConn: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if !db.SQLiteStoresAvailable() {
		t.Fatal("file-backed SQLite database did not open independent server and users stores")
	}
	ctx := context.Background()
	if err := db.SetClusterStateForNode(ctx, "cluster.test", "node-a", "ready"); err == nil {
		t.Fatal("SQLite cluster-state write unexpectedly succeeded")
	}
	if value, found, err := db.GetClusterStateForNode(ctx, "cluster.test", "node-a"); err == nil || found || value != "" {
		t.Fatalf("SQLite cluster-state read = %q, %v, %v; want unavailable", value, found, err)
	}
	snapshotPath := filepath.Join(t.TempDir(), "server-snapshot.db")
	if err := db.SnapshotSQLite(ctx, ServerDatabase, snapshotPath); err != nil {
		t.Fatalf("snapshot server database through its store: %v", err)
	}
	snapshot, err := sql.Open("sqlite", snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	var tableCount int
	if err := snapshot.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='srv_cluster_state'`).Scan(&tableCount); err != nil || tableCount != 0 {
		_ = snapshot.Close()
		t.Fatalf("snapshotted cluster-state table count = %d, error = %v; want 0", tableCount, err)
	}
	if err := snapshot.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteClusterStateForNode(ctx, "cluster.test", "node-a"); err == nil {
		t.Fatal("SQLite cluster-state delete unexpectedly succeeded")
	}
}

func TestSQLiteDatabaseWriteForTableUsesAssignedStore(t *testing.T) {
	db, err := New(context.Background(), config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 4, MaxIdleConn: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	if err := db.WriteForTable(ctx, "users", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO users (username, email, password_hash, api_token_hash, is_admin, created_at, role, role_id) VALUES (?, ?, ?, ?, ?, ?, ?, 3)`, "split-user", "split@example.test", "hash", "token-hash", false, time.Now().UTC().Unix(), "user")
		return err
	}); err != nil {
		t.Fatalf("write user-owned row through assigned store: %v", err)
	}
	var userID int
	if err := db.QueryRow(ctx, `SELECT id FROM users WHERE username = ?`, "split-user").Scan(&userID); err != nil {
		t.Fatalf("read user-owned row from users store: %v", err)
	}
	if userID <= 0 {
		t.Fatalf("created user ID = %d, want positive ID", userID)
	}
	if err := db.WriteForTable(ctx, "app_secrets", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?)`, "store_probe", "value", 1, time.Now().UTC().Format(time.RFC3339Nano))
		return err
	}); err != nil {
		t.Fatalf("write server-owned row through assigned store: %v", err)
	}
	if err := db.WriteForTable(ctx, "unregistered_table", func(*sql.Tx) error { return nil }); err == nil {
		t.Fatal("write accepted an unregistered table")
	}
}

func TestSQLiteDatabaseWriteImportBatchForTableBoundsAndRoutes(t *testing.T) {
	db, err := New(context.Background(), config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 4, MaxIdleConn: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	oversizedCallbackRan := false
	if err := db.WriteImportBatchForTable(ctx, "users", 501, func(tx *sql.Tx) error {
		oversizedCallbackRan = true
		return nil
	}); err == nil {
		t.Fatal("oversized import batch was accepted")
	}
	if oversizedCallbackRan {
		t.Fatal("oversized import callback ran")
	}
	if err := db.WriteImportBatchForTable(ctx, "app_secrets", 0, nil); err != nil {
		t.Fatalf("empty import batch = %v; want no-op", err)
	}
	if err := db.WriteImportBatchForTable(ctx, "app_secrets", 1, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?)`, "batch_probe", "value", 1, time.Now().UTC().Format(time.RFC3339Nano))
		return err
	}); err != nil {
		t.Fatalf("server-owned import batch: %v", err)
	}
	if err := db.WriteImportBatchForTable(ctx, "users", 1, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO users (username, email, password_hash, role_id) VALUES (?, ?, ?, 3)`, "batch-user", "batch-user@example.test", "hash")
		return err
	}); err != nil {
		t.Fatalf("user-owned import batch: %v", err)
	}
	var count int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name = ?`, "batch_probe").Scan(&count); err != nil || count != 1 {
		t.Fatalf("server import count = %d, error = %v; want one row", count, err)
	}
	if err := db.ReadSQLiteFile(ctx, UsersDatabase, func(q ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM users WHERE username = ?`, "batch-user").Scan(&count)
	}); err != nil || count != 1 {
		t.Fatalf("users import count = %d, error = %v; want one row", count, err)
	}
}

func TestSQLiteDatabaseReadSQLiteFileKeepsHandlesPrivate(t *testing.T) {
	db, err := New(context.Background(), config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 4, MaxIdleConn: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, name := range []string{ServerDatabase, UsersDatabase} {
		if err := db.ReadSQLiteFile(context.Background(), name, func(q ReadQuerier) error {
			var count int
			return q.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'`).Scan(&count)
		}); err != nil {
			t.Errorf("read %s: %v", name, err)
		}
	}
	if err := db.ReadSQLiteFile(context.Background(), "other.db", func(ReadQuerier) error { return nil }); err == nil {
		t.Fatal("read accepted an unknown SQLite database name")
	}
}

func TestSQLiteDatabasePingChecksUsersStoreIndependently(t *testing.T) {
	db, err := New(context.Background(), config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Ping(context.Background()); err != nil {
		t.Fatalf("healthy database stores failed Ping: %v", err)
	}
	if err := db.usersStore.r.Close(); err != nil {
		t.Fatalf("close only the users read pool: %v", err)
	}
	if err := db.Ping(context.Background()); err == nil || !strings.Contains(err.Error(), "users.db store") {
		t.Fatalf("Ping after users read-pool failure = %v; want users.db store failure", err)
	}
}
