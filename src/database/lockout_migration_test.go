package database

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

func TestAccountLockoutMigrationPreservesLegacyUserAndAdminStateIdempotently(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, statement := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until INTEGER)`,
		`CREATE TABLE admins (id INTEGER PRIMARY KEY, failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until INTEGER)`,
		`INSERT INTO users (id, failed_attempts, locked_until) VALUES (7, 1, 0), (8, 2, 0)`,
		`INSERT INTO admins (id, failed_attempts, locked_until) VALUES (9, 3, 0)`,
		`CREATE TABLE user_login_failures (user_id INTEGER NOT NULL, failed_at INTEGER NOT NULL)`,
		`INSERT INTO user_login_failures (user_id, failed_at) VALUES (7, 1700000000), (7, 1700000000)`,
		`CREATE TABLE user_account_locks (user_id INTEGER PRIMARY KEY, locked_until INTEGER NOT NULL)`,
		`INSERT INTO user_account_locks (user_id, locked_until) VALUES (7, 0), (8, 1900000000)`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatalf("seed legacy lockout schema with %q: %v", statement, err)
		}
	}
	if err := migrateAccountLockoutSchema(ctx, db, "sqlite"); err != nil {
		t.Fatalf("migrate legacy account lockout state: %v", err)
	}
	if err := migrateAccountLockoutSchema(ctx, db, "sqlite"); err != nil {
		t.Fatalf("repeat account lockout migration: %v", err)
	}
	var userFailures, adminFailures, userPermanentLocks int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM login_failures WHERE account_kind = 'user' AND account_id = 7`).Scan(&userFailures); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM login_failures WHERE account_kind = 'admin' AND account_id = 9`).Scan(&adminFailures); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_locks WHERE account_kind = 'user' AND account_id = 7`).Scan(&userPermanentLocks); err != nil {
		t.Fatal(err)
	}
	if userFailures != 2 || adminFailures != 3 || userPermanentLocks != 1 {
		t.Fatalf("migrated history = (user failures=%d, admin failures=%d, user permanent locks=%d), want (2, 3, 1)", userFailures, adminFailures, userPermanentLocks)
	}
	var timedLock, oldUserTableCount int64
	if err := db.QueryRowContext(ctx, `SELECT locked_until FROM users WHERE id = 8`).Scan(&timedLock); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('user_login_failures', 'user_account_locks')`).Scan(&oldUserTableCount); err != nil {
		t.Fatal(err)
	}
	if timedLock != 1900000000 || oldUserTableCount != 2 {
		t.Fatalf("legacy timed lock/table retention = (%d, %d), want (1900000000, 2)", timedLock, oldUserTableCount)
	}
	var completedAt int64
	if err := db.QueryRowContext(ctx, `SELECT completed_at FROM account_lockout_migrations WHERE migration_key = 'account-lockout-v1'`).Scan(&completedAt); err != nil || completedAt < time.Now().Add(-time.Minute).Unix() {
		t.Fatalf("migration completion marker = (%d, %v), want a recent timestamp", completedAt, err)
	}
}
