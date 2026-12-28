package database

import (
	"context"
	"testing"
)

func TestSQLiteLearnedOriginSchemeMigrationIsIdempotent(t *testing.T) {
	ctx := context.Background()
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(ctx, `CREATE TABLE learned_origins (
		host TEXT PRIMARY KEY,
		first_seen INTEGER NOT NULL,
		observed_at INTEGER NOT NULL,
		source TEXT NOT NULL DEFAULT 'trusted_proxy'
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO learned_origins (host, first_seen, observed_at) VALUES ('proxy.example.test', 1, 2)`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := ensureLearnedOriginScheme(ctx, db); err != nil {
			t.Fatalf("ensure learned origin scheme: %v", err)
		}
	}
	var scheme string
	if err := db.QueryRowContext(ctx, `SELECT scheme FROM learned_origins WHERE host = ?`, "proxy.example.test").Scan(&scheme); err != nil {
		t.Fatal(err)
	}
	if scheme != "https" {
		t.Fatalf("upgraded learned-origin scheme = %q, want https", scheme)
	}
}
