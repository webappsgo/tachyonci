package database

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func runExternalIdentityIndexMigration(ctx context.Context, db *Database) error {
	return db.WritePrimary(ctx, func(tx *sql.Tx) error {
		return ensureExternalIdentityIndexes(ctx, externalIdentityMigrationTx{tx: tx}, "sqlite")
	})
}

type externalIdentityMigrationTx struct{ tx *sql.Tx }

func (tx externalIdentityMigrationTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return tx.tx.ExecContext(ctx, query, args...)
}

func (tx externalIdentityMigrationTx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return tx.tx.QueryContext(ctx, query, args...)
}

func (tx externalIdentityMigrationTx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return tx.tx.QueryRowContext(ctx, query, args...)
}

func (externalIdentityMigrationTx) BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error) {
	return nil, errors.New("external identity migration test cannot begin a nested transaction")
}

func TestExternalIdentityMigrationCreatesUniqueIndexes(t *testing.T) {
	ctx := context.Background()
	db, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	for _, table := range []string{"admins", "users"} {
		legacy := "idx_" + table + "_external_identity"
		statement := "CREATE UNIQUE INDEX users.\"" + legacy + "\" ON \"" + table + "\" (source, external_id) WHERE external_id IS NOT NULL"
		if err := db.WritePrimary(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, statement)
			return err
		}); err != nil {
			t.Fatalf("create legacy %s identity index: %v", table, err)
		}
	}
	if err := runExternalIdentityIndexMigration(ctx, db); err != nil {
		t.Fatalf("upgrade external identity indexes: %v", err)
	}
	for _, table := range []string{"admins", "users"} {
		legacy := "idx_" + table + "_external_identity"
		canonical := "idx_" + table + "_source_external"
		var oldCount int
		if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM users.sqlite_master WHERE type='index' AND name=?", legacy).Scan(&oldCount); err != nil || oldCount != 0 {
			t.Fatalf("legacy %s index count = %d, error = %v", table, oldCount, err)
		}
		var statement string
		if err := db.QueryRow(ctx, "SELECT sql FROM users.sqlite_master WHERE type='index' AND name=?", canonical).Scan(&statement); err != nil {
			t.Fatalf("read canonical %s index: %v", table, err)
		}
		if !strings.Contains(strings.ToUpper(statement), "CREATE UNIQUE INDEX") {
			t.Fatalf("canonical %s index is not unique: %s", table, statement)
		}
	}
}

func TestExternalIdentityMigrationDefersUniquenessUntilDuplicatesAreResolved(t *testing.T) {
	ctx := context.Background()
	db, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	for _, table := range []string{"admins", "users"} {
		indexName := "idx_" + table + "_source_external"
		if err := db.WritePrimary(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DROP INDEX users."`+indexName+`"`)
			return err
		}); err != nil {
			t.Fatalf("drop unique %s index: %v", table, err)
		}
		if err := db.WritePrimary(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `CREATE INDEX users."`+indexName+`" ON "`+table+`" (source, external_id) WHERE external_id IS NOT NULL`)
			return err
		}); err != nil {
			t.Fatalf("create legacy non-unique %s index: %v", table, err)
		}
	}
	for _, values := range [][3]string{
		{"users", "external-a", "external-b"},
		{"admins", "admin-a", "admin-b"},
	} {
		table, first, second := values[0], values[1], values[2]
		if table == "users" {
			for i, username := range []string{first, second} {
				if _, err := db.Exec(ctx, "INSERT INTO users (username, email, password_hash, source, external_id, role_id) VALUES (?, ?, ?, ?, ?, 3)", username, username+"@example.test", "hash", "oidc:work", "shared-subject"); err != nil {
					t.Fatalf("insert duplicate user %d: %v", i, err)
				}
			}
		} else {
			for i, username := range []string{first, second} {
				if _, err := db.Exec(ctx, "INSERT INTO admins (username, password, source, external_id) VALUES (?, ?, ?, ?)", username, "hash", "oidc:work", "shared-subject"); err != nil {
					t.Fatalf("insert duplicate admin %d: %v", i, err)
				}
			}
		}
	}

	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	if err := runExternalIdentityIndexMigration(ctx, db); err != nil {
		t.Fatalf("migration with duplicate pairs: %v", err)
	}
	if strings.Count(logs.String(), "external identity uniqueness is deferred") != 1 || !strings.Contains(logs.String(), "duplicate_pairs=2") {
		t.Fatalf("duplicate warning = %q, want one warning reporting two pairs", logs.String())
	}
	for _, table := range []string{"admins", "users"} {
		var statement string
		name := "idx_" + table + "_source_external"
		if err := db.QueryRow(ctx, "SELECT sql FROM users.sqlite_master WHERE type='index' AND name=?", name).Scan(&statement); err != nil {
			t.Fatalf("read retained %s index: %v", table, err)
		}
		if strings.Contains(strings.ToUpper(statement), "CREATE UNIQUE INDEX") {
			t.Fatalf("duplicate %s pairs were hidden by a unique index: %s", table, statement)
		}
	}
	if _, err := db.Exec(ctx, "DELETE FROM users WHERE username = ?", "external-b"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "DELETE FROM admins WHERE username = ?", "admin-b"); err != nil {
		t.Fatal(err)
	}
	if err := runExternalIdentityIndexMigration(ctx, db); err != nil {
		t.Fatalf("migration after duplicate resolution: %v", err)
	}
	for _, table := range []string{"admins", "users"} {
		var statement string
		name := "idx_" + table + "_source_external"
		if err := db.QueryRow(ctx, "SELECT sql FROM users.sqlite_master WHERE type='index' AND name=?", name).Scan(&statement); err != nil {
			t.Fatalf("read promoted %s index: %v", table, err)
		}
		if !strings.Contains(strings.ToUpper(statement), "CREATE UNIQUE INDEX") {
			t.Fatalf("resolved %s identity index is not unique: %s", table, statement)
		}
	}
}
