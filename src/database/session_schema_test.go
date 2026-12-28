package database

import (
	"context"
	"testing"
)

func TestSQLiteSessionSchemaMigrationRevokesUnhashableLegacySessions(t *testing.T) {
	ctx := context.Background()
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, statement := range []string{
		`CREATE TABLE admin_sessions (id TEXT PRIMARY KEY, admin_id INTEGER NOT NULL, auth_method TEXT NOT NULL, ip_address TEXT NOT NULL, user_agent TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, last_active INTEGER NOT NULL)`,
		`CREATE TABLE user_sessions (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, ip_address TEXT NOT NULL, user_agent TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, last_active INTEGER NOT NULL)`,
		`INSERT INTO admin_sessions VALUES ('legacy-admin', 1, 'password', '', '', 1, 2, 1)`,
		`INSERT INTO user_sessions VALUES ('legacy-user', 1, '', '', 1, 2, 1)`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := ensureSessionSchema(ctx, db, "sqlite"); err != nil {
		t.Fatalf("ensureSessionSchema() error = %v", err)
	}
	for _, table := range []string{"admin_sessions", "user_sessions"} {
		var rows int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if rows != 0 {
			t.Errorf("legacy %s rows = %d, want revoked", table, rows)
		}
		var tokenColumn, sourceColumn, sidColumn, subColumn int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('`+table+`') WHERE name = 'token_hash' AND "notnull" = 1`).Scan(&tokenColumn); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('`+table+`') WHERE name = 'source'`).Scan(&sourceColumn); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('`+table+`') WHERE name = 'idp_sid'`).Scan(&sidColumn); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('`+table+`') WHERE name = 'idp_sub'`).Scan(&subColumn); err != nil {
			t.Fatal(err)
		}
		if tokenColumn != 1 || sourceColumn != 1 || sidColumn != 1 || subColumn != 1 {
			t.Errorf("%s token/source/IdP schema columns = %d/%d/%d/%d", table, tokenColumn, sourceColumn, sidColumn, subColumn)
		}
		var idpIndex int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_`+table+`_idp'`).Scan(&idpIndex); err != nil {
			t.Fatal(err)
		}
		if idpIndex != 1 {
			t.Errorf("%s IdP session index count = %d, want 1", table, idpIndex)
		}
	}
}
