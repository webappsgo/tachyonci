package invite

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

func TestRemoteInviteLegacyTableMigration(t *testing.T) {
	for _, test := range []struct {
		name, env, dialect string
		connect            func(string) (*sql.DB, error)
	}{
		{name: "postgres", env: "TACHYONCI_TEST_POSTGRES_DSN", dialect: "postgres", connect: (&database.PostgresDriver{}).Connect},
		{name: "mysql", env: "TACHYONCI_TEST_MYSQL_DSN", dialect: "mysql", connect: (&database.MySQLDriver{}).Connect},
		{name: "mssql", env: "TACHYONCI_TEST_MSSQL_DSN", dialect: "mssql", connect: (database.MSSQLConnector{}).Connect},
	} {
		t.Run(test.name, func(t *testing.T) {
			dsn := os.Getenv(test.env)
			if dsn == "" {
				t.Skipf("set %s to run against the disposable tachyonci_test database", test.env)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			db, err := test.connect(dsn)
			if err != nil {
				t.Fatalf("connect to %s migration test database: %v", test.name, err)
			}
			t.Cleanup(func() {
				if err := db.Close(); err != nil {
					t.Errorf("close remote invite migration database: %v", err)
				}
			})
			db.SetMaxOpenConns(1)
			if err := db.PingContext(ctx); err != nil {
				t.Fatalf("ping %s migration test database: %v", test.name, err)
			}
			if name := currentInviteTestDatabase(ctx, t, db, test.dialect); name != "tachyonci_test" {
				t.Fatalf("refusing invite migration fixture in database %q; test requires tachyonci_test", name)
			}

			suffix := strconv.FormatInt(time.Now().UTC().UnixNano(), 36)
			legacyTable := "tachyonci_invites_legacy_" + suffix
			targetTable := "tachyonci_invites_target_" + suffix
			if test.dialect == "mssql" {
				legacyTable = "dbo." + legacyTable
				targetTable = "dbo." + targetTable
			}
			legacyDDL, targetDDL := remoteInviteFixtureDDL(test.dialect, legacyTable, targetTable)
			if _, err := db.ExecContext(ctx, legacyDDL); err != nil {
				t.Fatalf("create legacy invite fixture: %v", err)
			}
			t.Cleanup(func() {
				cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cleanupCancel()
				if _, err := db.ExecContext(cleanupCtx, `DROP TABLE `+legacyTable); err != nil {
					t.Errorf("drop task-created legacy invite table: %v", err)
				}
			})
			if _, err := db.ExecContext(ctx, targetDDL); err != nil {
				t.Fatalf("create canonical invite fixture: %v", err)
			}
			t.Cleanup(func() {
				cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cleanupCancel()
				if _, err := db.ExecContext(cleanupCtx, `DROP TABLE `+targetTable); err != nil {
					t.Errorf("drop task-created canonical invite table: %v", err)
				}
			})

			now := time.Now().UTC().Unix()
			seedLegacyRemoteInvites(t, ctx, db, test.dialect, legacyTable, now)
			for run := 1; run <= 2; run++ {
				if err := migrateLegacyRemoteInvites(ctx, db, test.dialect, legacyTable, targetTable); err != nil {
					t.Fatalf("legacy invite migration run %d: %v", run, err)
				}
			}

			var count int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+targetTable).Scan(&count); err != nil || count != 3 {
				t.Fatalf("canonical invite count = %d, %v; want 3", count, err)
			}
			for _, want := range []struct {
				id, expiry             int64
				kind, status, username string
			}{
				{id: 7, expiry: now - 86400, kind: "user", status: "expired", username: "alice"},
				{id: 9, expiry: now + 86400, kind: "server_admin", status: "used"},
				{id: 12, expiry: now + 86400, kind: "server_admin", status: "revoked"},
			} {
				query := `SELECT kind, status, username, expires_at FROM ` + targetTable + ` WHERE id = ` + invitePlaceholder(test.dialect, 1)
				var kind, status string
				var username sql.NullString
				var expiry sql.NullInt64
				if err := db.QueryRowContext(ctx, query, want.id).Scan(&kind, &status, &username, &expiry); err != nil {
					t.Fatalf("read migrated invite %d: %v", want.id, err)
				}
				usernameMatches := !username.Valid && want.username == "" || username.Valid && username.String == want.username
				if kind != want.kind || status != want.status || !usernameMatches || !expiry.Valid || expiry.Int64 != want.expiry {
					t.Errorf("migrated invite %d = (%q, %q, %#v, %#v), want (%q, %q, %q, %d)", want.id, kind, status, username, expiry, want.kind, want.status, want.username, want.expiry)
				}
			}

			insert := `INSERT INTO ` + targetTable + ` (code_hash, kind, role, created_at) VALUES (` + invitePlaceholders(test.dialect, 4) + `)`
			if _, err := db.ExecContext(ctx, insert, strings.Repeat("f", 64), "server_admin", "admin", now); err != nil {
				t.Fatalf("insert invite after migration: %v", err)
			}
			var nextID int64
			if err := db.QueryRowContext(ctx, `SELECT MAX(id) FROM `+targetTable).Scan(&nextID); err != nil || nextID <= 12 {
				t.Fatalf("next generated invite ID = %d, %v; want greater than 12", nextID, err)
			}
		})
	}
}

func currentInviteTestDatabase(ctx context.Context, t *testing.T, db *sql.DB, dialect string) string {
	t.Helper()
	query := ""
	switch dialect {
	case "postgres":
		query = `SELECT current_database()`
	case "mssql":
		query = `SELECT DB_NAME()`
	default:
		query = `SELECT DATABASE()`
	}
	var name string
	if err := db.QueryRowContext(ctx, query).Scan(&name); err != nil {
		t.Fatalf("identify remote invite test database: %v", err)
	}
	return name
}

func remoteInviteFixtureDDL(dialect, legacyTable, targetTable string) (string, string) {
	legacyColumns := `(id BIGINT PRIMARY KEY, code_hash VARCHAR(64) NOT NULL UNIQUE, invite_type VARCHAR(16) NOT NULL, role VARCHAR(64) NOT NULL, username VARCHAR(255) NOT NULL DEFAULT '', email VARCHAR(255) NOT NULL DEFAULT '', max_uses INTEGER NOT NULL DEFAULT 1, use_count INTEGER NOT NULL DEFAULT 0, expires_at BIGINT NOT NULL, created_by BIGINT NOT NULL DEFAULT 0, created_at BIGINT NOT NULL, revoked_at BIGINT NULL)`
	targetID := ""
	engine := ""
	switch dialect {
	case "postgres":
		targetID = `BIGSERIAL PRIMARY KEY`
	case "mssql":
		targetID = `BIGINT IDENTITY(1,1) PRIMARY KEY`
	default:
		targetID = `BIGINT AUTO_INCREMENT PRIMARY KEY`
	}
	if dialect == "mysql" {
		engine = " ENGINE=InnoDB"
	}
	targetColumns := `(id ` + targetID + `, code_hash VARCHAR(64) NOT NULL UNIQUE, kind VARCHAR(16) NOT NULL, username VARCHAR(255) NULL, role VARCHAR(64) NOT NULL, email VARCHAR(255) NULL, max_uses INTEGER NOT NULL DEFAULT 1, use_count INTEGER NOT NULL DEFAULT 0, status VARCHAR(16) NOT NULL DEFAULT 'active', revoked_at BIGINT NULL, expires_at BIGINT NULL, created_by BIGINT NOT NULL DEFAULT 0, created_at BIGINT NOT NULL)`
	return `CREATE TABLE ` + legacyTable + ` ` + legacyColumns + engine, `CREATE TABLE ` + targetTable + ` ` + targetColumns + engine
}

func seedLegacyRemoteInvites(t *testing.T, ctx context.Context, db *sql.DB, dialect, table string, now int64) {
	t.Helper()
	query := `INSERT INTO ` + table + ` (id, code_hash, invite_type, role, username, email, max_uses, use_count, expires_at, created_by, created_at, revoked_at) VALUES (` + invitePlaceholders(dialect, 12) + `)`
	rows := [][]any{
		{int64(7), strings.Repeat("a", 64), "user", "user", "alice", "", int64(1), int64(0), now - 86400, int64(4), now - 8*86400, nil},
		{int64(9), strings.Repeat("b", 64), "server", "admin", "", "", int64(1), int64(1), now + 86400, int64(4), now, nil},
		{int64(12), strings.Repeat("c", 64), "server_admin", "admin", "legacy-admin", "", int64(2), int64(0), now + 86400, int64(4), now, now - 1},
	}
	for _, row := range rows {
		if _, err := db.ExecContext(ctx, query, row...); err != nil {
			t.Fatalf("seed legacy remote invite: %v", fmt.Errorf("%s: %w", dialect, err))
		}
	}
}
