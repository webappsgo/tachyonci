package database

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRemoteMFASchemaUsesSingleAccountKindAwareTableSet(t *testing.T) {
	for _, dialect := range []string{"postgres", "mysql"} {
		schema := postgresMFASchema
		if dialect == "mysql" {
			schema = mysqlMFASchema
		}
		created := make(map[string]int)
		for _, statement := range schema {
			if isLegacyPrefixedMFADefinition(statement) {
				continue
			}
			resolved, err := resolveRemoteTableReferences(dialect, statement)
			if err != nil {
				t.Fatalf("resolve %s MFA schema: %v", dialect, err)
			}
			upper := strings.ToUpper(strings.TrimSpace(resolved))
			if !strings.HasPrefix(upper, "CREATE TABLE IF NOT EXISTS ") {
				continue
			}
			fields := strings.Fields(resolved)
			table := strings.Trim(fields[5], "(`")
			created[table]++
			if strings.Contains(strings.ToLower(table), "totp_secrets") && !strings.Contains(resolved, "user_type") {
				t.Errorf("%s MFA schema omits account kind from %s", dialect, table)
			}
		}
		for _, table := range []string{"usr_totp_secrets", "usr_passkeys", "usr_webauthn_challenges", "usr_recovery_keys", "usr_recovery_acknowledgements", "usr_webauthn_users"} {
			if created[table] != 1 {
				t.Errorf("%s MFA schema creates %s %d times; want once", dialect, table, created[table])
			}
		}
		for _, logical := range []string{"totp_secrets", "passkeys", "webauthn_challenges", "recovery_keys", "recovery_acknowledgements", "webauthn_users"} {
			physical, err := ResolveTableName(dialect, logical)
			if err != nil {
				t.Fatalf("resolve %s MFA table %s: %v", dialect, logical, err)
			}
			if physical != "usr_"+logical {
				t.Errorf("%s MFA table %s resolves to %s; want canonical physical name usr_%s", dialect, logical, physical, logical)
			}
		}
		for _, table := range []string{"usr_passkeys", "usr_webauthn_challenges", "usr_recovery_keys", "usr_recovery_acknowledgements", "usr_webauthn_users"} {
			if statement := remoteMFACreateStatement(schema, dialect, table); statement != "" && !strings.Contains(statement, "user_type") {
				t.Errorf("%s MFA schema omits account kind from %s", dialect, table)
			}
		}
	}
}

func remoteMFACreateStatement(schema []string, dialect, physicalTable string) string {
	for _, statement := range schema {
		resolved, err := resolveRemoteTableReferences(dialect, statement)
		if err != nil {
			continue
		}
		upper := strings.ToUpper(strings.TrimSpace(resolved))
		if strings.HasPrefix(upper, "CREATE TABLE IF NOT EXISTS ") && strings.Contains(upper, "CREATE TABLE IF NOT EXISTS "+strings.ToUpper(physicalTable)+" ") {
			return resolved
		}
	}
	return ""
}

func TestMSSQLMFASchemaUsesCanonicalPrefixedTables(t *testing.T) {
	filtered := make([]string, 0, len(mysqlMFASchema))
	for _, statement := range mysqlMFASchema {
		if !isLegacyPrefixedMFADefinition(statement) {
			filtered = append(filtered, statement)
		}
	}
	statements, err := buildMSSQLSchema(filtered)
	if err != nil {
		t.Fatalf("build MSSQL MFA schema: %v", err)
	}
	for _, table := range []string{"usr_totp_secrets", "usr_passkeys", "usr_webauthn_challenges", "usr_recovery_keys", "usr_recovery_acknowledgements", "usr_webauthn_users"} {
		want := "CREATE TABLE dbo." + table
		found := false
		for _, statement := range statements {
			if strings.Contains(statement, want) {
				found = true
				if strings.Contains(statement, "user_id BIGINT NOT NULL UNIQUE") && table == "usr_totp_secrets" {
					t.Errorf("MSSQL %s retains the user-only unique constraint", table)
				}
				break
			}
		}
		if !found {
			t.Errorf("MSSQL MFA schema does not create %s", want)
		}
	}
}

func TestRemoteMFALegacyAccountMigrationIsIdempotent(t *testing.T) {
	for _, config := range []struct {
		name, dsnEnv, dialect string
		connect               func(string) (*sql.DB, error)
	}{
		{name: "postgres", dsnEnv: "TACHYONCI_TEST_POSTGRES_DSN", dialect: "postgres", connect: (&PostgresDriver{}).Connect},
		{name: "mysql", dsnEnv: "TACHYONCI_TEST_MYSQL_DSN", dialect: "mysql", connect: (&MySQLDriver{}).Connect},
		{name: "mssql", dsnEnv: "TACHYONCI_TEST_MSSQL_DSN", dialect: "mssql", connect: (MSSQLConnector{}).Connect},
	} {
		t.Run(config.name, func(t *testing.T) {
			dsn := os.Getenv(config.dsnEnv)
			if dsn == "" {
				t.Skipf("set %s to run against the disposable tachyonci_test database", config.dsnEnv)
			}

			ctx, cancel := context.WithTimeout(WithMFAMigrationEncryptionKey(context.Background(), "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="), 30*time.Second)
			defer cancel()
			db, err := config.connect(dsn)
			if err != nil {
				t.Fatalf("connect to %s test database: %v", config.name, err)
			}
			t.Cleanup(func() {
				if err := db.Close(); err != nil {
					t.Errorf("close %s test database: %v", config.name, err)
				}
			})
			db.SetMaxOpenConns(1)
			if err := db.PingContext(ctx); err != nil {
				t.Fatalf("ping %s test database: %v", config.name, err)
			}
			currentDatabaseQuery := "SELECT DATABASE()"
			if config.dialect == "postgres" {
				currentDatabaseQuery = "SELECT current_database()"
			} else if config.dialect == "mssql" {
				currentDatabaseQuery = "SELECT DB_NAME()"
			}
			var currentDatabase string
			if err := db.QueryRowContext(ctx, currentDatabaseQuery).Scan(&currentDatabase); err != nil {
				t.Fatalf("identify %s test database before migration: %v", config.name, err)
			}
			if currentDatabase != "tachyonci_test" {
				t.Fatalf("refusing to alter MFA tables in database %q; test requires %q", currentDatabase, "tachyonci_test")
			}

			tables, err := remoteMFATables(config.dialect)
			if err != nil {
				t.Fatalf("resolve %s MFA cleanup tables: %v", config.name, err)
			}
			adminTable := "admin_totp_secrets"
			if config.dialect == "mssql" {
				adminTable = "dbo.admin_totp_secrets"
			}
			tables = append(tables, adminTable)
			t.Cleanup(func() {
				cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cleanupCancel()
				for index := len(tables) - 1; index >= 0; index-- {
					if _, err := db.ExecContext(cleanupCtx, "DROP TABLE IF EXISTS "+tables[index]); err != nil {
						t.Errorf("remove test MFA table %s: %v", tables[index], err)
					}
				}
			})
			for _, table := range tables {
				if _, err := db.ExecContext(ctx, "DROP TABLE IF EXISTS "+table); err != nil {
					t.Fatalf("reset test MFA table %s: %v", table, err)
				}
			}

			legacyUserTable := "CREATE TABLE usr_totp_secrets (id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL UNIQUE, secret VARCHAR(1024) NOT NULL DEFAULT '', pending_secret VARCHAR(1024) NOT NULL DEFAULT '', enabled BOOLEAN NOT NULL DEFAULT FALSE, recovery_acknowledged BOOLEAN NOT NULL DEFAULT FALSE)"
			legacyAdminTable := "CREATE TABLE admin_totp_secrets (admin_id BIGINT NOT NULL PRIMARY KEY, secret VARCHAR(1024) NOT NULL DEFAULT '', pending_secret VARCHAR(1024) NOT NULL DEFAULT '', enabled BOOLEAN NOT NULL DEFAULT FALSE, recovery_acknowledged BOOLEAN NOT NULL DEFAULT FALSE)"
			if config.dialect == "mssql" {
				legacyUserTable = "CREATE TABLE dbo.usr_totp_secrets (id BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY, user_id BIGINT NOT NULL UNIQUE, secret NVARCHAR(1024) NOT NULL DEFAULT N'', pending_secret NVARCHAR(1024) NOT NULL DEFAULT N'', enabled BIT NOT NULL DEFAULT 0, recovery_acknowledged BIT NOT NULL DEFAULT 0)"
				legacyAdminTable = "CREATE TABLE dbo.admin_totp_secrets (admin_id BIGINT NOT NULL PRIMARY KEY, secret NVARCHAR(1024) NOT NULL DEFAULT N'', pending_secret NVARCHAR(1024) NOT NULL DEFAULT N'', enabled BIT NOT NULL DEFAULT 0, recovery_acknowledged BIT NOT NULL DEFAULT 0)"
			} else if config.dialect == "mysql" {
				legacyUserTable = "CREATE TABLE usr_totp_secrets (id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, user_id BIGINT NOT NULL UNIQUE, secret VARCHAR(1024) NOT NULL DEFAULT '', pending_secret VARCHAR(1024) NOT NULL DEFAULT '', enabled BOOLEAN NOT NULL DEFAULT FALSE, recovery_acknowledged BOOLEAN NOT NULL DEFAULT FALSE)"
			}
			for _, statement := range []string{legacyUserTable, legacyAdminTable} {
				if _, err := db.ExecContext(ctx, statement); err != nil {
					t.Fatalf("create %s legacy MFA fixture: %v", config.name, err)
				}
			}
			userInsert, err := resolveRemoteTableReferences(config.dialect, "INSERT INTO usr_totp_secrets (user_id, secret, enabled, recovery_acknowledged) VALUES (?, ?, ?, ?)")
			if err != nil {
				t.Fatalf("resolve %s user fixture insert: %v", config.name, err)
			}
			adminInsert, err := resolveRemoteTableReferences(config.dialect, "INSERT INTO admin_totp_secrets (admin_id, secret, enabled, recovery_acknowledged) VALUES (?, ?, ?, ?)")
			if err != nil {
				t.Fatalf("resolve %s admin fixture insert: %v", config.name, err)
			}
			if _, err := db.ExecContext(ctx, BindSQLPlaceholders(config.dialect, userInsert), 90001, "legacy-user-secret", true, true); err != nil {
				t.Fatalf("insert %s legacy user MFA fixture: %v", config.name, err)
			}
			if _, err := db.ExecContext(ctx, BindSQLPlaceholders(config.dialect, adminInsert), 90001, "legacy-admin-secret", true, true); err != nil {
				t.Fatalf("insert %s legacy admin MFA fixture: %v", config.name, err)
			}

			for run := 1; run <= 2; run++ {
				if err := ensureMFASchema(ctx, db, config.dialect); err != nil {
					t.Fatalf("%s MFA migration run %d: %v", config.name, run, err)
				}
			}
			canonicalTable, err := resolveRemoteTableReferences(config.dialect, "SELECT secret, state FROM totp_secrets WHERE user_type = ? AND user_id = ?")
			if err != nil {
				t.Fatalf("resolve %s canonical TOTP query: %v", config.name, err)
			}
			for _, account := range []struct {
				kind, secret string
			}{
				{kind: "user", secret: "legacy-user-secret"},
				{kind: "admin", secret: "legacy-admin-secret"},
			} {
				query := BindSQLPlaceholders(config.dialect, canonicalTable)
				var storedSecret, state string
				if err := db.QueryRowContext(ctx, query, account.kind, 90001).Scan(&storedSecret, &state); err != nil {
					t.Fatalf("read migrated %s MFA state for %s: %v", config.name, account.kind, err)
				}
				if state != "active" || !strings.HasPrefix(storedSecret, "enc:v1:") || storedSecret == account.secret {
					t.Errorf("%s migrated %s TOTP = state %q, encrypted %t; want active encrypted data", config.name, account.kind, state, strings.HasPrefix(storedSecret, "enc:v1:"))
				}
			}
		})
	}
}

func remoteMFATables(dialect string) ([]string, error) {
	tables := make([]string, 0, 6)
	for _, logical := range []string{
		"totp_secrets", "passkeys", "webauthn_challenges",
		"recovery_keys", "recovery_acknowledgements", "webauthn_users",
	} {
		physical, err := ResolveTableName(dialect, logical)
		if err != nil {
			return nil, err
		}
		tables = append(tables, physical)
	}
	return tables, nil
}
