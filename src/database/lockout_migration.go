package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

func migrateAccountLockoutSchema(ctx context.Context, db schemaDB, dialect string) error {
	dialect = strings.ToLower(dialect)
	attached := false
	if dialect == "sqlite" {
		sqliteDB, ok := db.(*sql.DB)
		if !ok {
			return fmt.Errorf("SQLite lockout migration requires the database handle")
		}
		var err error
		attached, err = SQLiteUsersDatabaseAttached(ctx, sqliteDB)
		if err != nil {
			return err
		}
	}
	loginFailures, accountLocks, migrationState := "", "", ""
	accounts := map[string]string{"user": "", "admin": ""}
	legacyFailures, legacyLocks := "", ""
	if dialect == "sqlite" {
		ownerSchema := ""
		if attached {
			ownerSchema = "users."
		}
		loginFailures = ownerSchema + "login_failures"
		accountLocks = ownerSchema + "account_locks"
		migrationState = ownerSchema + "account_lockout_migrations"
		accounts["user"], accounts["admin"] = ownerSchema+"users", ownerSchema+"admins"
		legacyFailures, legacyLocks = "user_login_failures", "user_account_locks"
	} else {
		var err error
		loginFailures, err = ResolveTableName(dialect, "login_failures")
		if err != nil {
			return err
		}
		accountLocks, err = ResolveTableName(dialect, "account_locks")
		if err != nil {
			return err
		}
		migrationState, err = ResolveTableName(dialect, "account_lockout_migrations")
		if err != nil {
			return err
		}
		accounts["user"], err = ResolveTableName(dialect, "users")
		if err != nil {
			return err
		}
		accounts["admin"], err = ResolveTableName(dialect, "admins")
		if err != nil {
			return err
		}
		legacyFailures, legacyLocks = "user_login_failures", "user_account_locks"
	}

	for _, statement := range lockoutSchemaStatements(dialect, loginFailures, accountLocks) {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("create canonical account lockout schema: %w", err)
		}
	}
	if dialect != "mysql" && dialect != "mariadb" {
		indexStatement := "CREATE INDEX IF NOT EXISTS idx_login_failures_account ON " + loginFailures + "(account_kind, account_id, created_at)"
		if dialect == "sqlite" && attached {
			indexStatement = "CREATE INDEX IF NOT EXISTS users.idx_login_failures_account ON login_failures(account_kind, account_id, created_at)"
		}
		if _, err := db.ExecContext(ctx, indexStatement); err != nil {
			return fmt.Errorf("index canonical account login failures: %w", err)
		}
	}
	stateStatement := lockoutMigrationStateDDL(dialect, migrationState)
	if _, err := db.ExecContext(ctx, stateStatement); err != nil {
		return fmt.Errorf("create account lockout migration state: %w", err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin account lockout migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var completed string
	stateQuery := lockoutBind(dialect, "SELECT migration_key FROM "+migrationState+" WHERE migration_key = ?")
	if err := tx.QueryRowContext(ctx, stateQuery, "account-lockout-v1").Scan(&completed); err == nil {
		return tx.Commit()
	} else if err != sql.ErrNoRows {
		return fmt.Errorf("read account lockout migration state: %w", err)
	}

	legacyFailureTable, legacyFailureExists, err := lockoutLegacyTable(ctx, tx, dialect, attached, legacyFailures)
	if err != nil {
		return err
	}
	legacyLockTable, legacyLockExists, err := lockoutLegacyTable(ctx, tx, dialect, attached, legacyLocks)
	if err != nil {
		return err
	}
	if legacyFailureExists {
		query := "SELECT user_id, failed_at FROM " + legacyFailureTable
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return fmt.Errorf("read legacy user login failures: %w", err)
		}
		type legacyFailure struct{ accountID, createdAt int64 }
		var failures []legacyFailure
		for rows.Next() {
			var failure legacyFailure
			if err := rows.Scan(&failure.accountID, &failure.createdAt); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan legacy user login failure: %w", err)
			}
			failures = append(failures, failure)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate legacy user login failures: %w", err)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, failure := range failures {
			if _, err := tx.ExecContext(ctx, lockoutBind(dialect, "INSERT INTO "+loginFailures+" (account_kind, account_id, created_at) VALUES (?, ?, ?)"), "user", failure.accountID, failure.createdAt); err != nil {
				return fmt.Errorf("preserve legacy user login failure: %w", err)
			}
		}
	}
	if legacyLockExists {
		rows, err := tx.QueryContext(ctx, "SELECT user_id, locked_until FROM "+legacyLockTable)
		if err != nil {
			return fmt.Errorf("read legacy user account locks: %w", err)
		}
		type legacyLock struct{ accountID, lockedUntil int64 }
		var locks []legacyLock
		for rows.Next() {
			var lock legacyLock
			if err := rows.Scan(&lock.accountID, &lock.lockedUntil); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan legacy user account lock: %w", err)
			}
			locks = append(locks, lock)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate legacy user account locks: %w", err)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, lock := range locks {
			if lock.lockedUntil == 0 {
				if err := lockoutInsertPermanent(ctx, tx, dialect, accountLocks, "user", lock.accountID); err != nil {
					return err
				}
				continue
			}
			query := lockoutBind(dialect, "UPDATE "+accounts["user"]+" SET locked_until = CASE WHEN locked_until IS NULL OR locked_until < ? THEN ? ELSE locked_until END WHERE id = ?")
			if _, err := tx.ExecContext(ctx, query, lock.lockedUntil, lock.lockedUntil, lock.accountID); err != nil {
				return fmt.Errorf("preserve legacy timed user lock: %w", err)
			}
		}
	}

	for kind, table := range accounts {
			rows, err := tx.QueryContext(ctx, "SELECT id, failed_attempts, locked_until FROM "+table)
			if err != nil {
				return fmt.Errorf("read legacy %s account counters: %w", kind, err)
			}
			type accountCounter struct {
				id, attempts int64
				lockedUntil sql.NullInt64
			}
			var counters []accountCounter
			for rows.Next() {
				var counter accountCounter
				if err := rows.Scan(&counter.id, &counter.attempts, &counter.lockedUntil); err != nil {
					_ = rows.Close()
					return fmt.Errorf("scan legacy %s account counters: %w", kind, err)
				}
				counters = append(counters, counter)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			for _, counter := range counters {
				attempts := counter.attempts
				if attempts < 0 {
					attempts = 0
				}
				if kind == "user" && legacyFailureExists {
					var preserved int64
					if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+legacyFailureTable+" WHERE user_id = ?", counter.id).Scan(&preserved); err != nil {
						return fmt.Errorf("count preserved legacy user login failures: %w", err)
					}
					attempts -= preserved
					if attempts < 0 {
						attempts = 0
					}
				}
				createdAt := time.Now().UTC().Unix()
				if counter.lockedUntil.Valid && counter.lockedUntil.Int64 > 0 {
					createdAt = counter.lockedUntil.Int64 - int64((15 * time.Minute).Seconds())
				}
				for i := int64(0); i < attempts; i++ {
					if _, err := tx.ExecContext(ctx, lockoutBind(dialect, "INSERT INTO "+loginFailures+" (account_kind, account_id, created_at) VALUES (?, ?, ?)"), kind, counter.id, createdAt); err != nil {
						return fmt.Errorf("preserve legacy %s login counter: %w", kind, err)
					}
				}
			}
			if _, err := tx.ExecContext(ctx, "UPDATE "+table+" SET failed_attempts = 0"); err != nil {
				return fmt.Errorf("clear migrated %s failure counter: %w", kind, err)
			}
	}
	if _, err := tx.ExecContext(ctx, lockoutBind(dialect, "INSERT INTO "+migrationState+" (migration_key, completed_at) VALUES (?, ?)"), "account-lockout-v1", time.Now().UTC().Unix()); err != nil {
		return fmt.Errorf("mark account lockout history migration complete: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit account lockout migration: %w", err)
	}
	return nil
}

func lockoutSchemaStatements(dialect, failures, locks string) []string {
	switch dialect {
	case "sqlite":
		return []string{
			"CREATE TABLE IF NOT EXISTS " + failures + " (id INTEGER PRIMARY KEY AUTOINCREMENT, account_kind TEXT NOT NULL CHECK (account_kind IN ('user', 'admin')), account_id INTEGER NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))) ",
			"CREATE TABLE IF NOT EXISTS " + locks + " (account_kind TEXT NOT NULL CHECK (account_kind IN ('user', 'admin')), account_id INTEGER NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), PRIMARY KEY (account_kind, account_id))",
		}
	case "postgres", "postgresql":
		return []string{
			"CREATE TABLE IF NOT EXISTS " + failures + " (id BIGSERIAL PRIMARY KEY, account_kind VARCHAR(16) NOT NULL CHECK (account_kind IN ('user', 'admin')), account_id BIGINT NOT NULL, created_at BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT)",
			"CREATE TABLE IF NOT EXISTS " + locks + " (account_kind VARCHAR(16) NOT NULL CHECK (account_kind IN ('user', 'admin')), account_id BIGINT NOT NULL, created_at BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT, PRIMARY KEY (account_kind, account_id))",
		}
	case "mysql", "mariadb":
		return []string{
			"CREATE TABLE IF NOT EXISTS " + failures + " (id BIGINT AUTO_INCREMENT PRIMARY KEY, account_kind VARCHAR(16) NOT NULL, account_id BIGINT NOT NULL, created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()), INDEX idx_login_failures_account (account_kind, account_id, created_at)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
			"CREATE TABLE IF NOT EXISTS " + locks + " (account_kind VARCHAR(16) NOT NULL, account_id BIGINT NOT NULL, created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()), PRIMARY KEY (account_kind, account_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
		}
	default:
		return []string{
			"IF OBJECT_ID(N'" + failures + "', N'U') IS NULL CREATE TABLE " + failures + " (id BIGINT IDENTITY(1,1) PRIMARY KEY, account_kind NVARCHAR(16) NOT NULL CHECK (account_kind IN (N'user', N'admin')), account_id BIGINT NOT NULL, created_at BIGINT NOT NULL DEFAULT DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME()))",
			"IF OBJECT_ID(N'" + locks + "', N'U') IS NULL CREATE TABLE " + locks + " (account_kind NVARCHAR(16) NOT NULL CHECK (account_kind IN (N'user', N'admin')), account_id BIGINT NOT NULL, created_at BIGINT NOT NULL DEFAULT DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME()), CONSTRAINT pk_account_locks PRIMARY KEY (account_kind, account_id))",
			"IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'idx_login_failures_account') CREATE INDEX idx_login_failures_account ON " + failures + "(account_kind, account_id, created_at)",
		}
	}
}

func lockoutMigrationStateDDL(dialect, table string) string {
	switch dialect {
	case "sqlite":
		return "CREATE TABLE IF NOT EXISTS " + table + " (migration_key TEXT PRIMARY KEY, completed_at INTEGER NOT NULL)"
	case "postgres", "postgresql":
		return "CREATE TABLE IF NOT EXISTS " + table + " (migration_key VARCHAR(128) PRIMARY KEY, completed_at BIGINT NOT NULL)"
	case "mysql", "mariadb":
		return "CREATE TABLE IF NOT EXISTS " + table + " (migration_key VARCHAR(128) PRIMARY KEY, completed_at BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
	default:
		return "IF OBJECT_ID(N'" + table + "', N'U') IS NULL CREATE TABLE " + table + " (migration_key NVARCHAR(128) PRIMARY KEY, completed_at BIGINT NOT NULL)"
	}
}

func lockoutBind(dialect, query string) string {
	if dialect == "postgres" || dialect == "postgresql" {
		return BindSQLPlaceholders(dialect, query)
	}
	if dialect == "mssql" || dialect == "sqlserver" {
		return BindSQLPlaceholders(dialect, query)
	}
	return query
}

func lockoutTableExists(ctx context.Context, tx *sql.Tx, dialect, table string) (bool, error) {
	if dialect == "sqlite" {
		schema := "main"
		name := strings.TrimPrefix(table, "users.")
		if strings.HasPrefix(table, "users.") {
			schema = "users"
		}
		var count int
		err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+schema+".sqlite_master WHERE type = 'table' AND name = ?", name).Scan(&count)
		return count > 0, err
	}
	query := "SELECT COUNT(*) FROM information_schema.tables WHERE table_name = ?"
	if dialect == "postgres" || dialect == "postgresql" {
		query = "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1"
	} else if dialect == "mssql" || dialect == "sqlserver" {
		query = "SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = N'dbo' AND TABLE_NAME = @p1"
	} else {
		query = "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?"
	}
	var count int
	if err := tx.QueryRowContext(ctx, query, strings.TrimPrefix(table, "dbo.")).Scan(&count); err != nil {
		return false, fmt.Errorf("inspect lockout migration table: %w", err)
	}
	return count > 0, nil
}

func lockoutLegacyTable(ctx context.Context, tx *sql.Tx, dialect string, attached bool, name string) (string, bool, error) {
	if dialect != "sqlite" {
		candidates := []string{"usr_" + name, name}
		for _, candidate := range candidates {
			exists, err := lockoutTableExists(ctx, tx, dialect, candidate)
			if err != nil {
				return "", false, err
			}
			if exists {
				if dialect == "mssql" || dialect == "sqlserver" {
					candidate = "dbo." + candidate
				}
				return candidate, true, nil
			}
		}
		return name, false, nil
	}
	for _, schema := range []string{"main", "users"} {
		if schema == "users" && !attached {
			continue
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+schema+".sqlite_master WHERE type = 'table' AND name = ?", name).Scan(&count); err != nil {
			return "", false, err
		}
		if count > 0 {
			if schema == "main" {
				return name, true, nil
			}
			return "users." + name, true, nil
		}
	}
	return name, false, nil
}

func lockoutInsertPermanent(ctx context.Context, tx *sql.Tx, dialect, table, kind string, id int64) error {
	query := "INSERT INTO " + table + " (account_kind, account_id) VALUES (?, ?)"
	switch dialect {
	case "postgres", "postgresql", "sqlite":
		query += " ON CONFLICT (account_kind, account_id) DO NOTHING"
	case "mysql", "mariadb":
		query += " ON DUPLICATE KEY UPDATE account_id = VALUES(account_id)"
	case "mssql", "sqlserver":
		query = "MERGE INTO " + table + " AS target USING (VALUES (?, ?)) AS source (account_kind, account_id) ON target.account_kind = source.account_kind AND target.account_id = source.account_id WHEN NOT MATCHED THEN INSERT (account_kind, account_id) VALUES (source.account_kind, source.account_id);"
	}
	if _, err := tx.ExecContext(ctx, lockoutBind(dialect, query), kind, id); err != nil {
		return fmt.Errorf("preserve legacy permanent account lock: %w", err)
	}
	return nil
}
