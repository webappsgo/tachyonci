package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

type sessionSchemaDB interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// ensureSessionSchema upgrades legacy sessions by revoking rows whose cookie
// token was never stored, then makes token_hash mandatory and unique.
func ensureSessionSchema(ctx context.Context, db sessionSchemaDB, dialect string) error {
	for _, session := range []struct {
		table, owner, fields string
	}{
		{"admin_sessions", "admin_id", "admin_id INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'local', auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token')), ip_address TEXT NOT NULL DEFAULT '', user_agent TEXT, created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, last_active BIGINT NOT NULL"},
		{"user_sessions", "user_id", "user_id INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'local', ip_address TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '', created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, last_active BIGINT NOT NULL"},
	} {
		table, err := ResolveTableName(dialect, session.table)
		if err != nil {
			return err
		}
		if strings.EqualFold(dialect, "sqlite") || strings.EqualFold(dialect, "libsql") || strings.EqualFold(dialect, "turso") {
			qualified := session.table
			if session.table == "user_sessions" {
				var attached int
				if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_database_list WHERE name = 'users'`).Scan(&attached); err != nil {
					return fmt.Errorf("inspect SQLite user store: %w", err)
				}
				if attached > 0 {
					qualified = `users."user_sessions"`
				}
			}
			var present int
			probe := `SELECT COUNT(*) FROM pragma_table_info('` + session.table + `') WHERE name = 'token_hash'`
			if session.table == "user_sessions" && strings.HasPrefix(qualified, "users.") {
				probe = `SELECT COUNT(*) FROM users.pragma_table_info('user_sessions') WHERE name = 'token_hash'`
			}
			if err := db.QueryRowContext(ctx, probe).Scan(&present); err != nil {
				return fmt.Errorf("inspect %s schema: %w", session.table, err)
			}
			if present == 0 {
				if _, err := db.ExecContext(ctx, `DROP TABLE `+qualified); err != nil {
					return fmt.Errorf("revoke legacy %s and rebuild schema: %w", session.table, err)
				}
				create := `CREATE TABLE ` + qualified + ` (id TEXT PRIMARY KEY, token_hash VARCHAR(64) NOT NULL UNIQUE, ` + session.fields + `)`
				if _, err := db.ExecContext(ctx, create); err != nil {
					return fmt.Errorf("rebuild %s schema: %w", session.table, err)
				}
				indexPrefix := ""
				if strings.HasPrefix(qualified, "users.") {
					indexPrefix = "users."
				}
				if _, err := db.ExecContext(ctx, `CREATE INDEX `+indexPrefix+`idx_`+session.table+`_`+session.owner+` ON `+session.table+`(`+session.owner+`)`); err != nil {
					return fmt.Errorf("rebuild %s owner index: %w", session.table, err)
				}
				if _, err := db.ExecContext(ctx, `CREATE INDEX `+indexPrefix+`idx_`+session.table+`_source ON `+session.table+`(source)`); err != nil {
					return fmt.Errorf("rebuild %s source index: %w", session.table, err)
				}
				if _, err := db.ExecContext(ctx, `CREATE INDEX `+indexPrefix+`idx_`+session.table+`_expires ON `+session.table+`(expires_at)`); err != nil {
					return fmt.Errorf("rebuild %s expiry index: %w", session.table, err)
				}
			}
			var hasSource int
			sourceProbe := `SELECT COUNT(*) FROM pragma_table_info('` + session.table + `') WHERE name = 'source'`
			if session.table == "user_sessions" && strings.HasPrefix(qualified, "users.") {
				sourceProbe = `SELECT COUNT(*) FROM users.pragma_table_info('user_sessions') WHERE name = 'source'`
			}
			if err := db.QueryRowContext(ctx, sourceProbe).Scan(&hasSource); err != nil {
				return fmt.Errorf("inspect %s source: %w", session.table, err)
			}
			if hasSource == 0 {
				if _, err := db.ExecContext(ctx, `ALTER TABLE `+qualified+` ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`); err != nil {
					return fmt.Errorf("add %s source: %w", session.table, err)
				}
			}
			for _, column := range []string{"idp_sid", "idp_sub"} {
				var count int
				probe := `SELECT COUNT(*) FROM pragma_table_info('` + session.table + `') WHERE name = '` + column + `'`
				if session.table == "user_sessions" && strings.HasPrefix(qualified, "users.") {
					probe = `SELECT COUNT(*) FROM users.pragma_table_info('user_sessions') WHERE name = '` + column + `'`
				}
				if err := db.QueryRowContext(ctx, probe).Scan(&count); err != nil {
					return fmt.Errorf("inspect %s %s: %w", session.table, column, err)
				}
				if count == 0 {
					if _, err := db.ExecContext(ctx, `ALTER TABLE `+qualified+` ADD COLUMN `+column+` TEXT`); err != nil {
						return fmt.Errorf("add %s %s: %w", session.table, column, err)
					}
				}
			}
			indexPrefix := ""
			if strings.HasPrefix(qualified, "users.") {
				indexPrefix = "users."
			}
			if _, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS `+indexPrefix+`idx_`+session.table+`_idp ON `+session.table+` (source, idp_sid, idp_sub)`); err != nil {
				return fmt.Errorf("index %s IdP session identity: %w", session.table, err)
			}
			continue
		}
		var present int
		probe := `SELECT COUNT(*) FROM ` + table + ` WHERE 1 = 0`
		if err := db.QueryRowContext(ctx, probe).Scan(&present); err != nil {
			return fmt.Errorf("inspect %s schema: %w", table, err)
		}
		var tokenHashCount int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = '`+strings.TrimPrefix(table, "dbo.")+`' AND COLUMN_NAME = 'token_hash'`).Scan(&tokenHashCount); err != nil {
			return fmt.Errorf("inspect %s token hash: %w", table, err)
		}
		if tokenHashCount == 0 {
			definition := "VARCHAR(64)"
			if strings.EqualFold(dialect, "mysql") || strings.EqualFold(dialect, "mariadb") {
				definition = "CHAR(64)"
			}
			if _, err := db.ExecContext(ctx, `ALTER TABLE `+table+` ADD token_hash `+definition+` NULL`); err != nil {
				return fmt.Errorf("add %s token hash: %w", table, err)
			}
			if _, err := db.ExecContext(ctx, `DELETE FROM `+table); err != nil {
				return fmt.Errorf("revoke legacy %s: %w", table, err)
			}
		}
		var sourceCount int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = '`+strings.TrimPrefix(table, "dbo.")+`' AND COLUMN_NAME = 'source'`).Scan(&sourceCount); err != nil {
			return fmt.Errorf("inspect %s source: %w", table, err)
		}
		if sourceCount == 0 {
			if _, err := db.ExecContext(ctx, `ALTER TABLE `+table+` ADD source VARCHAR(255) NOT NULL DEFAULT 'local'`); err != nil {
				return fmt.Errorf("add %s source: %w", table, err)
			}
		}
		for _, column := range []string{"idp_sid", "idp_sub"} {
			var count int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = '`+strings.TrimPrefix(table, "dbo.")+`' AND COLUMN_NAME = '`+column+`'`).Scan(&count); err != nil {
				return fmt.Errorf("inspect %s %s: %w", table, column, err)
			}
			if count == 0 {
				if _, err := db.ExecContext(ctx, `ALTER TABLE `+table+` ADD `+column+` VARCHAR(255) NULL`); err != nil {
					return fmt.Errorf("add %s %s: %w", table, column, err)
				}
			}
		}
		if strings.EqualFold(dialect, "mssql") || strings.EqualFold(dialect, "sqlserver") {
			var nullable string
			if err := db.QueryRowContext(ctx, `SELECT IS_NULLABLE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = '`+strings.TrimPrefix(table, "dbo.")+`' AND COLUMN_NAME = 'token_hash'`).Scan(&nullable); err != nil {
				return fmt.Errorf("inspect %s token hash nullability: %w", table, err)
			}
			if strings.EqualFold(nullable, "YES") {
				if _, err := db.ExecContext(ctx, `ALTER TABLE `+table+` ALTER COLUMN token_hash VARCHAR(64) NOT NULL`); err != nil {
					return fmt.Errorf("require %s token hash: %w", table, err)
				}
			}
			index := "UX_" + strings.TrimPrefix(table, "dbo.") + "_token_hash"
			if _, err := db.ExecContext(ctx, `IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'`+index+`') CREATE UNIQUE INDEX [`+index+`] ON `+table+` (token_hash)`); err != nil {
				return fmt.Errorf("index %s token hash: %w", table, err)
			}
		} else if strings.EqualFold(dialect, "mysql") || strings.EqualFold(dialect, "mariadb") {
			if _, err := db.ExecContext(ctx, `ALTER TABLE `+table+` MODIFY token_hash CHAR(64) NOT NULL`); err != nil {
				return fmt.Errorf("require %s token hash: %w", table, err)
			}
			index := "ux_" + session.table + "_token_hash"
			if _, err := db.ExecContext(ctx, `CREATE UNIQUE INDEX `+index+` ON `+table+` (token_hash)`); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate key name") {
				return fmt.Errorf("index %s token hash: %w", table, err)
			}
		} else {
			if _, err := db.ExecContext(ctx, `ALTER TABLE `+table+` ALTER COLUMN token_hash SET NOT NULL`); err != nil {
				return fmt.Errorf("require %s token hash: %w", table, err)
			}
			if _, err := db.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS idx_`+session.table+`_token_hash ON `+table+` (token_hash)`); err != nil {
				return fmt.Errorf("index %s token hash: %w", table, err)
			}
		}
		index := "idx_" + session.table + "_idp"
		lowerDialect := strings.ToLower(dialect)
		if lowerDialect == "mssql" || lowerDialect == "sqlserver" {
			if _, err := db.ExecContext(ctx, `IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'`+index+`') CREATE INDEX [`+index+`] ON `+table+` (source, idp_sid, idp_sub)`); err != nil {
				return fmt.Errorf("index %s IdP session identity: %w", session.table, err)
			}
		} else if lowerDialect == "mysql" || lowerDialect == "mariadb" {
			if _, err := db.ExecContext(ctx, `CREATE INDEX `+index+` ON `+table+` (source, idp_sid, idp_sub)`); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate key name") {
				return fmt.Errorf("index %s IdP session identity: %w", session.table, err)
			}
		} else if _, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS `+index+` ON `+table+` (source, idp_sid, idp_sub)`); err != nil {
			return fmt.Errorf("index %s IdP session identity: %w", session.table, err)
		}
	}
	return nil
}
