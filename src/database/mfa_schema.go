package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/go-sql-driver/mysql"
)

var remoteMFAIndexTargetPattern = regexp.MustCompile(`(?i)^CREATE\s+(?:UNIQUE\s+)?INDEX(?:\s+IF\s+NOT\s+EXISTS)?\s+[^\s]+\s+ON\s+([A-Za-z_][A-Za-z0-9_]*)`)
var mssqlMFAReferencePattern = regexp.MustCompile(`(?i)\b(FROM|UPDATE|INTO|ALTER\s+TABLE|JOIN|REFERENCES|ON)\s+((?:usr|admin)_[A-Za-z0-9_]+)\b`)

type mfaSQLRunner interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func mfaBooleanPredicate(dialect, column string, value bool) string {
	if strings.EqualFold(dialect, "postgres") || strings.EqualFold(dialect, "postgresql") {
		if value {
			return column + " IS TRUE"
		}
		return column + " IS FALSE"
	}
	if value {
		return column + " <> 0"
	}
	return column + " = 0"
}

func resolveRemoteTableReferences(dialect, statement string) (string, error) {
	return ResolveSQLTableNames(dialect, statement)
}

func resolveRemoteSchemaStatement(dialect, statement string, args []any) (string, error) {
	resolved, err := resolveRemoteTableReferences(dialect, statement)
	if err != nil {
		return "", err
	}
	if len(args) > 0 {
		resolved = BindSQLPlaceholders(dialect, resolved)
	}
	return resolved, nil
}

func execRemoteSchema(ctx context.Context, db schemaDB, dialect, statement string, args ...any) (sql.Result, error) {
	resolved, err := resolveRemoteSchemaStatement(dialect, statement, args)
	if err != nil {
		return nil, err
	}
	result, err := db.ExecContext(ctx, resolved, args...)
	if err != nil && isAddColumnStatement(statement) && isMySQLDuplicateColumnError(dialect, err) {
		return schemaNoopResult{}, nil
	}
	return result, err
}

func isAddColumnStatement(statement string) bool {
	upper := strings.ToUpper(strings.TrimSpace(statement))
	return strings.HasPrefix(upper, "ALTER TABLE ") && strings.Contains(upper, " ADD COLUMN ")
}

func isMySQLDuplicateColumnError(dialect string, err error) bool {
	if !strings.EqualFold(strings.TrimSpace(dialect), "mysql") && !strings.EqualFold(strings.TrimSpace(dialect), "mariadb") {
		return false
	}
	var mysqlError *mysql.MySQLError
	return errors.As(err, &mysqlError) && mysqlError.Number == 1060
}

type schemaNoopResult struct{}

func (schemaNoopResult) LastInsertId() (int64, error) { return 0, nil }
func (schemaNoopResult) RowsAffected() (int64, error) { return 0, nil }

func queryRemoteSchema(ctx context.Context, db schemaDB, dialect, statement string, args ...any) (*sql.Rows, error) {
	resolved, err := resolveRemoteSchemaStatement(dialect, statement, args)
	if err != nil {
		return nil, err
	}
	return db.QueryContext(ctx, resolved, args...)
}

func queryRowRemoteSchema(ctx context.Context, db schemaDB, dialect, statement string, args ...any) *sql.Row {
	resolved, _ := resolveRemoteSchemaStatement(dialect, statement, args)
	return db.QueryRowContext(ctx, resolved, args...)
}

func execMFASchemaStatement(ctx context.Context, db schemaDB, dialect, statement string, args ...any) error {
	_, err := execMFASQL(ctx, db, dialect, statement, args...)
	return err
}

func execMFASQL(ctx context.Context, db mfaSQLRunner, dialect, statement string, args ...any) (sql.Result, error) {
	statement = resolveMFASQLStatement(dialect, statement)
	return db.ExecContext(ctx, statement, args...)
}

func queryMFASQL(ctx context.Context, db mfaSQLRunner, dialect, statement string, args ...any) (*sql.Rows, error) {
	statement = resolveMFASQLStatement(dialect, statement)
	return db.QueryContext(ctx, statement, args...)
}

func queryRowMFASQL(ctx context.Context, db mfaSQLRunner, dialect, statement string, args ...any) *sql.Row {
	statement = resolveMFASQLStatement(dialect, statement)
	return db.QueryRowContext(ctx, statement, args...)
}

func resolveMFASQLStatement(dialect, statement string) string {
	if dialect != "sqlite" {
		if resolved, err := resolveRemoteTableReferences(dialect, statement); err == nil {
			statement = resolved
		}
		if dialect == "mssql" {
			statement = mssqlMFAReferencePattern.ReplaceAllString(statement, "$1 dbo.[$2]")
		}
	}
	return statement
}

func ensureMFASchema(ctx context.Context, db schemaDB, dialect string) error {
	var statements []string
	switch dialect {
	case "sqlite":
		statements = make([]string, 0, len(sqliteMFASchema))
		for _, statement := range sqliteMFASchema {
			if !isLegacyPrefixedMFADefinition(statement) {
				statements = append(statements, statement)
			}
		}
	case "postgres":
		statements = postgresMFASchema
	case "mysql":
		statements = mysqlMFASchema
	case "mssql":
		var err error
		remoteStatements := make([]string, 0, len(mysqlMFASchema))
		for _, statement := range mysqlMFASchema {
			if !isLegacyPrefixedMFADefinition(statement) {
				remoteStatements = append(remoteStatements, statement)
			}
		}
		statements, err = buildMSSQLSchema(remoteStatements)
		if err != nil {
			return fmt.Errorf("build SQL Server MFA schema: %w", err)
		}
	default:
		return fmt.Errorf("unsupported MFA schema dialect %q", dialect)
	}
	indexes := make([]string, 0)
	for _, statement := range statements {
		if (dialect == "postgres" || dialect == "mysql") && isLegacyPrefixedMFADefinition(statement) {
			continue
		}
		if isMFAIndexStatement(statement) {
			indexes = append(indexes, statement)
			continue
		}
		if dialect == "sqlite" {
			sqliteDB, ok := db.(*sql.DB)
			if !ok {
				return fmt.Errorf("SQLite MFA migration requires a database handle")
			}
			attached, err := SQLiteUsersDatabaseAttached(ctx, sqliteDB)
			if err != nil {
				return err
			}
			if attached {
				statement, err = routeSQLiteMigration(statement)
				if err != nil {
					return fmt.Errorf("route MFA migration: %w", err)
				}
			}
		}
		if err := execMFASchemaStatement(ctx, db, dialect, statement); err != nil {
			return fmt.Errorf("create MFA schema: %w\nSQL: %s", err, statement)
		}
	}
	if err := migrateLegacyUserMFASchema(ctx, db, dialect); err != nil {
		return err
	}
	for _, statement := range indexes {
		if dialect == "sqlite" {
			sqliteDB, ok := db.(*sql.DB)
			if !ok {
				return fmt.Errorf("SQLite MFA migration requires a database handle")
			}
			attached, err := SQLiteUsersDatabaseAttached(ctx, sqliteDB)
			if err != nil {
				return err
			}
			if attached {
				statement, err = routeSQLiteMigration(statement)
				if err != nil {
					return fmt.Errorf("route MFA index migration: %w", err)
				}
			}
		}
		if err := execMFASchemaStatement(ctx, db, dialect, statement); err != nil {
			return fmt.Errorf("create MFA index: %w\nSQL: %s", err, statement)
		}
	}
	return nil
}

func isMFAIndexStatement(statement string) bool {
	upper := strings.ToUpper(strings.TrimSpace(statement))
	return strings.HasPrefix(upper, "CREATE INDEX ") || strings.HasPrefix(upper, "CREATE UNIQUE INDEX ") || strings.Contains(upper, " CREATE INDEX ") || strings.Contains(upper, " CREATE UNIQUE INDEX ")
}

func isLegacyPrefixedMFADefinition(statement string) bool {
	upper := strings.ToUpper(strings.TrimSpace(statement))
	if strings.HasPrefix(upper, "CREATE TABLE IF NOT EXISTS ") {
		table := strings.Fields(strings.TrimPrefix(strings.TrimSpace(statement), "CREATE TABLE IF NOT EXISTS "))[0]
		return strings.HasPrefix(strings.ToLower(table), "usr_")
	}
	if match := remoteMFAIndexTargetPattern.FindStringSubmatch(strings.TrimSpace(statement)); match != nil {
		return strings.HasPrefix(strings.ToLower(match[1]), "usr_")
	}
	return false
}

var sqliteMFASchema = []string{
	`CREATE TABLE IF NOT EXISTS totp_secrets (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_type TEXT NOT NULL,
		user_id INTEGER NOT NULL,
		secret TEXT NOT NULL,
		state TEXT NOT NULL DEFAULT 'pending_setup' CHECK (state IN ('pending_setup', 'pending_ack', 'active')),
		pending_expires_at INTEGER,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		last_used INTEGER
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_totp_user ON totp_secrets(user_type, user_id)`,
	`CREATE TABLE IF NOT EXISTS usr_totp_secrets (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL UNIQUE,
		secret TEXT NOT NULL,
		state TEXT NOT NULL DEFAULT 'pending_setup' CHECK (state IN ('pending_setup', 'pending_ack', 'active')),
		pending_expires_at INTEGER,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		last_used INTEGER
	)`,
	`CREATE TABLE IF NOT EXISTS passkeys (
		id TEXT PRIMARY KEY,
		credential_id TEXT NOT NULL UNIQUE,
		user_type TEXT NOT NULL,
		user_id INTEGER NOT NULL,
		rp_id TEXT NOT NULL DEFAULT '',
		name TEXT NOT NULL,
		public_key TEXT NOT NULL,
		credential_json TEXT NOT NULL DEFAULT '',
		sign_count INTEGER NOT NULL DEFAULT 0,
		transports TEXT,
		aaguid TEXT,
		state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack', 'active')),
		pending_expires_at INTEGER,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		last_used INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_type, user_id)`,
	`CREATE TABLE IF NOT EXISTS usr_passkeys (
		id TEXT PRIMARY KEY,
		credential_id TEXT NOT NULL UNIQUE,
		user_id INTEGER NOT NULL,
		rp_id TEXT NOT NULL DEFAULT '',
		name TEXT NOT NULL,
		public_key TEXT NOT NULL,
		credential_json TEXT NOT NULL DEFAULT '',
		sign_count INTEGER NOT NULL DEFAULT 0,
		transports TEXT,
		aaguid TEXT,
		state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack', 'active')),
		pending_expires_at INTEGER,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		last_used INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_usr_passkeys_user ON usr_passkeys(user_id)`,
	`CREATE TABLE IF NOT EXISTS webauthn_challenges (
		id TEXT PRIMARY KEY,
		purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'reauth')),
		user_type TEXT,
		user_id INTEGER,
		binding TEXT,
		challenge TEXT NOT NULL,
		rp_id TEXT NOT NULL,
		origin TEXT NOT NULL,
		session_data TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		used_at INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at)`,
	`CREATE TABLE IF NOT EXISTS usr_webauthn_challenges (
		id TEXT PRIMARY KEY,
		purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'reauth')),
		user_id INTEGER,
		binding TEXT,
		challenge TEXT NOT NULL,
		rp_id TEXT NOT NULL,
		origin TEXT NOT NULL,
		session_data TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		used_at INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_usr_webauthn_challenges_expires ON usr_webauthn_challenges(expires_at)`,
	`CREATE TABLE IF NOT EXISTS recovery_keys (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_type TEXT NOT NULL,
		user_id INTEGER NOT NULL,
		set_id TEXT NOT NULL,
		key_hash TEXT NOT NULL UNIQUE,
		state TEXT NOT NULL DEFAULT 'pending_ack' CHECK (state IN ('pending_ack', 'active')),
		used_at INTEGER,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,
	`CREATE INDEX IF NOT EXISTS idx_recovery_keys_user ON recovery_keys(user_type, user_id, set_id)`,
	`CREATE TABLE IF NOT EXISTS usr_recovery_keys (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		set_id TEXT NOT NULL,
		key_hash TEXT NOT NULL UNIQUE,
		state TEXT NOT NULL DEFAULT 'pending_ack' CHECK (state IN ('pending_ack', 'active')),
		used_at INTEGER,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,
	`CREATE INDEX IF NOT EXISTS idx_usr_recovery_keys_user ON usr_recovery_keys(user_id, set_id)`,
	`CREATE TABLE IF NOT EXISTS recovery_acknowledgements (
		id_hash TEXT PRIMARY KEY,
		user_type TEXT NOT NULL,
		user_id INTEGER NOT NULL,
		credential_kind TEXT NOT NULL CHECK (credential_kind IN ('totp', 'passkey')),
		credential_id TEXT NOT NULL,
		set_id TEXT NOT NULL,
		set_digest TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		used_at INTEGER
	)`,
	`CREATE TABLE IF NOT EXISTS usr_recovery_acknowledgements (
		id_hash TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		credential_kind TEXT NOT NULL CHECK (credential_kind IN ('totp', 'passkey')),
		credential_id TEXT NOT NULL,
		set_id TEXT NOT NULL,
		set_digest TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		used_at INTEGER
	)`,
	`CREATE TABLE IF NOT EXISTS webauthn_users (
		user_type TEXT NOT NULL,
		user_id INTEGER NOT NULL,
		rp_id TEXT NOT NULL,
		user_handle TEXT NOT NULL,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		PRIMARY KEY (user_type, user_id, rp_id),
		UNIQUE (rp_id, user_handle)
	)`,
	`CREATE TABLE IF NOT EXISTS usr_webauthn_users (
		user_id INTEGER NOT NULL,
		rp_id TEXT NOT NULL,
		user_handle TEXT NOT NULL,
		PRIMARY KEY (user_id, rp_id),
		UNIQUE (rp_id, user_handle)
	)`,
}

var postgresMFASchema = []string{
	`CREATE TABLE IF NOT EXISTS totp_secrets (id BIGSERIAL PRIMARY KEY, user_type TEXT NOT NULL, user_id BIGINT NOT NULL, secret TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending_setup' CHECK (state IN ('pending_setup', 'pending_ack', 'active')), pending_expires_at BIGINT, created_at BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM NOW())::BIGINT), last_used BIGINT)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_totp_user ON totp_secrets(user_type, user_id)`,
	`CREATE TABLE IF NOT EXISTS usr_totp_secrets (id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL UNIQUE, secret TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending_setup' CHECK (state IN ('pending_setup', 'pending_ack', 'active')), pending_expires_at BIGINT, created_at BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM NOW())::BIGINT), last_used BIGINT)`,
	`CREATE TABLE IF NOT EXISTS passkeys (id TEXT PRIMARY KEY, credential_id TEXT NOT NULL UNIQUE, user_type TEXT NOT NULL, user_id BIGINT NOT NULL, rp_id TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, public_key TEXT NOT NULL, credential_json TEXT NOT NULL DEFAULT '', sign_count BIGINT NOT NULL DEFAULT 0, transports TEXT, aaguid TEXT, state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack', 'active')), pending_expires_at BIGINT, created_at BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM NOW())::BIGINT), last_used BIGINT)`,
	`CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_type, user_id)`,
	`CREATE TABLE IF NOT EXISTS usr_passkeys (id TEXT PRIMARY KEY, credential_id TEXT NOT NULL UNIQUE, user_id BIGINT NOT NULL, rp_id TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, public_key TEXT NOT NULL, credential_json TEXT NOT NULL DEFAULT '', sign_count BIGINT NOT NULL DEFAULT 0, transports TEXT, aaguid TEXT, state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack', 'active')), pending_expires_at BIGINT, created_at BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM NOW())::BIGINT), last_used BIGINT)`,
	`CREATE INDEX IF NOT EXISTS idx_usr_passkeys_user ON usr_passkeys(user_id)`,
	`CREATE TABLE IF NOT EXISTS webauthn_challenges (id TEXT PRIMARY KEY, purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'reauth')), user_type TEXT, user_id BIGINT, binding TEXT, challenge TEXT NOT NULL, rp_id TEXT NOT NULL, origin TEXT NOT NULL, session_data TEXT NOT NULL, expires_at BIGINT NOT NULL, used_at BIGINT)`,
	`CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at)`,
	`CREATE TABLE IF NOT EXISTS usr_webauthn_challenges (id TEXT PRIMARY KEY, purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'reauth')), user_id BIGINT, binding TEXT, challenge TEXT NOT NULL, rp_id TEXT NOT NULL, origin TEXT NOT NULL, session_data TEXT NOT NULL, expires_at BIGINT NOT NULL, used_at BIGINT)`,
	`CREATE INDEX IF NOT EXISTS idx_usr_webauthn_challenges_expires ON usr_webauthn_challenges(expires_at)`,
	`CREATE TABLE IF NOT EXISTS recovery_keys (id BIGSERIAL PRIMARY KEY, user_type TEXT NOT NULL, user_id BIGINT NOT NULL, set_id TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE, state TEXT NOT NULL DEFAULT 'pending_ack' CHECK (state IN ('pending_ack', 'active')), used_at BIGINT, created_at BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM NOW())::BIGINT))`,
	`CREATE INDEX IF NOT EXISTS idx_recovery_keys_user ON recovery_keys(user_type, user_id, set_id)`,
	`CREATE TABLE IF NOT EXISTS usr_recovery_keys (id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL, set_id TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE, state TEXT NOT NULL DEFAULT 'pending_ack' CHECK (state IN ('pending_ack', 'active')), used_at BIGINT, created_at BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM NOW())::BIGINT))`,
	`CREATE INDEX IF NOT EXISTS idx_usr_recovery_keys_user ON usr_recovery_keys(user_id, set_id)`,
	`CREATE TABLE IF NOT EXISTS recovery_acknowledgements (id_hash TEXT PRIMARY KEY, user_type TEXT NOT NULL, user_id BIGINT NOT NULL, credential_kind TEXT NOT NULL CHECK (credential_kind IN ('totp', 'passkey')), credential_id TEXT NOT NULL, set_id TEXT NOT NULL, set_digest TEXT NOT NULL, expires_at BIGINT NOT NULL, used_at BIGINT)`,
	`CREATE TABLE IF NOT EXISTS usr_recovery_acknowledgements (id_hash TEXT PRIMARY KEY, user_id BIGINT NOT NULL, credential_kind TEXT NOT NULL CHECK (credential_kind IN ('totp', 'passkey')), credential_id TEXT NOT NULL, set_id TEXT NOT NULL, set_digest TEXT NOT NULL, expires_at BIGINT NOT NULL, used_at BIGINT)`,
	`CREATE TABLE IF NOT EXISTS webauthn_users (user_type TEXT NOT NULL, user_id BIGINT NOT NULL, rp_id TEXT NOT NULL, user_handle TEXT NOT NULL UNIQUE, created_at BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM NOW())::BIGINT), PRIMARY KEY (user_type, user_id, rp_id))`,
	`CREATE TABLE IF NOT EXISTS usr_webauthn_users (user_id BIGINT NOT NULL, rp_id TEXT NOT NULL, user_handle TEXT NOT NULL, PRIMARY KEY (user_id, rp_id), UNIQUE (rp_id, user_handle))`,
}

var mysqlMFASchema = []string{
	`CREATE TABLE IF NOT EXISTS totp_secrets (id BIGINT AUTO_INCREMENT PRIMARY KEY, user_type VARCHAR(16) NOT NULL, user_id BIGINT NOT NULL, secret TEXT NOT NULL, state VARCHAR(32) NOT NULL DEFAULT 'pending_setup', pending_expires_at BIGINT, created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()), last_used BIGINT, UNIQUE KEY idx_totp_user (user_type, user_id), CHECK (state IN ('pending_setup', 'pending_ack', 'active')))`,
	`CREATE TABLE IF NOT EXISTS usr_totp_secrets (id BIGINT AUTO_INCREMENT PRIMARY KEY, user_id BIGINT NOT NULL UNIQUE, secret TEXT NOT NULL, state VARCHAR(32) NOT NULL DEFAULT 'pending_setup', pending_expires_at BIGINT, created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()), last_used BIGINT, CHECK (state IN ('pending_setup', 'pending_ack', 'active')))`,
	`CREATE TABLE IF NOT EXISTS passkeys (id VARCHAR(128) PRIMARY KEY, credential_id VARCHAR(2048) CHARACTER SET ascii NOT NULL UNIQUE, user_type VARCHAR(16) NOT NULL, user_id BIGINT NOT NULL, rp_id VARCHAR(255) NOT NULL DEFAULT '', name TEXT NOT NULL, public_key TEXT NOT NULL, credential_json MEDIUMTEXT NOT NULL, sign_count BIGINT NOT NULL DEFAULT 0, transports TEXT, aaguid VARCHAR(64), state VARCHAR(32) NOT NULL DEFAULT 'active', pending_expires_at BIGINT, created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()), last_used BIGINT, KEY idx_passkeys_user (user_type, user_id), CHECK (state IN ('pending_ack', 'active')))`,
	`CREATE TABLE IF NOT EXISTS usr_passkeys (id VARCHAR(128) PRIMARY KEY, credential_id VARCHAR(2048) CHARACTER SET ascii NOT NULL UNIQUE, user_id BIGINT NOT NULL, rp_id VARCHAR(255) NOT NULL DEFAULT '', name TEXT NOT NULL, public_key TEXT NOT NULL, credential_json MEDIUMTEXT NOT NULL, sign_count BIGINT NOT NULL DEFAULT 0, transports TEXT, aaguid VARCHAR(64), state VARCHAR(32) NOT NULL DEFAULT 'active', pending_expires_at BIGINT, created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()), last_used BIGINT, KEY idx_usr_passkeys_user (user_id), CHECK (state IN ('pending_ack', 'active')))`,
	`CREATE TABLE IF NOT EXISTS webauthn_challenges (id VARCHAR(128) PRIMARY KEY, purpose VARCHAR(16) NOT NULL, user_type VARCHAR(16), user_id BIGINT, binding VARCHAR(128), challenge TEXT NOT NULL, rp_id TEXT NOT NULL, origin TEXT NOT NULL, session_data MEDIUMTEXT NOT NULL, expires_at BIGINT NOT NULL, used_at BIGINT, KEY idx_webauthn_challenges_expires (expires_at), CHECK (purpose IN ('register', 'login', 'reauth')))`,
	`CREATE TABLE IF NOT EXISTS usr_webauthn_challenges (id VARCHAR(128) PRIMARY KEY, purpose VARCHAR(16) NOT NULL, user_id BIGINT, binding VARCHAR(128), challenge TEXT NOT NULL, rp_id TEXT NOT NULL, origin TEXT NOT NULL, session_data MEDIUMTEXT NOT NULL, expires_at BIGINT NOT NULL, used_at BIGINT, KEY idx_usr_webauthn_challenges_expires (expires_at), CHECK (purpose IN ('register', 'login', 'reauth')))`,
	`CREATE TABLE IF NOT EXISTS recovery_keys (id BIGINT AUTO_INCREMENT PRIMARY KEY, user_type VARCHAR(16) NOT NULL, user_id BIGINT NOT NULL, set_id VARCHAR(128) NOT NULL, key_hash CHAR(64) NOT NULL UNIQUE, state VARCHAR(16) NOT NULL DEFAULT 'pending_ack', used_at BIGINT, created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()), KEY idx_recovery_keys_user (user_type, user_id, set_id), CHECK (state IN ('pending_ack', 'active')))`,
	`CREATE TABLE IF NOT EXISTS usr_recovery_keys (id BIGINT AUTO_INCREMENT PRIMARY KEY, user_id BIGINT NOT NULL, set_id VARCHAR(128) NOT NULL, key_hash CHAR(64) NOT NULL UNIQUE, state VARCHAR(16) NOT NULL DEFAULT 'pending_ack', used_at BIGINT, created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()), KEY idx_usr_recovery_keys_user (user_id, set_id), CHECK (state IN ('pending_ack', 'active')))`,
	`CREATE TABLE IF NOT EXISTS recovery_acknowledgements (id_hash CHAR(64) PRIMARY KEY, user_type VARCHAR(16) NOT NULL, user_id BIGINT NOT NULL, credential_kind VARCHAR(16) NOT NULL, credential_id VARCHAR(128) NOT NULL, set_id VARCHAR(128) NOT NULL, set_digest CHAR(64) NOT NULL, expires_at BIGINT NOT NULL, used_at BIGINT, CHECK (credential_kind IN ('totp', 'passkey')))`,
	`CREATE TABLE IF NOT EXISTS usr_recovery_acknowledgements (id_hash CHAR(64) PRIMARY KEY, user_id BIGINT NOT NULL, credential_kind VARCHAR(16) NOT NULL, credential_id VARCHAR(128) NOT NULL, set_id VARCHAR(128) NOT NULL, set_digest CHAR(64) NOT NULL, expires_at BIGINT NOT NULL, used_at BIGINT, CHECK (credential_kind IN ('totp', 'passkey')))`,
	`CREATE TABLE IF NOT EXISTS webauthn_users (user_type VARCHAR(16) NOT NULL, user_id BIGINT NOT NULL, rp_id VARCHAR(255) NOT NULL, user_handle VARCHAR(255) NOT NULL UNIQUE, created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()), PRIMARY KEY (user_type, user_id, rp_id))`,
	`CREATE TABLE IF NOT EXISTS usr_webauthn_users (user_id BIGINT NOT NULL, rp_id VARCHAR(255) NOT NULL, user_handle VARCHAR(255) NOT NULL, PRIMARY KEY (user_id, rp_id), UNIQUE KEY idx_usr_webauthn_user_handle (rp_id, user_handle))`,
}
