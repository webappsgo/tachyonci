package database

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"
)

type mfaMigrationEncryptionKeyContextKey struct{}

// WithMFAMigrationEncryptionKey makes the configured at-rest key available to
// startup MFA adoption migrations without storing it in database settings.
func WithMFAMigrationEncryptionKey(ctx context.Context, encryptionKey string) context.Context {
	return context.WithValue(ctx, mfaMigrationEncryptionKeyContextKey{}, encryptionKey)
}

func encryptLegacyTOTPSecret(ctx context.Context, secret string) (string, error) {
	if secret == "" || strings.HasPrefix(secret, "enc:v1:") {
		return secret, nil
	}
	if legacyCiphertext, err := base64.StdEncoding.DecodeString(secret); err == nil && len(legacyCiphertext) >= 28 {
		return "enc:v1:" + secret, nil
	}
	keyText, _ := ctx.Value(mfaMigrationEncryptionKeyContextKey{}).(string)
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(keyText))
	if err != nil || len(key) != 32 {
		return "", fmt.Errorf("legacy TOTP plaintext cannot be migrated without the configured 32-byte security encryption key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("initialize legacy TOTP encryption: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("initialize legacy TOTP encryption: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate legacy TOTP encryption nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(secret), nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func migrateLegacyRemoteUserTOTP(ctx context.Context, db schemaDB, dialect string) error {
	if dialect == "sqlite" {
		return nil
	}
	columns, exists, err := mfaTableColumns(ctx, db, dialect, "usr_totp_secrets")
	if err != nil || !exists || !columns["user_id"] || !columns["secret"] {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := queryMFASQL(ctx, tx, dialect, `SELECT user_id, secret FROM usr_totp_secrets WHERE user_type = 'user' AND secret <> ''`)
	if err != nil {
		return err
	}
	type legacyTOTPSecret struct {
		userID int64
		secret string
	}
	var records []legacyTOTPSecret
	for rows.Next() {
		var record legacyTOTPSecret
		if err := rows.Scan(&record.userID, &record.secret); err != nil {
			_ = rows.Close()
			return err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, record := range records {
		secret, err := encryptLegacyTOTPSecret(ctx, record.secret)
		if err != nil {
			return fmt.Errorf("encrypt legacy user TOTP for user %d: %w", record.userID, err)
		}
		if secret == record.secret {
			continue
		}
		query := bindMFASQL(`UPDATE usr_totp_secrets SET secret = ? WHERE user_type = 'user' AND user_id = ?`, dialect)
		if _, err := execMFASQL(ctx, tx, dialect, query, secret, record.userID); err != nil {
			return fmt.Errorf("update legacy user TOTP for user %d: %w", record.userID, err)
		}
	}
	return tx.Commit()
}

func migrateLegacyUserMFASchema(ctx context.Context, db schemaDB, dialect string) error {
	if dialect == "sqlite" {
		return migrateLegacySQLiteUserMFASchema(ctx, db)
	}
	definitions := map[string][]string{
		"usr_totp_secrets": {
			"user_type TEXT NOT NULL DEFAULT 'user'", "id INTEGER", "state TEXT NOT NULL DEFAULT 'pending_setup'", "pending_expires_at INTEGER",
			"created_at INTEGER NOT NULL DEFAULT 0", "last_used INTEGER",
		},
		"usr_passkeys": {
			"user_type TEXT NOT NULL DEFAULT 'user'", "id TEXT", "public_key TEXT NOT NULL DEFAULT ''", "sign_count INTEGER NOT NULL DEFAULT 0",
			"transports TEXT", "aaguid TEXT", "state TEXT NOT NULL DEFAULT 'active'", "pending_expires_at INTEGER",
		},
		"usr_webauthn_challenges": {
			"user_type TEXT", "id TEXT", "binding TEXT", "challenge TEXT NOT NULL DEFAULT ''", "origin TEXT NOT NULL DEFAULT ''", "used_at INTEGER",
		},
		"usr_recovery_keys":             {"user_type TEXT NOT NULL DEFAULT 'user'"},
		"usr_recovery_acknowledgements": {"user_type TEXT NOT NULL DEFAULT 'user'", "set_digest TEXT NOT NULL DEFAULT ''"},
		"usr_webauthn_users":            {"user_type TEXT NOT NULL DEFAULT 'user'", "created_at BIGINT NOT NULL DEFAULT 0"},
	}
	switch dialect {
	case "mysql":
		definitions["usr_totp_secrets"] = []string{
			"user_type VARCHAR(16) NOT NULL DEFAULT 'user'", "id BIGINT", "state VARCHAR(32) NOT NULL DEFAULT 'pending_setup'", "pending_expires_at BIGINT",
			"created_at BIGINT NOT NULL DEFAULT 0", "last_used BIGINT",
		}
		definitions["usr_passkeys"] = []string{
			"user_type VARCHAR(16) NOT NULL DEFAULT 'user'", "id VARCHAR(128)", "public_key VARCHAR(4096) NOT NULL DEFAULT ''", "sign_count BIGINT NOT NULL DEFAULT 0",
			"transports TEXT", "aaguid VARCHAR(64)", "state VARCHAR(32) NOT NULL DEFAULT 'active'", "pending_expires_at BIGINT",
		}
		definitions["usr_webauthn_challenges"] = []string{
			"user_type VARCHAR(16) NULL", "id VARCHAR(128)", "binding VARCHAR(128)", "challenge VARCHAR(2048) NOT NULL DEFAULT ''", "origin VARCHAR(512) NOT NULL DEFAULT ''", "used_at BIGINT",
		}
		definitions["usr_recovery_keys"] = []string{"user_type VARCHAR(16) NOT NULL DEFAULT 'user'"}
		definitions["usr_recovery_acknowledgements"] = []string{"user_type VARCHAR(16) NOT NULL DEFAULT 'user'", "set_digest CHAR(64) NOT NULL DEFAULT ''"}
		definitions["usr_webauthn_users"] = []string{"user_type VARCHAR(16) NOT NULL DEFAULT 'user'", "created_at BIGINT NOT NULL DEFAULT 0"}
	case "mssql":
		definitions["usr_totp_secrets"] = []string{
			"user_type NVARCHAR(16) NOT NULL DEFAULT N'user'", "id BIGINT", "state NVARCHAR(32) NOT NULL DEFAULT N'pending_setup'", "pending_expires_at BIGINT",
			"created_at BIGINT NOT NULL DEFAULT 0", "last_used BIGINT",
		}
		definitions["usr_passkeys"] = []string{
			"user_type NVARCHAR(16) NOT NULL DEFAULT N'user'", "id NVARCHAR(128)", "public_key NVARCHAR(MAX) NOT NULL DEFAULT N''", "sign_count BIGINT NOT NULL DEFAULT 0",
			"transports NVARCHAR(MAX)", "aaguid NVARCHAR(64)", "state NVARCHAR(32) NOT NULL DEFAULT 'active'", "pending_expires_at BIGINT",
		}
		definitions["usr_webauthn_challenges"] = []string{
			"user_type NVARCHAR(16) NULL", "id NVARCHAR(128)", "binding NVARCHAR(128)", "challenge NVARCHAR(MAX) NOT NULL DEFAULT N''", "origin NVARCHAR(512) NOT NULL DEFAULT N''", "used_at BIGINT",
		}
		definitions["usr_recovery_keys"] = []string{"user_type NVARCHAR(16) NOT NULL DEFAULT N'user'"}
		definitions["usr_recovery_acknowledgements"] = []string{"user_type NVARCHAR(16) NOT NULL DEFAULT N'user'", "set_digest CHAR(64) NOT NULL DEFAULT ''"}
		definitions["usr_webauthn_users"] = []string{"user_type NVARCHAR(16) NOT NULL DEFAULT N'user'", "created_at BIGINT NOT NULL DEFAULT 0"}
	case "postgres":
		definitions["usr_totp_secrets"] = []string{
			"user_type TEXT NOT NULL DEFAULT 'user'", "id BIGINT", "state TEXT NOT NULL DEFAULT 'pending_setup'", "pending_expires_at BIGINT",
			"created_at BIGINT NOT NULL DEFAULT 0", "last_used BIGINT",
		}
		definitions["usr_passkeys"] = []string{
			"user_type TEXT NOT NULL DEFAULT 'user'", "id TEXT", "public_key TEXT NOT NULL DEFAULT ''", "sign_count BIGINT NOT NULL DEFAULT 0",
			"transports TEXT", "aaguid TEXT", "state TEXT NOT NULL DEFAULT 'active'", "pending_expires_at BIGINT",
		}
		definitions["usr_webauthn_challenges"] = []string{
			"user_type TEXT", "id TEXT", "binding TEXT", "challenge TEXT NOT NULL DEFAULT ''", "origin TEXT NOT NULL DEFAULT ''", "used_at BIGINT",
		}
		definitions["usr_recovery_keys"] = []string{"user_type TEXT NOT NULL DEFAULT 'user'"}
		definitions["usr_recovery_acknowledgements"] = []string{"user_type TEXT NOT NULL DEFAULT 'user'", "set_digest TEXT NOT NULL DEFAULT ''"}
		definitions["usr_webauthn_users"] = []string{"user_type TEXT NOT NULL DEFAULT 'user'", "created_at BIGINT NOT NULL DEFAULT 0"}
	}
	if dialect == "sqlite" {
		delete(definitions, "usr_totp_secrets")
		delete(definitions, "usr_passkeys")
		delete(definitions, "usr_webauthn_challenges")
		delete(definitions, "usr_recovery_keys")
		delete(definitions, "usr_recovery_acknowledgements")
		delete(definitions, "usr_webauthn_users")
		definitions["recovery_acknowledgements"] = []string{"set_digest TEXT NOT NULL DEFAULT ''"}
	}

	for table, columns := range definitions {
		known, exists, err := mfaTableColumns(ctx, db, dialect, table)
		if err != nil {
			return fmt.Errorf("inspect %s schema: %w", table, err)
		}
		if !exists {
			continue
		}
		for _, definition := range columns {
			name := strings.Fields(definition)[0]
			if known[name] {
				continue
			}
			addColumn := " ADD COLUMN "
			if dialect == "mssql" || dialect == "sqlserver" {
				addColumn = " ADD "
			}
			statement := "ALTER TABLE " + table + addColumn + definition
			if err := execMFASchemaStatement(ctx, db, dialect, statement); err != nil {
				return fmt.Errorf("add canonical %s.%s column: %w", table, name, err)
			}
			known[name] = true
		}
	}

	acknowledgementTable := "recovery_acknowledgements"
	if dialect != "sqlite" {
		acknowledgementTable = "usr_recovery_acknowledgements"
	}
	acknowledgementColumns, acknowledgementExists, err := mfaTableColumns(ctx, db, dialect, acknowledgementTable)
	if err != nil {
		return fmt.Errorf("inspect recovery acknowledgement digest columns: %w", err)
	}
	if acknowledgementExists && acknowledgementColumns["set_hash"] && acknowledgementColumns["set_digest"] {
		physicalTable := acknowledgementTable
		if dialect == "mssql" {
			physicalTable, err = resolveMSSQLTableName(acknowledgementTable)
			if err != nil {
				return err
			}
		}
		statement := "UPDATE " + physicalTable + " SET set_digest = set_hash WHERE set_digest = '' AND set_hash <> ''"
		if err := execMFASchemaStatement(ctx, db, dialect, statement); err != nil {
			return fmt.Errorf("preserve legacy recovery acknowledgement digests: %w", err)
		}
	}
	if err := migrateLegacyRemoteUserTOTP(ctx, db, dialect); err != nil {
		return fmt.Errorf("migrate remote legacy user TOTP encryption: %w", err)
	}

	if columns, exists, err := mfaTableColumns(ctx, db, dialect, "usr_totp_secrets"); err != nil {
		return fmt.Errorf("inspect legacy user TOTP schema: %w", err)
	} else if exists && columns["pending_secret"] && columns["enabled"] && columns["recovery_acknowledged"] {
		now := time.Now().UTC().Unix()
		enabled := mfaBooleanPredicate(dialect, "enabled", true)
		disabled := mfaBooleanPredicate(dialect, "enabled", false)
		acknowledged := mfaBooleanPredicate(dialect, "recovery_acknowledged", true)
		pendingExpiryPlaceholder := "?"
		createdAtPlaceholder := "?"
		if dialect == "postgres" {
			pendingExpiryPlaceholder = "CAST($1 AS BIGINT)"
			createdAtPlaceholder = "CAST($2 AS BIGINT)"
		}
		query := fmt.Sprintf(`UPDATE usr_totp_secrets
			SET secret = CASE WHEN %s AND pending_secret <> '' THEN pending_secret ELSE secret END,
				state = CASE
					WHEN %s AND %s THEN 'active'
					WHEN %s OR secret <> '' THEN 'pending_ack'
					ELSE 'pending_setup'
				END,
				pending_expires_at = CASE WHEN %s AND %s THEN NULL ELSE %s END,
				created_at = CASE WHEN created_at = 0 THEN %s ELSE created_at END
			WHERE user_type = 'user'`, disabled, enabled, acknowledged, enabled, enabled, acknowledged, pendingExpiryPlaceholder, createdAtPlaceholder)
		if err := execMFASchemaStatement(ctx, db, dialect, query, now+900, now); err != nil {
			return fmt.Errorf("migrate legacy user TOTP state: %w", err)
		}
	}

	if columns, exists, err := mfaTableColumns(ctx, db, dialect, "usr_passkeys"); err != nil {
		return fmt.Errorf("inspect legacy user passkey schema: %w", err)
	} else if exists && columns["credential_hash"] && columns["enabled"] {
		enabled := mfaBooleanPredicate(dialect, "enabled", true)
		pendingExpiryPlaceholder := "?"
		if dialect == "postgres" {
			pendingExpiryPlaceholder = "CAST($1 AS BIGINT)"
		}
		query := fmt.Sprintf(`UPDATE usr_passkeys SET id = COALESCE(id, credential_hash),
			state = CASE WHEN %s THEN 'active' ELSE 'pending_ack' END,
			pending_expires_at = CASE WHEN %s THEN NULL ELSE COALESCE(pending_expires_at, %s + 900) END
			WHERE user_type = 'user'`, enabled, enabled, pendingExpiryPlaceholder)
		if err := execMFASchemaStatement(ctx, db, dialect, query, time.Now().UTC().Unix()); err != nil {
			return fmt.Errorf("migrate legacy user passkey state: %w", err)
		}
	}

	if columns, exists, err := mfaTableColumns(ctx, db, dialect, "usr_webauthn_challenges"); err != nil {
		return fmt.Errorf("inspect legacy user WebAuthn challenges: %w", err)
	} else if exists && columns["challenge_hash"] {
		query := `UPDATE usr_webauthn_challenges SET id = COALESCE(id, challenge_hash), challenge = CASE WHEN challenge = '' THEN challenge_hash ELSE challenge END, used_at = COALESCE(used_at, expires_at), expires_at = 0`
		if err := execMFASchemaStatement(ctx, db, dialect, query); err != nil {
			return fmt.Errorf("expire legacy user WebAuthn challenges: %w", err)
		}
	}
	if err := normalizeRemoteMFAConstraints(ctx, db, dialect); err != nil {
		return fmt.Errorf("normalize account-kind MFA constraints: %w", err)
	}

	if err := migrateLegacyUserRecoveryData(ctx, db, dialect); err != nil {
		return fmt.Errorf("migrate legacy user recovery data: %w", err)
	}
	if err := migrateLegacyAdminMFAData(ctx, db, dialect); err != nil {
		return fmt.Errorf("migrate legacy administrator MFA data: %w", err)
	}

	switch dialect {
	case "mysql":
		if err := ensureMFAIndex(ctx, db, dialect, "usr_passkeys", "idx_usr_passkeys_canonical_id", "UNIQUE"); err != nil {
			return err
		}
		if err := ensureMFAIndex(ctx, db, dialect, "usr_webauthn_challenges", "idx_usr_webauthn_challenges_canonical_id", "UNIQUE"); err != nil {
			return err
		}
	case "mssql", "sqlserver":
		if err := ensureMFAIndex(ctx, db, dialect, "usr_passkeys", "idx_usr_passkeys_canonical_id", "MSSQL"); err != nil {
			return err
		}
		if err := ensureMFAIndex(ctx, db, dialect, "usr_webauthn_challenges", "idx_usr_webauthn_challenges_canonical_id", "MSSQL"); err != nil {
			return err
		}
	case "sqlite":
		return nil
	default:
		passkeyIndex := `CREATE UNIQUE INDEX IF NOT EXISTS idx_usr_passkeys_canonical_id ON usr_passkeys(id)`
		challengeIndex := `CREATE UNIQUE INDEX IF NOT EXISTS idx_usr_webauthn_challenges_canonical_id ON usr_webauthn_challenges(id)`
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
				passkeyIndex, err = routeSQLiteMigration(passkeyIndex)
				if err != nil {
					return err
				}
				challengeIndex, err = routeSQLiteMigration(challengeIndex)
				if err != nil {
					return err
				}
			}
		}
		if err := execMFASchemaStatement(ctx, db, dialect, passkeyIndex); err != nil {
			return fmt.Errorf("index canonical user passkey IDs: %w", err)
		}
		if err := execMFASchemaStatement(ctx, db, dialect, challengeIndex); err != nil {
			return fmt.Errorf("index canonical user WebAuthn challenge IDs: %w", err)
		}
	}
	return nil
}

func mfaTableColumns(ctx context.Context, db schemaDB, dialect, table string) (map[string]bool, bool, error) {
	columns := make(map[string]bool)
	var rows *sql.Rows
	var err error
	switch dialect {
	case "sqlite":
		schema := "main"
		if sqliteDB, ok := db.(*sql.DB); ok {
			attached, attachErr := SQLiteUsersDatabaseAttached(ctx, sqliteDB)
			if attachErr != nil {
				return nil, false, attachErr
			}
			if attached {
				schema = "users"
			}
		}
		rows, err = db.QueryContext(ctx, "PRAGMA "+schema+`.table_info("`+table+`")`)
	case "postgres":
		rows, err = db.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1`, table)
	case "mysql":
		rows, err = db.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?`, table)
	case "mssql", "sqlserver":
		rows, err = db.QueryContext(ctx, `SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = N'dbo' AND TABLE_NAME = @p1`, table)
	default:
		return nil, false, fmt.Errorf("unsupported dialect %q", dialect)
	}
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name string
		if dialect == "sqlite" {
			var sequence, notNull, primaryKey int
			var declaredType string
			var defaultValue sql.NullString
			if err := rows.Scan(&sequence, &name, &declaredType, &notNull, &defaultValue, &primaryKey); err != nil {
				return nil, false, err
			}
		} else if err := rows.Scan(&name); err != nil {
			return nil, false, err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return columns, len(columns) > 0, nil
}

func ensureMFAIndex(ctx context.Context, db schemaDB, dialect, table, index, kind string) error {
	var exists int
	query := `SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`
	args := []any{table, index}
	if kind == "MSSQL" {
		query = `SELECT COUNT(*) FROM sys.indexes WHERE name = @p1 AND object_id = OBJECT_ID(N'dbo.' + @p2)`
		args = []any{index, table}
	}
	err := db.QueryRowContext(ctx, query, args...).Scan(&exists)
	if err != nil {
		return fmt.Errorf("inspect index %s: %w", index, err)
	}
	if exists > 0 {
		return nil
	}
	create := "CREATE " + kind + " INDEX " + index + " ON " + table + "(id)"
	if kind == "MSSQL" {
		create = "CREATE UNIQUE INDEX [" + index + "] ON dbo.[" + table + "] ([id])"
	}
	if err := execMFASchemaStatement(ctx, db, dialect, create); err != nil {
		return fmt.Errorf("create index %s: %w", index, err)
	}
	return nil
}

func migrateLegacySQLiteUserMFASchema(ctx context.Context, db schemaDB) error {
	sqliteDB, ok := db.(*sql.DB)
	if !ok {
		return fmt.Errorf("SQLite legacy MFA migration requires a database handle")
	}
	schema := "main"
	attached, err := SQLiteUsersDatabaseAttached(ctx, sqliteDB)
	if err != nil {
		return err
	}
	if attached {
		schema = "users"
	}
	if err := migrateLegacySQLiteAcknowledgementDigest(ctx, sqliteDB, schema); err != nil {
		return err
	}
	if err := migrateLegacySQLiteUserTOTP(ctx, sqliteDB, schema); err != nil {
		return err
	}
	if err := migrateLegacySQLiteUserPasskeys(ctx, sqliteDB, schema); err != nil {
		return err
	}
	if err := migrateLegacySQLiteUserHandles(ctx, sqliteDB, schema); err != nil {
		return err
	}
	if err := migrateLegacySQLiteUserChallenges(ctx, sqliteDB, schema); err != nil {
		return err
	}
	if err := migrateLegacyUserRecoveryData(ctx, sqliteDB, "sqlite"); err != nil {
		return err
	}
	if err := migrateLegacyAdminMFAData(ctx, sqliteDB, "sqlite"); err != nil {
		return err
	}
	return nil
}

func migrateLegacySQLiteAcknowledgementDigest(ctx context.Context, db *sql.DB, schema string) error {
	columns, err := sqliteMFATableColumns(ctx, db, schema, "recovery_acknowledgements")
	if err != nil {
		return err
	}
	if len(columns) == 0 || !columns["set_hash"] {
		return nil
	}
	if !columns["set_digest"] {
		if _, err := db.ExecContext(ctx, "ALTER TABLE "+schema+`.recovery_acknowledgements ADD COLUMN set_digest TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add recovery acknowledgement set_digest: %w", err)
		}
	}
	if _, err := db.ExecContext(ctx, "UPDATE "+schema+`.recovery_acknowledgements SET set_digest = set_hash WHERE set_digest = '' AND set_hash <> ''`); err != nil {
		return fmt.Errorf("copy legacy recovery acknowledgement digest: %w", err)
	}
	return nil
}

func sqliteMFATableColumns(ctx context.Context, db *sql.DB, schema, table string) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, "PRAGMA "+schema+`.table_info("`+table+`")`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	columns := make(map[string]bool)
	for rows.Next() {
		var sequence, notNull, primary int
		var name, kind string
		var defaultValue sql.NullString
		if err := rows.Scan(&sequence, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			return nil, err
		}
		columns[name] = true
	}
	return columns, rows.Err()
}

func migrateLegacySQLiteUserTOTP(ctx context.Context, db *sql.DB, schema string) error {
	columns, err := sqliteMFATableColumns(ctx, db, schema, "usr_totp_secrets")
	if err != nil {
		return err
	}
	if len(columns) == 0 || columns["user_type"] || !columns["user_id"] || !columns["secret"] {
		return nil
	}
	enabled, state, pending := "0", `''`, `''`
	if columns["enabled"] {
		enabled = "enabled"
	}
	if columns["state"] {
		state = "state"
	}
	if columns["pending_secret"] {
		pending = "pending_secret"
	}
	createdAt, lastUsed := "0", "NULL"
	if columns["created_at"] {
		createdAt = "created_at"
	}
	if columns["last_used"] {
		lastUsed = "last_used"
	}
	query := "SELECT user_id, secret, " + pending + ", " + enabled + ", " + state + ", " + createdAt + ", " + lastUsed + " FROM " + schema + ".usr_totp_secrets ORDER BY user_id"
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return fmt.Errorf("read legacy user TOTP rows: %w", err)
	}
	type legacyTOTP struct {
		userID                 int64
		secret, pending, state sql.NullString
		enabled                int64
		createdAt, lastUsed    sql.NullInt64
	}
	var records []legacyTOTP
	for rows.Next() {
		var record legacyTOTP
		if err := rows.Scan(&record.userID, &record.secret, &record.pending, &record.enabled, &record.state, &record.createdAt, &record.lastUsed); err != nil {
			_ = rows.Close()
			return err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, record := range records {
		secret := record.secret.String
		if secret == "" {
			secret = record.pending.String
		}
		active := record.enabled != 0 || strings.EqualFold(record.state.String, "active")
		if !active || secret == "" {
			continue
		}
		secret, err = encryptLegacyTOTPSecret(ctx, secret)
		if err != nil {
			return fmt.Errorf("encrypt legacy user TOTP for user %d: %w", record.userID, err)
		}
		var exists int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+schema+`.totp_secrets WHERE user_type = 'user' AND user_id = ?`, record.userID).Scan(&exists); err != nil {
			return err
		}
		if exists != 0 {
			continue
		}
		created := int64(0)
		if record.createdAt.Valid {
			created = record.createdAt.Int64
		}
		var last any
		if record.lastUsed.Valid {
			last = record.lastUsed.Int64
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO "+schema+`.totp_secrets (user_type, user_id, secret, state, pending_expires_at, created_at, last_used) VALUES ('user', ?, ?, 'active', NULL, ?, ?)`, record.userID, secret, created, last); err != nil {
			return fmt.Errorf("copy legacy user TOTP for %d: %w", record.userID, err)
		}
	}
	return tx.Commit()
}

func migrateLegacySQLiteUserPasskeys(ctx context.Context, db *sql.DB, schema string) error {
	columns, err := sqliteMFATableColumns(ctx, db, schema, "usr_passkeys")
	if err != nil {
		return err
	}
	if len(columns) == 0 || columns["user_type"] || !columns["user_id"] || !columns["credential_id"] || !columns["rp_id"] || !columns["credential_json"] {
		return nil
	}
	choose := func(name, fallback string) string {
		if columns[name] {
			return name
		}
		return fallback
	}
	id := choose("id", choose("credential_hash", "credential_id"))
	createdAtColumn := choose("created_at", "0")
	query := "SELECT " + id + ", credential_id, user_id, rp_id, " + choose("name", `''`) + ", " + choose("public_key", `''`) + ", credential_json, " + choose("sign_count", "0") + ", " + choose("transports", "NULL") + ", " + choose("aaguid", "NULL") + ", " + createdAtColumn + ", " + choose("last_used", "NULL") + " FROM " + schema + ".usr_passkeys ORDER BY user_id, " + createdAtColumn
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return fmt.Errorf("read legacy user passkeys: %w", err)
	}
	type legacyPasskey struct {
		id, credentialID                      string
		userID                                int64
		rpID, name, publicKey, credentialJSON string
		signCount, createdAt                  sql.NullInt64
		transports, aaguid                    sql.NullString
		lastUsed                              sql.NullInt64
	}
	var records []legacyPasskey
	for rows.Next() {
		var record legacyPasskey
		if err := rows.Scan(&record.id, &record.credentialID, &record.userID, &record.rpID, &record.name, &record.publicKey, &record.credentialJSON, &record.signCount, &record.transports, &record.aaguid, &record.createdAt, &record.lastUsed); err != nil {
			_ = rows.Close()
			return err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	latestRP := make(map[int64]string)
	latestUse := make(map[int64]int64)
	latestCreated := make(map[int64]int64)
	for _, record := range records {
		usedAt, createdAt := int64(-1), int64(-1)
		if record.lastUsed.Valid {
			usedAt = record.lastUsed.Int64
		}
		if record.createdAt.Valid {
			createdAt = record.createdAt.Int64
		}
		previous, exists := latestRP[record.userID]
		if !exists || usedAt > latestUse[record.userID] || usedAt == latestUse[record.userID] && createdAt > latestCreated[record.userID] {
			latestRP[record.userID] = record.rpID
			latestUse[record.userID] = usedAt
			latestCreated[record.userID] = createdAt
		} else if record.rpID == previous && usedAt == latestUse[record.userID] && createdAt == latestCreated[record.userID] {
			continue
		}
	}
	for _, record := range records {
		if latestRP[record.userID] != record.rpID {
			continue
		}
		var exists int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+schema+`.passkeys WHERE credential_id = ?`, record.credentialID).Scan(&exists); err != nil {
			return err
		}
		if exists != 0 {
			continue
		}
		var idConflict int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+schema+`.passkeys WHERE id = ?`, record.id).Scan(&idConflict); err != nil {
			return err
		}
		if idConflict != 0 {
			digest := sha256.Sum256([]byte(fmt.Sprintf("%d:%s", record.userID, record.credentialID)))
			record.id = "legacy-user-" + hex.EncodeToString(digest[:])
		}
		var signCount, createdAt, lastUsed any
		if record.signCount.Valid {
			signCount = record.signCount.Int64
		}
		if record.createdAt.Valid {
			createdAt = record.createdAt.Int64
		}
		if record.lastUsed.Valid {
			lastUsed = record.lastUsed.Int64
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO "+schema+`.passkeys (id, credential_id, user_type, user_id, rp_id, name, public_key, credential_json, sign_count, transports, aaguid, state, pending_expires_at, created_at, last_used) VALUES (?, ?, 'user', ?, ?, ?, ?, ?, ?, ?, ?, 'active', NULL, ?, ?)`, record.id, record.credentialID, record.userID, record.rpID, record.name, record.publicKey, record.credentialJSON, signCount, record.transports, record.aaguid, createdAt, lastUsed); err != nil {
			return fmt.Errorf("copy legacy user passkey %q: %w", record.credentialID, err)
		}
	}
	return tx.Commit()
}

func migrateLegacySQLiteUserHandles(ctx context.Context, db *sql.DB, schema string) error {
	columns, err := sqliteMFATableColumns(ctx, db, schema, "usr_webauthn_users")
	if err != nil {
		return err
	}
	if len(columns) == 0 || columns["user_type"] || !columns["user_id"] || !columns["user_handle"] {
		return nil
	}
	rpColumn := "NULL"
	if columns["rp_id"] {
		rpColumn = "rp_id"
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, "SELECT user_id, "+rpColumn+", user_handle FROM "+schema+".usr_webauthn_users ORDER BY user_id, "+rpColumn)
	if err != nil {
		return err
	}
	type legacyHandle struct {
		userID       int64
		rpID, handle sql.NullString
	}
	var records []legacyHandle
	for rows.Next() {
		var record legacyHandle
		if err := rows.Scan(&record.userID, &record.rpID, &record.handle); err != nil {
			_ = rows.Close()
			return err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, record := range records {
		rpID := record.rpID.String
		if !record.rpID.Valid || rpID == "" {
			if err := tx.QueryRowContext(ctx, "SELECT rp_id FROM "+schema+`.passkeys WHERE user_type = 'user' AND user_id = ? ORDER BY CASE WHEN last_used IS NULL THEN 0 ELSE 1 END DESC, last_used DESC, created_at DESC LIMIT 1`, record.userID).Scan(&rpID); err != nil {
				if err == sql.ErrNoRows {
					continue
				}
				return err
			}
		}
		if rpID == "" {
			continue
		}
		var passkeys int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+schema+`.passkeys WHERE user_type = 'user' AND user_id = ? AND rp_id = ?`, record.userID, rpID).Scan(&passkeys); err != nil {
			return err
		}
		if passkeys == 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO "+schema+`.webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('user', ?, ?, ?)`, record.userID, rpID, record.handle.String); err != nil {
			return fmt.Errorf("copy legacy WebAuthn user handle for %d/%s: %w", record.userID, record.rpID.String, err)
		}
	}
	return tx.Commit()
}

func migrateLegacySQLiteUserChallenges(ctx context.Context, db *sql.DB, schema string) error {
	columns, err := sqliteMFATableColumns(ctx, db, schema, "usr_webauthn_challenges")
	if err != nil {
		return err
	}
	if len(columns) == 0 || columns["user_type"] {
		return nil
	}
	for _, name := range []string{"challenge_hash", "user_id", "purpose", "rp_id", "session_data", "expires_at"} {
		if !columns[name] {
			return nil
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, "SELECT challenge_hash, user_id, purpose, rp_id, session_data, expires_at FROM "+schema+".usr_webauthn_challenges")
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, purpose, rpID, sessionData string
		var userID, expiresAt int64
		if err := rows.Scan(&id, &userID, &purpose, &rpID, &sessionData, &expiresAt); err != nil {
			return err
		}
		switch purpose {
		case "registration":
			purpose = "register"
		case "authentication":
			purpose = "login"
		case "reauthentication":
			purpose = "reauth"
		}
		if purpose != "register" && purpose != "login" && purpose != "reauth" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO `+schema+`.webauthn_challenges
			(id, purpose, user_type, user_id, binding, challenge, rp_id, origin, session_data, expires_at, used_at)
			VALUES (?, ?, 'user', ?, NULL, ?, ?, '', ?, 0, ?)`, id, purpose, userID, id, rpID, sessionData, expiresAt); err != nil {
			return fmt.Errorf("migrate legacy user WebAuthn challenge: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	return tx.Commit()
}
