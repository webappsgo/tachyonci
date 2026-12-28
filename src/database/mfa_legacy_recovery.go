package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var mssqlLegacyInsertPattern = regexp.MustCompile(`(?is)^INSERT INTO\s+([a-zA-Z0-9_]+)\s*\((.*?)\)\s*VALUES\s*\((.*?)\)$`)

type legacyRecoveryCode struct {
	hash      string
	usedAt    sql.NullInt64
	createdAt int64
}

func migrateLegacyUserRecoveryData(ctx context.Context, db schemaDB, dialect string) error {
	columns, exists, err := mfaTableColumns(ctx, db, dialect, "usr_totp_recovery_codes")
	if err != nil {
		return err
	}
	if !exists || !columns["user_id"] || !columns["code_hash"] || !columns["used_at"] || !columns["created_at"] {
		return nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := queryMFASQL(ctx, tx, dialect, `SELECT user_id, code_hash, used_at, created_at FROM usr_totp_recovery_codes ORDER BY user_id, code_hash`)
	if err != nil {
		return fmt.Errorf("read legacy user recovery keys: %w", err)
	}
	codesByUser := make(map[int64][]legacyRecoveryCode)
	for rows.Next() {
		var userID int64
		var code legacyRecoveryCode
		if err := rows.Scan(&userID, &code.hash, &code.usedAt, &code.createdAt); err != nil {
			_ = rows.Close()
			return err
		}
		if !isLegacySHA256Digest(code.hash) {
			continue
		}
		codesByUser[userID] = append(codesByUser[userID], code)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	insertKeys := `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('user', ?, ?, ?, ?, ?, ?)`
	insertKeys = legacyInsertIgnore(insertKeys, "key_hash", dialect)
	for userID, codes := range codesByUser {
		setID := fmt.Sprintf("legacy-user-%d", userID)
		activeQuery := `SELECT EXISTS (SELECT 1 FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state = 'active') OR EXISTS (SELECT 1 FROM passkeys WHERE user_type = 'user' AND user_id = ? AND state = 'active')`
		if dialect == "mssql" || dialect == "sqlserver" {
			activeQuery = `SELECT CASE WHEN EXISTS (SELECT 1 FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state = 'active') OR EXISTS (SELECT 1 FROM passkeys WHERE user_type = 'user' AND user_id = ? AND state = 'active') THEN 1 ELSE 0 END`
		}
		activeQuery = bindMFASQL(activeQuery, dialect)
		var active bool
		if err := queryRowMFASQL(ctx, tx, dialect, activeQuery, userID, userID).Scan(&active); err != nil {
			return err
		}
		state := "pending_ack"
		if active {
			state = "active"
		}
		hashes := make([]string, 0, len(codes))
		for _, code := range codes {
			hashes = append(hashes, code.hash)
			var usedAt any
			if code.usedAt.Valid {
				usedAt = code.usedAt.Int64
			}
			query := bindMFASQL(insertKeys, dialect)
			if _, err := execMFASQL(ctx, tx, dialect, query, userID, setID, code.hash, state, usedAt, code.createdAt); err != nil {
				return fmt.Errorf("migrate legacy user recovery key: %w", err)
			}
		}
		setHash := recoverySetDigest(hashes)
		if err := migrateLegacyUserTOTPAcknowledgements(ctx, tx, dialect, userID, setID, setHash); err != nil {
			return err
		}
		if err := migrateLegacyUserPasskeyAcknowledgements(ctx, tx, dialect, userID, setID, setHash); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func isLegacySHA256Digest(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func migrateLegacyUserTOTPAcknowledgements(ctx context.Context, tx *sql.Tx, dialect string, userID int64, setID, setHash string) error {
	columns, exists, err := mfaTxTableColumns(ctx, tx, dialect, "usr_totp_setup_acknowledgements")
	if err != nil || !exists {
		return err
	}
	for _, name := range []string{"acknowledgement_hash", "credential_hash", "expires_at", "used_at"} {
		if !columns[name] {
			return nil
		}
	}
	query := bindMFASQL(`SELECT acknowledgement_hash, credential_hash, expires_at, used_at FROM usr_totp_setup_acknowledgements WHERE user_id = ?`, dialect)
	rows, err := queryMFASQL(ctx, tx, dialect, query, userID)
	if err != nil {
		return fmt.Errorf("read legacy user TOTP acknowledgments: %w", err)
	}
	defer func() { _ = rows.Close() }()
	insert := `INSERT INTO recovery_acknowledgements (id_hash, user_type, user_id, credential_kind, credential_id, set_id, set_digest, expires_at, used_at) VALUES (?, 'user', ?, 'totp', ?, ?, ?, ?, ?)`
	insert = legacyInsertIgnore(insert, "id_hash", dialect)
	for rows.Next() {
		var idHash, credentialHash string
		var expires int64
		var used sql.NullInt64
		if err := rows.Scan(&idHash, &credentialHash, &expires, &used); err != nil {
			return err
		}
		var usedAt any
		if used.Valid {
			usedAt = used.Int64
		}
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), idHash, userID, credentialHash, setID, setHash, expires, usedAt); err != nil {
			return fmt.Errorf("migrate legacy user TOTP acknowledgment: %w", err)
		}
	}
	return rows.Err()
}

func migrateLegacyUserPasskeyAcknowledgements(ctx context.Context, tx *sql.Tx, dialect string, userID int64, setID, setHash string) error {
	columns, exists, err := mfaTxTableColumns(ctx, tx, dialect, "usr_passkey_acknowledgements")
	if err != nil || !exists {
		return err
	}
	for _, name := range []string{"acknowledgement_hash", "credential_hash", "expires_at"} {
		if !columns[name] {
			return nil
		}
	}
	query := bindMFASQL(`SELECT acknowledgement_hash, credential_hash, expires_at FROM usr_passkey_acknowledgements WHERE user_id = ?`, dialect)
	rows, err := queryMFASQL(ctx, tx, dialect, query, userID)
	if err != nil {
		return fmt.Errorf("read legacy user passkey acknowledgments: %w", err)
	}
	defer func() { _ = rows.Close() }()
	insert := `INSERT INTO recovery_acknowledgements (id_hash, user_type, user_id, credential_kind, credential_id, set_id, set_digest, expires_at, used_at) VALUES (?, 'user', ?, 'passkey', ?, ?, ?, ?, NULL)`
	insert = legacyInsertIgnore(insert, "id_hash", dialect)
	for rows.Next() {
		var idHash, credentialID string
		var expires int64
		if err := rows.Scan(&idHash, &credentialID, &expires); err != nil {
			return err
		}
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), idHash, userID, credentialID, setID, setHash, expires); err != nil {
			return fmt.Errorf("migrate legacy user passkey acknowledgment: %w", err)
		}
	}
	return rows.Err()
}

func mfaTxTableColumns(ctx context.Context, tx *sql.Tx, dialect, table string) (map[string]bool, bool, error) {
	if dialect == "sqlite" {
		schema := "main"
		databases, err := tx.QueryContext(ctx, "PRAGMA database_list")
		if err != nil {
			return nil, false, err
		}
		for databases.Next() {
			var sequence int
			var name, file string
			if err := databases.Scan(&sequence, &name, &file); err != nil {
				_ = databases.Close()
				return nil, false, err
			}
			if name == "users" {
				schema = "users"
			}
		}
		if err := databases.Close(); err != nil {
			return nil, false, err
		}
		rows, err := queryMFASQL(ctx, tx, dialect, "PRAGMA "+schema+`.table_info("`+table+`")`)
		if err != nil {
			return nil, false, err
		}
		defer func() { _ = rows.Close() }()
		columns := make(map[string]bool)
		for rows.Next() {
			var sequence, notNull, primary int
			var name, kind string
			var defaultValue sql.NullString
			if err := rows.Scan(&sequence, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
				return nil, false, err
			}
			columns[name] = true
		}
		return columns, len(columns) > 0, rows.Err()
	}
	query := `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ?`
	switch dialect {
	case "mysql":
		query = `SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?`
	case "mssql", "sqlserver":
		query = `SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = N'dbo' AND TABLE_NAME = ?`
	}
	rows, err := queryMFASQL(ctx, tx, dialect, bindMFASQL(query, dialect), table)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rows.Close() }()
	columns := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, false, err
		}
		columns[name] = true
	}
	return columns, len(columns) > 0, rows.Err()
}

func legacyInsertIgnore(query, key, dialect string) string {
	switch dialect {
	case "mssql", "sqlserver":
		match := mssqlLegacyInsertPattern.FindStringSubmatch(strings.TrimSpace(query))
		if match == nil {
			return query
		}
		columns := splitSQLDefinitions(match[2])
		values := splitSQLDefinitions(match[3])
		if len(columns) != len(values) {
			return query
		}
		columnNames := make([]string, len(columns))
		quotedColumns := make([]string, len(columns))
		sourceValues := make([]string, len(columns))
		for index, column := range columns {
			columnNames[index] = strings.Trim(column, "`[] ")
			if !validSQLIdentifier(columnNames[index]) {
				return query
			}
			quotedColumns[index] = "[" + columnNames[index] + "]"
			sourceValues[index] = "source.[" + columnNames[index] + "]"
		}
		conditions := make([]string, 0)
		for _, keyColumn := range strings.Split(key, ",") {
			keyColumn = strings.TrimSpace(keyColumn)
			found := false
			for _, column := range columnNames {
				if strings.EqualFold(column, keyColumn) {
					found = true
					break
				}
			}
			if !found || !validSQLIdentifier(keyColumn) {
				return query
			}
			conditions = append(conditions, "target.["+keyColumn+"] = source.["+keyColumn+"]")
		}
		table, err := ResolveTableName(dialect, match[1])
		if err != nil {
			return query
		}
		return fmt.Sprintf("MERGE INTO %s AS target USING (VALUES (%s)) AS source (%s) ON %s WHEN NOT MATCHED THEN INSERT (%s) VALUES (%s);", table, match[3], strings.Join(quotedColumns, ", "), strings.Join(conditions, " AND "), strings.Join(quotedColumns, ", "), strings.Join(sourceValues, ", "))
	case "sqlite":
		return strings.Replace(query, "INSERT INTO", "INSERT OR IGNORE INTO", 1)
	case "mysql":
		return strings.Replace(query, "INSERT INTO", "INSERT IGNORE INTO", 1)
	default:
		return query + " ON CONFLICT (" + key + ") DO NOTHING"
	}
}

func bindMFASQL(query, dialect string) string {
	if dialect == "postgres" || dialect == "mysql" || dialect == "mssql" || dialect == "sqlserver" {
		if resolved, err := resolveRemoteTableReferences(dialect, query); err == nil {
			query = resolved
		}
	}
	if dialect == "mssql" || dialect == "sqlserver" {
		query = mssqlMFAReferencePattern.ReplaceAllString(query, "$1 dbo.[$2]")
		return BindSQLPlaceholders(dialect, query)
	}
	if dialect != "postgres" {
		return query
	}
	var builder strings.Builder
	index := 0
	for _, char := range query {
		if char == '?' {
			index++
			builder.WriteByte('$')
			builder.WriteString(strconv.Itoa(index))
		} else {
			builder.WriteRune(char)
		}
	}
	return builder.String()
}

func recoverySetDigest(hashes []string) string {
	ordered := append([]string(nil), hashes...)
	sort.Strings(ordered)
	digest := sha256.Sum256([]byte(strings.Join(ordered, "\n")))
	return hex.EncodeToString(digest[:])
}
