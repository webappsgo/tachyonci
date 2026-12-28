package database

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

func migrateLegacyAdminMFAData(ctx context.Context, db schemaDB, dialect string) error {
	migrations := []struct {
		name string
		fn   func(context.Context, *sql.Tx, string) error
	}{
		{name: "administrator TOTP", fn: migrateLegacyAdminTOTP},
		{name: "administrator passkeys", fn: migrateLegacyAdminPasskeys},
		{name: "administrator WebAuthn handles", fn: migrateLegacyAdminHandles},
		{name: "administrator WebAuthn challenges", fn: migrateLegacyAdminChallenges},
		{name: "administrator recovery codes", fn: migrateLegacyAdminRecoveryCodes},
		{name: "administrator TOTP acknowledgements", fn: migrateLegacyAdminTOTPAcknowledgements},
	}
	for _, migration := range migrations {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin %s migration: %w", migration.name, err)
		}
		if err := migration.fn(ctx, tx, dialect); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migrate %s: %w", migration.name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit %s migration: %w", migration.name, err)
		}
	}
	return nil
}

func collectMFARows[T any](rows *sql.Rows, scan func(*sql.Rows) (T, error)) ([]T, error) {
	records := make([]T, 0)
	for rows.Next() {
		record, err := scan(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return records, nil
}

func migrateLegacyAdminTOTP(ctx context.Context, tx *sql.Tx, dialect string) error {
	columns, exists, err := mfaTxTableColumns(ctx, tx, dialect, "admin_totp_secrets")
	if err != nil || !exists {
		return err
	}
	for _, name := range []string{"admin_id", "secret", "pending_secret", "enabled", "recovery_acknowledged"} {
		if !columns[name] {
			return nil
		}
	}
	rows, err := queryMFASQL(ctx, tx, dialect, `SELECT admin_id, secret, pending_secret, enabled, recovery_acknowledged FROM admin_totp_secrets ORDER BY admin_id`)
	if err != nil {
		return err
	}
	type record struct {
		adminID               int64
		secret, pendingSecret string
		enabled, acknowledged bool
	}
	records, err := collectMFARows(rows, func(rows *sql.Rows) (record, error) {
		var item record
		err := rows.Scan(&item.adminID, &item.secret, &item.pendingSecret, &item.enabled, &item.acknowledged)
		return item, err
	})
	if err != nil {
		return err
	}
	insert := legacyInsertIgnore(`INSERT INTO totp_secrets (user_type, user_id, secret, state, pending_expires_at, created_at, last_used) VALUES ('admin', ?, ?, ?, ?, ?, NULL)`, "user_type, user_id", dialect)
	for _, record := range records {
		if !record.enabled {
			continue
		}
		secret := record.secret
		if secret == "" {
			secret = record.pendingSecret
		}
		if secret == "" {
			continue
		}
		secret, err = encryptLegacyTOTPSecret(ctx, secret)
		if err != nil {
			return fmt.Errorf("encrypt legacy administrator TOTP: %w", err)
		}
		state, expires := "active", any(nil)
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), record.adminID, secret, state, expires, time.Now().UTC().Unix()); err != nil {
			return fmt.Errorf("migrate legacy administrator TOTP: %w", err)
		}
	}
	return nil
}

func migrateLegacyAdminPasskeys(ctx context.Context, tx *sql.Tx, dialect string) error {
	columns, exists, err := mfaTxTableColumns(ctx, tx, dialect, "admin_passkeys")
	if err != nil || !exists {
		return err
	}
	for _, name := range []string{"credential_hash", "credential_id", "admin_id", "rp_id", "name", "credential_json", "enabled", "created_at", "last_used"} {
		if !columns[name] {
			return nil
		}
	}
	rows, err := queryMFASQL(ctx, tx, dialect, `SELECT credential_hash, credential_id, admin_id, rp_id, name, credential_json, enabled, created_at, last_used FROM admin_passkeys ORDER BY admin_id, created_at`)
	if err != nil {
		return err
	}
	type record struct {
		id, credentialID, rpID, name, credentialJSON string
		adminID, createdAt                           int64
		enabled                                      bool
		lastUsed                                     sql.NullInt64
	}
	records, err := collectMFARows(rows, func(rows *sql.Rows) (record, error) {
		var item record
		err := rows.Scan(&item.id, &item.credentialID, &item.adminID, &item.rpID, &item.name, &item.credentialJSON, &item.enabled, &item.createdAt, &item.lastUsed)
		return item, err
	})
	if err != nil {
		return err
	}
	insert := legacyInsertIgnore(`INSERT INTO passkeys (id, credential_id, user_type, user_id, rp_id, name, public_key, credential_json, sign_count, transports, aaguid, state, pending_expires_at, created_at, last_used) VALUES (?, ?, 'admin', ?, ?, ?, '', ?, 0, NULL, NULL, ?, ?, ?, ?)`, "id", dialect)
	for _, record := range records {
		state, expires := "pending_ack", any(int64(0))
		if record.enabled {
			state, expires = "active", nil
		}
		var last any
		if record.lastUsed.Valid {
			last = record.lastUsed.Int64
		}
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), record.id, record.credentialID, record.adminID, record.rpID, record.name, record.credentialJSON, state, expires, record.createdAt, last); err != nil {
			return fmt.Errorf("migrate legacy administrator passkey: %w", err)
		}
	}
	return nil
}

func migrateLegacyAdminHandles(ctx context.Context, tx *sql.Tx, dialect string) error {
	columns, exists, err := mfaTxTableColumns(ctx, tx, dialect, "admin_webauthn_users")
	if err != nil || !exists {
		return err
	}
	for _, name := range []string{"admin_id", "user_handle"} {
		if !columns[name] {
			return nil
		}
	}
	rpColumn := "NULL"
	if columns["rp_id"] {
		rpColumn = "rp_id"
	}
	rows, err := queryMFASQL(ctx, tx, dialect, "SELECT admin_id, "+rpColumn+", user_handle FROM admin_webauthn_users ORDER BY admin_id, "+rpColumn)
	if err != nil {
		return err
	}
	type record struct {
		adminID  int64
		sourceRP sql.NullString
		handle   sql.NullString
	}
	records, err := collectMFARows(rows, func(rows *sql.Rows) (record, error) {
		var item record
		err := rows.Scan(&item.adminID, &item.sourceRP, &item.handle)
		return item, err
	})
	if err != nil {
		return err
	}
	insert := legacyInsertIgnore(`INSERT INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('admin', ?, ?, ?)`, "user_type, user_id, rp_id", dialect)
	for _, record := range records {
		rpID := record.sourceRP.String
		if !record.sourceRP.Valid || rpID == "" {
			passkeyRows, err := queryMFASQL(ctx, tx, dialect, `SELECT rp_id FROM passkeys WHERE user_type = 'admin' AND user_id = ? ORDER BY CASE WHEN last_used IS NULL THEN 0 ELSE 1 END DESC, last_used DESC, created_at DESC`, record.adminID)
			if err != nil {
				return err
			}
			if passkeyRows.Next() {
				if err := passkeyRows.Scan(&rpID); err != nil {
					_ = passkeyRows.Close()
					return err
				}
			}
			if err := passkeyRows.Close(); err != nil {
				return err
			}
		}
		if rpID == "" {
			continue
		}
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), record.adminID, rpID, record.handle.String); err != nil {
			return fmt.Errorf("migrate legacy administrator WebAuthn handle: %w", err)
		}
	}
	return nil
}

func migrateLegacyAdminChallenges(ctx context.Context, tx *sql.Tx, dialect string) error {
	columns, exists, err := mfaTxTableColumns(ctx, tx, dialect, "admin_webauthn_challenges")
	if err != nil || !exists {
		return err
	}
	for _, name := range []string{"challenge_hash", "admin_id", "purpose", "rp_id", "session_data", "expires_at"} {
		if !columns[name] {
			return nil
		}
	}
	rows, err := queryMFASQL(ctx, tx, dialect, `SELECT challenge_hash, admin_id, purpose, rp_id, session_data, expires_at FROM admin_webauthn_challenges`)
	if err != nil {
		return err
	}
	type record struct {
		id, purpose, rpID, data string
		adminID, expires        int64
	}
	records, err := collectMFARows(rows, func(rows *sql.Rows) (record, error) {
		var item record
		err := rows.Scan(&item.id, &item.adminID, &item.purpose, &item.rpID, &item.data, &item.expires)
		return item, err
	})
	if err != nil {
		return err
	}
	insert := legacyInsertIgnore(`INSERT INTO webauthn_challenges (id, purpose, user_type, user_id, binding, challenge, rp_id, origin, session_data, expires_at, used_at) VALUES (?, ?, 'admin', ?, NULL, '', ?, '', ?, 0, ?)`, "id", dialect)
	for _, record := range records {
		id, purpose := record.id, record.purpose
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
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), id, purpose, record.adminID, record.rpID, record.data, record.expires); err != nil {
			return fmt.Errorf("migrate legacy administrator WebAuthn challenge: %w", err)
		}
	}
	return nil
}

func migrateLegacyAdminRecoveryCodes(ctx context.Context, tx *sql.Tx, dialect string) error {
	columns, exists, err := mfaTxTableColumns(ctx, tx, dialect, "admin_totp_recovery_codes")
	if err != nil || !exists {
		return err
	}
	for _, name := range []string{"admin_id", "code_hash", "used_at", "created_at"} {
		if !columns[name] {
			return nil
		}
	}
	rows, err := queryMFASQL(ctx, tx, dialect, `SELECT admin_id, code_hash, used_at, created_at FROM admin_totp_recovery_codes ORDER BY admin_id, code_hash`)
	if err != nil {
		return err
	}
	type record struct {
		adminID, createdAt int64
		hash               string
		used               sql.NullInt64
	}
	records, err := collectMFARows(rows, func(rows *sql.Rows) (record, error) {
		var item record
		err := rows.Scan(&item.adminID, &item.hash, &item.used, &item.createdAt)
		return item, err
	})
	if err != nil {
		return err
	}
	insert := legacyInsertIgnore(`INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('admin', ?, ?, ?, ?, ?, ?)`, "key_hash", dialect)
	for _, record := range records {
		if !isLegacySHA256Digest(record.hash) {
			continue
		}
		enabled := mfaBooleanPredicate(dialect, "enabled", true)
		acknowledged := mfaBooleanPredicate(dialect, "recovery_acknowledged", true)
		activeSQL := fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM admin_totp_secrets WHERE admin_id = ? AND %s AND %s) OR EXISTS (SELECT 1 FROM admin_passkeys WHERE admin_id = ? AND %s)`, enabled, acknowledged, enabled)
		if dialect == "mssql" || dialect == "sqlserver" {
			activeSQL = fmt.Sprintf(`SELECT CASE WHEN EXISTS (SELECT 1 FROM admin_totp_secrets WHERE admin_id = ? AND %s AND %s) OR EXISTS (SELECT 1 FROM admin_passkeys WHERE admin_id = ? AND %s) THEN 1 ELSE 0 END`, enabled, acknowledged, enabled)
		}
		activeQuery := bindMFASQL(activeSQL, dialect)
		var active bool
		if err := queryRowMFASQL(ctx, tx, dialect, activeQuery, record.adminID, record.adminID).Scan(&active); err != nil {
			return err
		}
		state := "pending_ack"
		if active {
			state = "active"
		}
		var usedAt any
		if record.used.Valid {
			usedAt = record.used.Int64
		}
		setID := fmt.Sprintf("legacy-admin-%d", record.adminID)
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), record.adminID, setID, record.hash, state, usedAt, record.createdAt); err != nil {
			return err
		}
	}
	return nil
}

func migrateLegacyAdminTOTPAcknowledgements(ctx context.Context, tx *sql.Tx, dialect string) error {
	columns, exists, err := mfaTxTableColumns(ctx, tx, dialect, "admin_totp_setup_acknowledgements")
	if err != nil || !exists {
		return err
	}
	for _, name := range []string{"admin_id", "acknowledgement_hash", "expires_at", "used_at"} {
		if !columns[name] {
			return nil
		}
	}
	rows, err := queryMFASQL(ctx, tx, dialect, `SELECT admin_id, acknowledgement_hash, expires_at, used_at FROM admin_totp_setup_acknowledgements`)
	if err != nil {
		return err
	}
	type record struct {
		adminID, expires int64
		idHash           string
		used             sql.NullInt64
	}
	records, err := collectMFARows(rows, func(rows *sql.Rows) (record, error) {
		var item record
		err := rows.Scan(&item.adminID, &item.idHash, &item.expires, &item.used)
		return item, err
	})
	if err != nil {
		return err
	}
	insert := legacyInsertIgnore(`INSERT INTO recovery_acknowledgements (id_hash, user_type, user_id, credential_kind, credential_id, set_id, set_digest, expires_at, used_at) VALUES (?, 'admin', ?, 'totp', ?, ?, ?, ?, ?)`, "id_hash", dialect)
	for _, record := range records {
		setID := fmt.Sprintf("legacy-admin-%d", record.adminID)
		query := bindMFASQL(`SELECT id FROM totp_secrets WHERE user_type = 'admin' AND user_id = ?`, dialect)
		var credentialID int64
		if err := queryRowMFASQL(ctx, tx, dialect, query, record.adminID).Scan(&credentialID); err != nil {
			continue
		}
		keyQuery := bindMFASQL(`SELECT key_hash FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND set_id = ?`, dialect)
		keyRows, err := queryMFASQL(ctx, tx, dialect, keyQuery, record.adminID, setID)
		if err != nil {
			return err
		}
		var hashes []string
		for keyRows.Next() {
			var hash string
			if err := keyRows.Scan(&hash); err != nil {
				_ = keyRows.Close()
				return err
			}
			hashes = append(hashes, hash)
		}
		if err := keyRows.Close(); err != nil {
			return err
		}
		if len(hashes) == 0 {
			continue
		}
		var usedAt any
		if record.used.Valid {
			usedAt = record.used.Int64
		}
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), record.idHash, record.adminID, fmt.Sprint(credentialID), setID, recoverySetDigest(hashes), record.expires, usedAt); err != nil {
			return err
		}
	}
	return nil
}
