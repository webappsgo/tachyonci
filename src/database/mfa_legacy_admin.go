package database

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

func migrateLegacyAdminMFAData(ctx context.Context, db schemaDB, dialect string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := migrateLegacyAdminTOTP(ctx, tx, dialect); err != nil {
		return err
	}
	if err := migrateLegacyAdminPasskeys(ctx, tx, dialect); err != nil {
		return err
	}
	if err := migrateLegacyAdminHandles(ctx, tx, dialect); err != nil {
		return err
	}
	if err := migrateLegacyAdminChallenges(ctx, tx, dialect); err != nil {
		return err
	}
	if err := migrateLegacyAdminRecoveryCodes(ctx, tx, dialect); err != nil {
		return err
	}
	if err := migrateLegacyAdminTOTPAcknowledgements(ctx, tx, dialect); err != nil {
		return err
	}
	return tx.Commit()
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
	defer func() { _ = rows.Close() }()
	insert := legacyInsertIgnore(`INSERT INTO totp_secrets (user_type, user_id, secret, state, pending_expires_at, created_at, last_used) VALUES ('admin', ?, ?, ?, ?, ?, NULL)`, "user_type, user_id", dialect)
	for rows.Next() {
		var adminID int64
		var secret, pendingSecret string
		var enabled, acknowledged bool
		if err := rows.Scan(&adminID, &secret, &pendingSecret, &enabled, &acknowledged); err != nil {
			return err
		}
		if !enabled {
			continue
		}
		if secret == "" {
			secret = pendingSecret
		}
		if secret == "" {
			continue
		}
		secret, err = encryptLegacyTOTPSecret(ctx, secret)
		if err != nil {
			return fmt.Errorf("encrypt legacy administrator TOTP: %w", err)
		}
		state, expires := "active", any(nil)
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), adminID, secret, state, expires, time.Now().UTC().Unix()); err != nil {
			return fmt.Errorf("migrate legacy administrator TOTP: %w", err)
		}
	}
	return rows.Err()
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
	defer func() { _ = rows.Close() }()
	insert := legacyInsertIgnore(`INSERT INTO passkeys (id, credential_id, user_type, user_id, rp_id, name, public_key, credential_json, sign_count, transports, aaguid, state, pending_expires_at, created_at, last_used) VALUES (?, ?, 'admin', ?, ?, ?, '', ?, 0, NULL, NULL, ?, ?, ?, ?)`, "id", dialect)
	for rows.Next() {
		var id, credentialID, rpID, name, credentialJSON string
		var adminID, createdAt int64
		var enabled bool
		var lastUsed sql.NullInt64
		if err := rows.Scan(&id, &credentialID, &adminID, &rpID, &name, &credentialJSON, &enabled, &createdAt, &lastUsed); err != nil {
			return err
		}
		state, expires := "pending_ack", any(int64(0))
		if enabled {
			state, expires = "active", nil
		}
		var last any
		if lastUsed.Valid {
			last = lastUsed.Int64
		}
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), id, credentialID, adminID, rpID, name, credentialJSON, state, expires, createdAt, last); err != nil {
			return fmt.Errorf("migrate legacy administrator passkey: %w", err)
		}
	}
	return rows.Err()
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
	defer func() { _ = rows.Close() }()
	insert := legacyInsertIgnore(`INSERT INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('admin', ?, ?, ?)`, "user_type, user_id, rp_id", dialect)
	for rows.Next() {
		var adminID int64
		var sourceRP, handle sql.NullString
		if err := rows.Scan(&adminID, &sourceRP, &handle); err != nil {
			return err
		}
		rpID := sourceRP.String
		if !sourceRP.Valid || rpID == "" {
			passkeyRows, err := queryMFASQL(ctx, tx, dialect, `SELECT rp_id FROM passkeys WHERE user_type = 'admin' AND user_id = ? ORDER BY CASE WHEN last_used IS NULL THEN 0 ELSE 1 END DESC, last_used DESC, created_at DESC`, adminID)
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
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), adminID, rpID, handle.String); err != nil {
			return fmt.Errorf("migrate legacy administrator WebAuthn handle: %w", err)
		}
	}
	return rows.Err()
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
	defer func() { _ = rows.Close() }()
	insert := legacyInsertIgnore(`INSERT INTO webauthn_challenges (id, purpose, user_type, user_id, binding, challenge, rp_id, origin, session_data, expires_at, used_at) VALUES (?, ?, 'admin', ?, NULL, '', ?, '', ?, 0, ?)`, "id", dialect)
	for rows.Next() {
		var id, purpose, rpID, data string
		var adminID, expires int64
		if err := rows.Scan(&id, &adminID, &purpose, &rpID, &data, &expires); err != nil {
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
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), id, purpose, adminID, rpID, data, expires); err != nil {
			return fmt.Errorf("migrate legacy administrator WebAuthn challenge: %w", err)
		}
	}
	return rows.Err()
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
	defer func() { _ = rows.Close() }()
	insert := legacyInsertIgnore(`INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('admin', ?, ?, ?, ?, ?, ?)`, "key_hash", dialect)
	for rows.Next() {
		var adminID, createdAt int64
		var hash string
		var used sql.NullInt64
		if err := rows.Scan(&adminID, &hash, &used, &createdAt); err != nil {
			return err
		}
		if !isLegacySHA256Digest(hash) {
			continue
		}
		activeSQL := `SELECT EXISTS (SELECT 1 FROM admin_totp_secrets WHERE admin_id = ? AND enabled <> 0 AND recovery_acknowledged <> 0) OR EXISTS (SELECT 1 FROM admin_passkeys WHERE admin_id = ? AND enabled <> 0)`
		if dialect == "mssql" || dialect == "sqlserver" {
			activeSQL = `SELECT CASE WHEN EXISTS (SELECT 1 FROM admin_totp_secrets WHERE admin_id = ? AND enabled <> 0 AND recovery_acknowledged <> 0) OR EXISTS (SELECT 1 FROM admin_passkeys WHERE admin_id = ? AND enabled <> 0) THEN 1 ELSE 0 END`
		}
		activeQuery := bindMFASQL(activeSQL, dialect)
		var active bool
		if err := queryRowMFASQL(ctx, tx, dialect, activeQuery, adminID, adminID).Scan(&active); err != nil {
			return err
		}
		state := "pending_ack"
		if active {
			state = "active"
		}
		var usedAt any
		if used.Valid {
			usedAt = used.Int64
		}
		setID := fmt.Sprintf("legacy-admin-%d", adminID)
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), adminID, setID, hash, state, usedAt, createdAt); err != nil {
			return err
		}
	}
	return rows.Err()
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
	defer func() { _ = rows.Close() }()
	insert := legacyInsertIgnore(`INSERT INTO recovery_acknowledgements (id_hash, user_type, user_id, credential_kind, credential_id, set_id, set_digest, expires_at, used_at) VALUES (?, 'admin', ?, 'totp', ?, ?, ?, ?, ?)`, "id_hash", dialect)
	for rows.Next() {
		var adminID, expires int64
		var idHash string
		var used sql.NullInt64
		if err := rows.Scan(&adminID, &idHash, &expires, &used); err != nil {
			return err
		}
		setID := fmt.Sprintf("legacy-admin-%d", adminID)
		query := bindMFASQL(`SELECT id FROM totp_secrets WHERE user_type = 'admin' AND user_id = ?`, dialect)
		var credentialID int64
		if err := queryRowMFASQL(ctx, tx, dialect, query, adminID).Scan(&credentialID); err != nil {
			continue
		}
		keyQuery := bindMFASQL(`SELECT key_hash FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND set_id = ?`, dialect)
		keyRows, err := queryMFASQL(ctx, tx, dialect, keyQuery, adminID, setID)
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
		if used.Valid {
			usedAt = used.Int64
		}
		if _, err := execMFASQL(ctx, tx, dialect, bindMFASQL(insert, dialect), idHash, adminID, fmt.Sprint(credentialID), setID, recoverySetDigest(hashes), expires, usedAt); err != nil {
			return err
		}
	}
	return rows.Err()
}
