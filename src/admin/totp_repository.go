package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

type totpRecord struct {
	Secret               string
	PendingSecret        string
	Enabled              bool
	RecoveryAcknowledged bool
}

func (r *Repository) getTOTP(ctx context.Context, adminID int) (totpRecord, error) {
	query := `SELECT secret, state, EXISTS (SELECT 1 FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'active' AND used_at IS NULL) FROM totp_secrets WHERE user_type = 'admin' AND user_id = ?`
	if isPostgres(r.db) {
		query = adminPostgresSQL(query)
	}
	var record totpRecord
	var state string
	var acknowledged bool
	err := r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, adminID, adminID).Scan(&record.Secret, &state, &acknowledged)
	})
	if err != nil {
		if err == sql.ErrNoRows {
			activeKeys := `SELECT EXISTS (SELECT 1 FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'active' AND used_at IS NULL)`
			if isPostgres(r.db) {
				activeKeys = adminPostgresSQL(activeKeys)
			}
			if queryErr := r.db.Read(ctx, func(read database.ReadQuerier) error {
				return read.QueryRow(activeKeys, adminID).Scan(&record.RecoveryAcknowledged)
			}); queryErr != nil {
				return record, queryErr
			}
			return record, nil
		}
		return record, err
	}
	if state == "pending_setup" {
		record.PendingSecret = record.Secret
		record.Secret = ""
	}
	record.Enabled = state == "active"
	record.RecoveryAcknowledged = acknowledged
	return record, nil
}

func (r *Repository) resetMFA(ctx context.Context, adminID int) error {
	return r.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		for _, query := range []string{
			`DELETE FROM recovery_acknowledgements WHERE user_type = 'admin' AND user_id = ?`,
			`DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ?`,
			`DELETE FROM passkeys WHERE user_type = 'admin' AND user_id = ?`,
			`DELETE FROM webauthn_users WHERE user_type = 'admin' AND user_id = ?`,
			`DELETE FROM webauthn_challenges WHERE user_type = 'admin' AND user_id = ?`,
			`DELETE FROM totp_secrets WHERE user_type = 'admin' AND user_id = ?`,
		} {
			if isPostgres(r.db) {
				query = adminPostgresSQL(query)
			}
			if _, err := adminTxExec(ctx, tx, r.db.GetType(), query, adminID); err != nil {
				return fmt.Errorf("clear primary administrator MFA state: %w", err)
			}
		}
		return nil
	})
}

func (r *Repository) savePendingTOTP(ctx context.Context, adminID int, encryptedSecret string) error {
	return r.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		query := `SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state = 'active'`
		if isPostgres(r.db) {
			query = adminPostgresSQL(query)
		}
		var active int
		if err := adminTxQueryRow(ctx, tx, r.db.GetType(), query, adminID).Scan(&active); err != nil {
			return err
		}
		if active != 0 {
			return fmt.Errorf("TOTP is already enabled")
		}
		for _, query := range []string{
			`DELETE FROM recovery_acknowledgements WHERE user_type = 'admin' AND user_id = ? AND credential_kind = 'totp'`,
			`DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack'`,
			`DELETE FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state <> 'active'`,
		} {
			if isPostgres(r.db) {
				query = adminPostgresSQL(query)
			}
			if _, err := adminTxExec(ctx, tx, r.db.GetType(), query, adminID); err != nil {
				return err
			}
		}
		insert := `INSERT INTO totp_secrets (user_type, user_id, secret, state, pending_expires_at, created_at) VALUES ('admin', ?, ?, 'pending_setup', ?, ?)`
		if isPostgres(r.db) {
			insert = adminPostgresSQL(insert)
		}
		now := time.Now().UTC().Unix()
		if _, err := adminTxExec(ctx, tx, r.db.GetType(), insert, adminID, encryptedSecret, now+15*60, now); err != nil {
			return fmt.Errorf("store pending administrator TOTP secret: %w", err)
		}
		return nil
	})
}

func (r *Repository) storeUnconfirmedTOTP(ctx context.Context, adminID int, encryptedSecret string, codeHashes []string) error {
	if len(codeHashes) == 0 {
		return fmt.Errorf("TOTP recovery keys are required before acknowledgment")
	}
	setID, err := newAdminMFAID()
	if err != nil {
		return err
	}
	return r.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		update := `UPDATE totp_secrets SET secret = ?, state = 'pending_ack', pending_expires_at = ? WHERE user_type = 'admin' AND user_id = ? AND secret = ? AND state = 'pending_setup' AND pending_expires_at > ?`
		if isPostgres(r.db) {
			update = adminPostgresSQL(update)
		}
		now := time.Now().UTC().Unix()
		result, err := adminTxExec(ctx, tx, r.db.GetType(), update, encryptedSecret, now+15*60, adminID, encryptedSecret, now)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return fmt.Errorf("pending TOTP enrollment changed; start setup again")
		}
		for _, query := range []string{
			`DELETE FROM recovery_acknowledgements WHERE user_type = 'admin' AND user_id = ?`,
			`DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack'`,
		} {
			if isPostgres(r.db) {
				query = adminPostgresSQL(query)
			}
			if _, err := adminTxExec(ctx, tx, r.db.GetType(), query, adminID); err != nil {
				return err
			}
		}
		insert := `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('admin', ?, ?, ?, 'pending_ack', NULL, ?)`
		if isPostgres(r.db) {
			insert = adminPostgresSQL(insert)
		}
		for _, hash := range codeHashes {
			if _, err := adminTxExec(ctx, tx, r.db.GetType(), insert, adminID, setID, hash, now); err != nil {
				return fmt.Errorf("store administrator recovery key: %w", err)
			}
		}
		return nil
	})
}

func (r *Repository) acknowledgeTOTPRecoveryCodes(ctx context.Context, adminID int) error {
	return fmt.Errorf("acknowledgement ID is required to activate TOTP")
}

func (r *Repository) storeTOTPSetupAcknowledgement(ctx context.Context, adminID int, hash, setHash string, expiresAt int64) error {
	return r.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		query := `SELECT id, pending_expires_at FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack'`
		if isPostgres(r.db) {
			query = adminPostgresSQL(query)
		}
		var credentialID int64
		var pendingExpiresAt int64
		if err := adminTxQueryRow(ctx, tx, r.db.GetType(), query, adminID).Scan(&credentialID, &pendingExpiresAt); err != nil {
			return fmt.Errorf("pending TOTP credential is missing: %w", err)
		}
		if expiresAt > pendingExpiresAt {
			expiresAt = pendingExpiresAt
		}
		setQuery := `SELECT set_id FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack' AND used_at IS NULL ORDER BY id LIMIT 1`
		if isPostgres(r.db) {
			setQuery = adminPostgresSQL(setQuery)
		}
		var setID string
		if err := adminTxQueryRow(ctx, tx, r.db.GetType(), setQuery, adminID).Scan(&setID); err != nil {
			return fmt.Errorf("pending TOTP recovery-key set is missing: %w", err)
		}
		delete := `DELETE FROM recovery_acknowledgements WHERE user_type = 'admin' AND user_id = ? AND credential_kind = 'totp'`
		insert := `INSERT INTO recovery_acknowledgements (id_hash, user_type, user_id, credential_kind, credential_id, set_id, set_digest, expires_at, used_at) VALUES (?, 'admin', ?, 'totp', ?, ?, ?, ?, NULL)`
		if isPostgres(r.db) {
			delete = adminPostgresSQL(delete)
			insert = adminPostgresSQL(insert)
		}
		if _, err := adminTxExec(ctx, tx, r.db.GetType(), delete, adminID); err != nil {
			return err
		}
		if _, err := adminTxExec(ctx, tx, r.db.GetType(), insert, hash, adminID, strconv.FormatInt(credentialID, 10), setID, setHash, expiresAt); err != nil {
			return err
		}
		return nil
	})
}

func (r *Repository) acknowledgeTOTPRecoveryCodesWithID(ctx context.Context, adminID int, hash string, now int64) error {
	return r.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		selectAck := `SELECT credential_id, set_id, set_digest FROM recovery_acknowledgements WHERE id_hash = ? AND user_type = 'admin' AND user_id = ? AND credential_kind = 'totp' AND expires_at > ? AND used_at IS NULL`
		consumeAck := `UPDATE recovery_acknowledgements SET used_at = ? WHERE id_hash = ? AND user_type = 'admin' AND user_id = ? AND credential_kind = 'totp' AND expires_at > ? AND used_at IS NULL`
		activate := `UPDATE totp_secrets SET state = 'active', pending_expires_at = NULL WHERE id = ? AND user_type = 'admin' AND user_id = ? AND state = 'pending_ack' AND pending_expires_at > ?`
		activateKeys := `UPDATE recovery_keys SET state = 'active' WHERE user_type = 'admin' AND user_id = ? AND set_id = ? AND state = 'pending_ack' AND used_at IS NULL`
		deleteOldKeys := `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND set_id <> ?`
		if isPostgres(r.db) {
			selectAck = adminPostgresSQL(selectAck) + ` FOR UPDATE`
			consumeAck = adminPostgresSQL(consumeAck)
			activate = adminPostgresSQL(activate)
			activateKeys = adminPostgresSQL(activateKeys)
			deleteOldKeys = adminPostgresSQL(deleteOldKeys)
		}
		var credentialID, setID, expectedSetHash string
		if err := adminTxQueryRow(ctx, tx, r.db.GetType(), selectAck, hash, adminID, now).Scan(&credentialID, &setID, &expectedSetHash); err != nil {
			return fmt.Errorf("TOTP recovery-key acknowledgment is invalid or expired")
		}
		keyQuery := `SELECT key_hash FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND set_id = ? AND state = 'pending_ack' AND used_at IS NULL`
		if isPostgres(r.db) {
			keyQuery = adminPostgresSQL(keyQuery)
		}
		keyRows, err := adminTxQuery(ctx, tx, r.db.GetType(), keyQuery, adminID, setID)
		if err != nil {
			return err
		}
		var hashes []string
		for keyRows.Next() {
			var keyHash string
			if err := keyRows.Scan(&keyHash); err != nil {
				_ = keyRows.Close()
				return err
			}
			hashes = append(hashes, keyHash)
		}
		if err := keyRows.Close(); err != nil {
			return err
		}
		if len(hashes) == 0 || subtle.ConstantTimeCompare([]byte(adminRecoveryKeySetHash(hashes)), []byte(expectedSetHash)) != 1 {
			return fmt.Errorf("TOTP recovery-key set does not match acknowledgment")
		}
		result, err := adminTxExec(ctx, tx, r.db.GetType(), consumeAck, now, hash, adminID, now)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return fmt.Errorf("TOTP recovery-key acknowledgment is invalid or expired")
		}
		result, err = adminTxExec(ctx, tx, r.db.GetType(), activate, credentialID, adminID, now)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return fmt.Errorf("TOTP recovery keys are not ready for acknowledgment")
		}
		result, err = adminTxExec(ctx, tx, r.db.GetType(), activateKeys, adminID, setID)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed == 0 {
			return fmt.Errorf("TOTP recovery keys are not ready for acknowledgment")
		}
		if _, err := adminTxExec(ctx, tx, r.db.GetType(), deleteOldKeys, adminID, setID); err != nil {
			return err
		}
		return nil
	})
}

func (r *Repository) countTOTPRecoveryCodes(ctx context.Context, adminID int) (int, error) {
	var count int
	query := `SELECT COUNT(*) FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND used_at IS NULL`
	if isPostgres(r.db) {
		query = adminPostgresSQL(query)
	}
	err := r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, adminID).Scan(&count)
	})
	return count, err
}

func (r *Repository) consumeTOTPRecoveryCode(ctx context.Context, adminID int, codeHash string) (bool, error) {
	query := `UPDATE recovery_keys SET used_at = ? WHERE user_type = 'admin' AND user_id = ? AND key_hash = ? AND state = 'active' AND used_at IS NULL AND (EXISTS (SELECT 1 FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state = 'active') OR EXISTS (SELECT 1 FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND state = 'active'))`
	if isPostgres(r.db) {
		query = adminPostgresSQL(query)
	}
	var consumed bool
	err := r.db.WriteForTable(ctx, "recovery_keys", func(tx *sql.Tx) error {
		result, err := adminTxExec(ctx, tx, r.db.GetType(), query, time.Now().UTC().Unix(), adminID, codeHash, adminID, adminID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		consumed = changed == 1
		return err
	})
	return consumed, err
}

func (r *Repository) storePasskeyRecoveryCodes(ctx context.Context, adminID int, hashes []string) error {
	if len(hashes) == 0 {
		return fmt.Errorf("passkey recovery keys are required")
	}
	return r.db.WriteForTable(ctx, "recovery_keys", func(tx *sql.Tx) error {
		active := `SELECT COUNT(*) FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'active' AND used_at IS NULL`
		if isPostgres(r.db) {
			active = adminPostgresSQL(active)
		}
		var activeKeys int
		if err := adminTxQueryRow(ctx, tx, r.db.GetType(), active, adminID).Scan(&activeKeys); err != nil {
			return err
		}
		if activeKeys > 0 {
			return nil
		}
		delete := `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack'`
		insert := `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('admin', ?, ?, ?, 'pending_ack', NULL, ?)`
		if isPostgres(r.db) {
			delete = adminPostgresSQL(delete)
			insert = adminPostgresSQL(insert)
		}
		if _, err := adminTxExec(ctx, tx, r.db.GetType(), delete, adminID); err != nil {
			return err
		}
		setID, err := newAdminMFAID()
		if err != nil {
			return err
		}
		now := time.Now().UTC().Unix()
		for _, hash := range hashes {
			if _, err := adminTxExec(ctx, tx, r.db.GetType(), insert, adminID, setID, hash, now); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *Repository) replaceRecoveryKeySet(ctx context.Context, adminID int, hashes []string) error {
	if len(hashes) == 0 {
		return fmt.Errorf("at least one recovery key is required")
	}
	return r.db.WriteForTable(ctx, "recovery_keys", func(tx *sql.Tx) error {
		setID, err := newAdminMFAID()
		if err != nil {
			return err
		}
		remove := `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ?`
		insert := `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('admin', ?, ?, ?, 'active', NULL, ?)`
		if isPostgres(r.db) {
			remove = adminPostgresSQL(remove)
			insert = adminPostgresSQL(insert)
		}
		if _, err := adminTxExec(ctx, tx, r.db.GetType(), remove, adminID); err != nil {
			return err
		}
		now := time.Now().UTC().Unix()
		for _, hash := range hashes {
			if _, err := adminTxExec(ctx, tx, r.db.GetType(), insert, adminID, setID, hash, now); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *Repository) deleteTOTP(ctx context.Context, adminID int) error {
	return r.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		countQuery := `SELECT COUNT(*) FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND state = 'active'`
		if isPostgres(r.db) {
			countQuery = adminPostgresSQL(countQuery)
		}
		var activePasskeys int
		if err := adminTxQueryRow(ctx, tx, r.db.GetType(), countQuery, adminID).Scan(&activePasskeys); err != nil {
			return err
		}
		for _, query := range []string{
			`DELETE FROM recovery_acknowledgements WHERE user_type = 'admin' AND user_id = ? AND credential_kind = 'totp'`,
			`DELETE FROM totp_secrets WHERE user_type = 'admin' AND user_id = ?`,
		} {
			if isPostgres(r.db) {
				query = adminPostgresSQL(query)
			}
			if _, err := adminTxExec(ctx, tx, r.db.GetType(), query, adminID); err != nil {
				return err
			}
		}
		if activePasskeys == 0 {
			query := `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ?`
			if isPostgres(r.db) {
				query = adminPostgresSQL(query)
			}
			if _, err := adminTxExec(ctx, tx, r.db.GetType(), query, adminID); err != nil {
				return err
			}
		}
		return nil
	})
}

func newAdminMFAID() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func adminPostgresSQL(query string) string {
	for index := 1; strings.Contains(query, "?"); index++ {
		query = strings.Replace(query, "?", fmt.Sprintf("$%d", index), 1)
	}
	return query
}

func isPostgres(db *database.Database) bool {
	return db.GetType() == "postgres" || db.GetType() == "postgresql"
}
