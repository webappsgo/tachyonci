package user

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

type userTOTPRecord struct {
	Secret               string
	PendingSecret        string
	Enabled              bool
	RecoveryAcknowledged bool
}

func (r *Repository) getUserTOTP(ctx context.Context, userID int) (userTOTPRecord, error) {
	query := `SELECT secret, state, EXISTS (SELECT 1 FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND state = 'active' AND used_at IS NULL) FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`
	resolved, err := database.ResolveSQLTableNames(r.db.GetType(), query)
	if err != nil {
		return userTOTPRecord{}, err
	}
	query = database.BindSQLPlaceholders(r.db.Dialect(), resolved)
	var record userTOTPRecord
	var state string
	var acknowledged bool
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, userID, userID).Scan(&record.Secret, &state, &acknowledged)
	})
	if err == sql.ErrNoRows {
		return record, nil
	}
	if err != nil {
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

func (r *Repository) savePendingUserTOTP(ctx context.Context, userID int, encryptedSecret string) error {
	return r.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		check := `SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state = 'active'`
		if isPostgresUserDB(r.db.GetType()) {
			check = userPostgresSQL(check)
		}
		var active int
		if err := userTxQueryRow(ctx, tx, r.db.GetType(), check, userID).Scan(&active); err != nil {
			return err
		}
		if active != 0 {
			return fmt.Errorf("TOTP is already enabled")
		}
		for _, query := range []string{
			`DELETE FROM recovery_acknowledgements WHERE user_type = 'user' AND user_id = ?`,
			`DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack'`,
			`DELETE FROM passkeys WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack'`,
			`DELETE FROM webauthn_challenges WHERE user_type = 'user' AND user_id = ? AND purpose = 'register'`,
			`DELETE FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state <> 'active'`,
		} {
			if isPostgresUserDB(r.db.GetType()) {
				query = userPostgresSQL(query)
			}
			if _, err := userTxExec(ctx, tx, r.db.GetType(), query, userID); err != nil {
				return err
			}
		}
		insert := `INSERT INTO totp_secrets (id, user_type, user_id, secret, state, pending_expires_at, created_at) VALUES (?, 'user', ?, ?, 'pending_setup', ?, ?)`
		if isPostgresUserDB(r.db.GetType()) {
			insert = userPostgresSQL(insert)
		}
		now := time.Now().UTC().Unix()
		if _, err := userTxExec(ctx, tx, r.db.GetType(), insert, userID, userID, encryptedSecret, now+15*60, now); err != nil {
			return err
		}
		return nil

	})
}

func (r *Repository) storeVerifiedUserTOTP(ctx context.Context, userID int, encryptedSecret string, acknowledged bool, hashes []string) error {
	return r.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		if len(hashes) == 0 {
			return fmt.Errorf("TOTP recovery keys are required before activation")
		}
		setID, err := newUserMFAID()
		if err != nil {
			return err
		}
		state := "pending_ack"
		if acknowledged {
			state = "active"
		}
		update := `UPDATE totp_secrets SET secret = ?, state = ?, pending_expires_at = ? WHERE user_type = 'user' AND user_id = ? AND secret = ? AND state = 'pending_setup' AND pending_expires_at > ?`
		if isPostgresUserDB(r.db.GetType()) {
			update = userPostgresSQL(update)
		}
		now := time.Now().UTC().Unix()
		expires := now + 15*60
		var pendingExpires any = expires
		if acknowledged {
			pendingExpires = nil
		}
		result, err := userTxExec(ctx, tx, r.db.GetType(), update, encryptedSecret, state, pendingExpires, userID, encryptedSecret, now)
		if err != nil {
			return err
		}
		if rows, err := result.RowsAffected(); err != nil || rows != 1 {
			return fmt.Errorf("pending TOTP enrollment changed; start setup again")
		}
		for _, query := range []string{
			`DELETE FROM recovery_acknowledgements WHERE user_type = 'user' AND user_id = ?`,
			`DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack'`,
		} {
			if isPostgresUserDB(r.db.GetType()) {
				query = userPostgresSQL(query)
			}
			if _, err := userTxExec(ctx, tx, r.db.GetType(), query, userID); err != nil {
				return err
			}
		}
		keyState := "pending_ack"
		if acknowledged {
			keyState = "active"
		}
		insert := `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('user', ?, ?, ?, ?, NULL, ?)`
		if isPostgresUserDB(r.db.GetType()) {
			insert = userPostgresSQL(insert)
		}
		for _, hash := range hashes {
			if _, err := userTxExec(ctx, tx, r.db.GetType(), insert, userID, setID, hash, keyState, now); err != nil {
				return err
			}
		}
		return nil

	})
}

func (r *Repository) acknowledgeUserTOTPRecoveryCodes(_ context.Context, _ int) error {
	return ErrInvalidTOTPRecoveryAcknowledgement
}

func (r *Repository) storeVerifiedUserTOTPWithAcknowledgement(ctx context.Context, userID int, encryptedSecret string, hashes []string, acknowledgementHash, credentialHash string, expiresAt int64) error {
	return r.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		if len(hashes) == 0 || acknowledgementHash == "" || credentialHash == "" || expiresAt <= time.Now().UTC().Unix() {
			return fmt.Errorf("pending TOTP acknowledgment is incomplete")
		}
		secretDigest := sha256.Sum256([]byte(encryptedSecret))
		if subtle.ConstantTimeCompare([]byte(credentialHash), []byte(hex.EncodeToString(secretDigest[:]))) != 1 {
			return ErrInvalidTOTPRecoveryAcknowledgement
		}
		setID, err := newUserMFAID()
		if err != nil {
			return err
		}
		now := time.Now().UTC().Unix()
		update := `UPDATE totp_secrets SET secret = ?, state = 'pending_ack', pending_expires_at = ? WHERE user_type = 'user' AND user_id = ? AND secret = ? AND state = 'pending_setup' AND pending_expires_at > ?`
		if isPostgresUserDB(r.db.GetType()) {
			update = userPostgresSQL(update)
		}
		result, err := userTxExec(ctx, tx, r.db.GetType(), update, encryptedSecret, expiresAt, userID, encryptedSecret, now)
		if err != nil {
			return err
		}
		if rows, err := result.RowsAffected(); err != nil || rows != 1 {
			return fmt.Errorf("pending TOTP enrollment changed; start setup again")
		}
		queryID := `SELECT id FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack'`
		if isPostgresUserDB(r.db.GetType()) {
			queryID = userPostgresSQL(queryID)
		}
		var credentialID int64
		if err := userTxQueryRow(ctx, tx, r.db.GetType(), queryID, userID).Scan(&credentialID); err != nil {
			return err
		}
		for _, query := range []string{
			`DELETE FROM recovery_acknowledgements WHERE user_type = 'user' AND user_id = ?`,
			`DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack'`,
		} {
			if isPostgresUserDB(r.db.GetType()) {
				query = userPostgresSQL(query)
			}
			if _, err := userTxExec(ctx, tx, r.db.GetType(), query, userID); err != nil {
				return err
			}
		}
		insertKey := `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('user', ?, ?, ?, 'pending_ack', NULL, ?)`
		insertAck := `INSERT INTO recovery_acknowledgements (id_hash, user_type, user_id, credential_kind, credential_id, set_id, set_digest, expires_at, used_at) VALUES (?, 'user', ?, 'totp', ?, ?, ?, ?, NULL)`
		if isPostgresUserDB(r.db.GetType()) {
			insertKey = userPostgresSQL(insertKey)
			insertAck = userPostgresSQL(insertAck)
		}
		for _, hash := range hashes {
			if _, err := userTxExec(ctx, tx, r.db.GetType(), insertKey, userID, setID, hash, now); err != nil {
				return err
			}
		}
		if _, err := userTxExec(ctx, tx, r.db.GetType(), insertAck, acknowledgementHash, userID, credentialHash, setID, recoveryKeySetHash(hashes), expiresAt); err != nil {
			return err
		}
		return nil

	})
}

func (r *Repository) acknowledgeUserTOTPRecoveryCodesWithID(ctx context.Context, userID int, acknowledgementHash string, now int64) error {
	return r.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		selectAck := `SELECT credential_id, set_id, set_digest FROM recovery_acknowledgements WHERE user_type = 'user' AND id_hash = ? AND user_id = ? AND credential_kind = 'totp' AND expires_at > ? AND used_at IS NULL`
		consumeAck := `UPDATE recovery_acknowledgements SET used_at = ? WHERE user_type = 'user' AND id_hash = ? AND user_id = ? AND credential_kind = 'totp' AND expires_at > ? AND used_at IS NULL`
		activate := `UPDATE totp_secrets SET state = 'active', pending_expires_at = NULL WHERE user_type = 'user' AND id = ? AND user_id = ? AND state = 'pending_ack' AND pending_expires_at > ?`
		activateKeys := `UPDATE recovery_keys SET state = 'active' WHERE user_type = 'user' AND user_id = ? AND set_id = ? AND state = 'pending_ack' AND used_at IS NULL`
		deleteOldKeys := `DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND set_id <> ?`
		if isPostgresUserDB(r.db.GetType()) {
			selectAck = userPostgresSQL(selectAck) + ` FOR UPDATE`
			consumeAck = userPostgresSQL(consumeAck)
			activate = userPostgresSQL(activate)
			activateKeys = userPostgresSQL(activateKeys)
			deleteOldKeys = userPostgresSQL(deleteOldKeys)
		}
		var credentialID, setID, expectedSetHash string
		if err := userTxQueryRow(ctx, tx, r.db.GetType(), selectAck, acknowledgementHash, userID, now).Scan(&credentialID, &setID, &expectedSetHash); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInvalidTOTPRecoveryAcknowledgement
			}
			return err
		}
		selectSecret := `SELECT id, secret FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack' AND pending_expires_at > ?`
		if isPostgresUserDB(r.db.GetType()) {
			selectSecret = userPostgresSQL(selectSecret)
		}
		var secret string
		var totpID int64
		if err := userTxQueryRow(ctx, tx, r.db.GetType(), selectSecret, userID, now).Scan(&totpID, &secret); err != nil {
			return ErrInvalidTOTPRecoveryAcknowledgement
		}
		secretDigest := sha256.Sum256([]byte(secret))
		if subtle.ConstantTimeCompare([]byte(credentialID), []byte(hex.EncodeToString(secretDigest[:]))) != 1 {
			return ErrInvalidTOTPRecoveryAcknowledgement
		}
		keyQuery := `SELECT key_hash FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND set_id = ? AND state = 'pending_ack' AND used_at IS NULL`
		if isPostgresUserDB(r.db.GetType()) {
			keyQuery = userPostgresSQL(keyQuery)
		}
		keyRows, err := userTxQuery(ctx, tx, r.db.GetType(), keyQuery, userID, setID)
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
		if len(hashes) == 0 || subtle.ConstantTimeCompare([]byte(recoveryKeySetHash(hashes)), []byte(expectedSetHash)) != 1 {
			return ErrInvalidTOTPRecoveryAcknowledgement
		}
		result, err := userTxExec(ctx, tx, r.db.GetType(), consumeAck, now, acknowledgementHash, userID, now)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return ErrInvalidTOTPRecoveryAcknowledgement
		}
		result, err = userTxExec(ctx, tx, r.db.GetType(), activate, totpID, userID, now)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return ErrInvalidTOTPRecoveryAcknowledgement
		}
		result, err = userTxExec(ctx, tx, r.db.GetType(), activateKeys, userID, setID)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed == 0 {
			return ErrInvalidTOTPRecoveryAcknowledgement
		}
		if _, err := userTxExec(ctx, tx, r.db.GetType(), deleteOldKeys, userID, setID); err != nil {
			return err
		}
		return nil

	})
}

func recoveryKeySetHash(hashes []string) string {
	ordered := append([]string(nil), hashes...)
	sort.Strings(ordered)
	digest := sha256.Sum256([]byte(strings.Join(ordered, "\n")))
	return hex.EncodeToString(digest[:])
}

func (r *Repository) consumeUserRecoveryCode(ctx context.Context, userID int, codeHash string) (bool, error) {
	query := `UPDATE recovery_keys SET used_at = ? WHERE user_type = 'user' AND user_id = ? AND key_hash = ? AND state = 'active' AND used_at IS NULL AND (EXISTS (SELECT 1 FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state = 'active') OR EXISTS (SELECT 1 FROM passkeys WHERE user_type = 'user' AND user_id = ? AND state = 'active'))`
	consumed := false
	err := r.db.WriteForTable(ctx, "recovery_keys", func(tx *sql.Tx) error {
		result, err := userTxExec(ctx, tx, r.db.GetType(), query, time.Now().UTC().Unix(), userID, codeHash, userID, userID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		consumed = changed == 1
		return err
	})
	return consumed, err
}

func (r *Repository) disableUserTOTP(ctx context.Context, userID int, recoveryHash string) error {
	return r.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		query := `SELECT id FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state = 'active' AND secret <> ''`
		countPasskeys := `SELECT COUNT(*) FROM passkeys WHERE user_type = 'user' AND user_id = ? AND state = 'active'`
		if isPostgresUserDB(r.db.GetType()) {
			query = userPostgresSQL(query)
			countPasskeys = userPostgresSQL(countPasskeys)
		}
		var credentialID int64
		if err := userTxQueryRow(ctx, tx, r.db.GetType(), query, userID).Scan(&credentialID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInvalidCredentials
			}
			return err
		}
		if recoveryHash != "" {
			consume := `UPDATE recovery_keys SET used_at = ? WHERE user_type = 'user' AND user_id = ? AND key_hash = ? AND state = 'active' AND used_at IS NULL`
			if isPostgresUserDB(r.db.GetType()) {
				consume = userPostgresSQL(consume)
			}
			result, err := userTxExec(ctx, tx, r.db.GetType(), consume, time.Now().UTC().Unix(), userID, recoveryHash)
			if err != nil {
				return err
			}
			if rows, err := result.RowsAffected(); err != nil || rows != 1 {
				return ErrInvalidCredentials
			}
		}
		var passkeys int
		if err := userTxQueryRow(ctx, tx, r.db.GetType(), countPasskeys, userID).Scan(&passkeys); err != nil {
			return err
		}
		for _, q := range []string{
			`DELETE FROM recovery_acknowledgements WHERE user_type = 'user' AND user_id = ? AND credential_kind = 'totp'`,
			`DELETE FROM totp_secrets WHERE user_type = 'user' AND id = ? AND user_id = ?`,
		} {
			if isPostgresUserDB(r.db.GetType()) {
				q = userPostgresSQL(q)
			}
			if strings.Contains(q, "DELETE FROM totp_secrets") {
				if _, err := userTxExec(ctx, tx, r.db.GetType(), q, credentialID, userID); err != nil {
					return err
				}
			} else if _, err := userTxExec(ctx, tx, r.db.GetType(), q, userID); err != nil {
				return err
			}
		}
		if passkeys == 0 {
			query := `DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ?`
			if isPostgresUserDB(r.db.GetType()) {
				query = userPostgresSQL(query)
			}
			if _, err := userTxExec(ctx, tx, r.db.GetType(), query, userID); err != nil {
				return err
			}
		}
		return nil

	})
}

func (r *Repository) replaceUserRecoveryCodes(ctx context.Context, userID int, hashes []string) error {
	return r.replaceRecoveryKeySet(ctx, userID, hashes)
}

func (r *Repository) replaceRecoveryKeySet(ctx context.Context, userID int, hashes []string) error {
	return r.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		if len(hashes) == 0 {
			return fmt.Errorf("at least one recovery key is required")
		}
		setID, err := newUserMFAID()
		if err != nil {
			return err
		}
		delete := `DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ?`
		insert := `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('user', ?, ?, ?, 'active', NULL, ?)`
		if isPostgresUserDB(r.db.GetType()) {
			delete = userPostgresSQL(delete)
			insert = userPostgresSQL(insert)
		}
		if _, err := userTxExec(ctx, tx, r.db.GetType(), delete, userID); err != nil {
			return err
		}
		now := time.Now().UTC().Unix()
		for _, hash := range hashes {
			if _, err := userTxExec(ctx, tx, r.db.GetType(), insert, userID, setID, hash, now); err != nil {
				return err
			}
		}
		return nil

	})
}

func (r *Repository) disableUserMFAByAdmin(ctx context.Context, userID int, now int64) (int64, error) {
	var revoked int64
	err := r.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		var totpCount, passkeyCount int
		totpQuery := database.BindSQLPlaceholders(r.db.GetType(), `SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state = 'active' AND secret <> ''`)
		if err := userTxQueryRow(ctx, tx, r.db.GetType(), totpQuery, userID).Scan(&totpCount); err != nil {
			return err
		}
		passkeyQuery := database.BindSQLPlaceholders(r.db.GetType(), `SELECT COUNT(*) FROM passkeys WHERE user_type = 'user' AND user_id = ? AND state = 'active'`)
		if err := userTxQueryRow(ctx, tx, r.db.GetType(), passkeyQuery, userID).Scan(&passkeyCount); err != nil {
			return err
		}
		if totpCount == 0 && passkeyCount == 0 {
			return ErrUserMFANotEnabled
		}
		for _, query := range []string{
			`DELETE FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`,
			`DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ?`,
			`DELETE FROM recovery_acknowledgements WHERE user_type = 'user' AND user_id = ? AND used_at IS NULL`,
		} {
			query = database.BindSQLPlaceholders(r.db.GetType(), query)
			if _, err := userTxExec(ctx, tx, r.db.GetType(), query, userID); err != nil {
				return err
			}
		}
		revoke := database.BindSQLPlaceholders(r.db.GetType(), `UPDATE user_sessions SET expires_at = ? WHERE user_id = ? AND expires_at > ?`)
		result, err := userTxExec(ctx, tx, r.db.GetType(), revoke, now, userID, now)
		if err != nil {
			return err
		}
		revoked, err = result.RowsAffected()
		if err != nil {
			return err
		}
		return nil
	})
	return revoked, err
}

func newUserMFAID() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func userPostgresSQL(query string) string {
	for index := 1; strings.Contains(query, "?"); index++ {
		query = strings.Replace(query, "?", fmt.Sprintf("$%d", index), 1)
	}
	return query
}

func isPostgresUserDB(dialect string) bool {
	return dialect == "postgres" || dialect == "postgresql"
}
