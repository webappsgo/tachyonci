package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/tachyonci/src/database"
)

func adminReadRow(ctx context.Context, db *database.Database, query string, args []any, scan func(*sql.Row) error) error {
	query, err := adminTxSQL(db.GetType(), query)
	if err != nil {
		return err
	}
	return db.Read(ctx, func(reader database.ReadQuerier) error {
		return scan(reader.QueryRow(query, args...))
	})
}

func adminReadRows(ctx context.Context, db *database.Database, query string, args []any, read func(*sql.Rows) error) error {
	query, err := adminTxSQL(db.GetType(), query)
	if err != nil {
		return err
	}
	return db.Read(ctx, func(reader database.ReadQuerier) error {
		rows, err := reader.Query(query, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		return read(rows)
	})
}

func adminWriteExec(ctx context.Context, db *database.Database, table, query string, args ...any) (sql.Result, error) {
	var result sql.Result
	err := db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
		var err error
		result, err = adminTxExec(ctx, tx, db.GetType(), query, args...)
		return err
	})
	return result, err
}

type PasskeySummary struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Created  int64  `json:"created_at"`
	LastUsed int64  `json:"last_used,omitempty"`
	Enabled  bool   `json:"enabled"`
}

type WebAuthnUser struct {
	Account     *Account
	Handle      []byte
	Credentials []webauthn.Credential
}

func (u *WebAuthnUser) WebAuthnID() []byte                         { return u.Handle }
func (u *WebAuthnUser) WebAuthnName() string                       { return u.Account.Username }
func (u *WebAuthnUser) WebAuthnDisplayName() string                { return u.Account.Username }
func (u *WebAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

type storedPasskey struct {
	ID       string
	Name     string
	Created  int64
	LastUsed int64
	Enabled  bool
}

type webAuthnChallenge struct {
	AdminID int
	Purpose string
	RPID    string
	Origin  string
	Binding string
	Data    string
}

func (r *Repository) ensureWebAuthnHandle(ctx context.Context, adminID int, rpID string) ([]byte, error) {
	query := `SELECT user_handle FROM webauthn_users WHERE user_type = 'admin' AND user_id = ? AND rp_id = ?`
	if isPostgres(r.db) {
		query = adminPostgresSQL(query)
	}
	var encoded string
	err := adminReadRow(ctx, r.db, query, []any{adminID, rpID}, func(row *sql.Row) error { return row.Scan(&encoded) })
	if err == nil {
		return base64.RawURLEncoding.DecodeString(encoded)
	}
	if err != sql.ErrNoRows {
		return nil, err
	}
	handle := make([]byte, 32)
	if _, err := rand.Read(handle); err != nil {
		return nil, err
	}
	encoded = base64.RawURLEncoding.EncodeToString(handle)
	insert := `INSERT INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('admin', ?, ?, ?)`
	if isPostgres(r.db) {
		insert = adminPostgresSQL(insert) + ` ON CONFLICT (user_type, user_id, rp_id) DO NOTHING`
	} else if r.db.Dialect() == "sqlite" {
		insert = `INSERT OR IGNORE INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('admin', ?, ?, ?)`
	} else {
		insert = `INSERT IGNORE INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('admin', ?, ?, ?)`
	}
	err = r.db.WriteForTable(ctx, "webauthn_users", func(tx *sql.Tx) error {
		if _, err := adminTxExec(ctx, tx, r.db.GetType(), insert, adminID, rpID, encoded); err != nil {
			return err
		}
		return adminTxQueryRow(ctx, tx, r.db.GetType(), query, adminID, rpID).Scan(&encoded)
	})
	if err != nil {
		return nil, err
	}
	return base64.RawURLEncoding.DecodeString(encoded)
}

func (r *Repository) passkeyUser(ctx context.Context, account *Account, rpID string, handleOverride []byte) (*WebAuthnUser, error) {
	handle := handleOverride
	if len(handle) == 0 {
		query := `SELECT user_handle FROM webauthn_users WHERE user_type = 'admin' AND user_id = ? AND rp_id = ?`
		if isPostgres(r.db) {
			query = adminPostgresSQL(query)
		}
		var encoded string
		err := adminReadRow(ctx, r.db, query, []any{account.ID, rpID}, func(row *sql.Row) error { return row.Scan(&encoded) })
		if err != nil && err != sql.ErrNoRows {
			return nil, err
		}
		if err == nil {
			handle, err = base64.RawURLEncoding.DecodeString(encoded)
			if err != nil {
				return nil, err
			}
		}
	}
	user := &WebAuthnUser{Account: account, Handle: handle}
	query := `SELECT credential_json, credential_id, public_key, sign_count, transports, aaguid FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND rp_id = ? AND state = 'active' ORDER BY created_at`
	if isPostgres(r.db) {
		query = adminPostgresSQL(query)
	}
	err := adminReadRows(ctx, r.db, query, []any{account.ID, rpID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var credentialJSON, credentialID, publicKey, transports, aaguid string
			var signCount uint32
			if err := rows.Scan(&credentialJSON, &credentialID, &publicKey, &signCount, &transports, &aaguid); err != nil {
				return err
			}
			var credential webauthn.Credential
			if credentialJSON != "" {
				if err := json.Unmarshal([]byte(credentialJSON), &credential); err != nil {
					return fmt.Errorf("decode stored passkey: %w", err)
				}
			} else if err := decodePasskeyFields(&credential, credentialID, publicKey, signCount, transports, aaguid); err != nil {
				return err
			}
			user.Credentials = append(user.Credentials, credential)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return user, nil
}

func (r *Repository) savePasskey(ctx context.Context, adminID int, rpID, name string, handle []byte, credential *webauthn.Credential, hashes []string, acknowledgementHash string, expires int64) error {
	if len(handle) == 0 || credential == nil || len(credential.ID) == 0 || len(credential.PublicKey) == 0 || len(hashes) != 10 || acknowledgementHash == "" {
		return fmt.Errorf("passkey credential is incomplete")
	}
	credentialData, err := json.Marshal(credential)
	if err != nil {
		return err
	}
	passkeyID, err := newAdminPasskeyID()
	if err != nil {
		return err
	}
	handleString := base64.RawURLEncoding.EncodeToString(handle)
	transportData, err := json.Marshal(credential.Transport)
	if err != nil {
		return err
	}
	state, pendingExpiresAt := "pending_ack", expires
	return r.db.WriteForTable(ctx, "passkeys", func(tx *sql.Tx) error {
		for _, query := range []string{
			`DELETE FROM recovery_acknowledgements WHERE user_type = 'admin' AND user_id = ?`,
			`DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack'`,
			`DELETE FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack'`,
			`DELETE FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state <> 'active'`,
		} {
			if isPostgres(r.db) {
				query = adminPostgresSQL(query)
			}
			if _, err := adminTxExec(ctx, tx, r.db.GetType(), query, adminID); err != nil {
				return err
			}
		}
		insertUser := `INSERT INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('admin', ?, ?, ?)`
		if isPostgres(r.db) {
			insertUser = adminPostgresSQL(insertUser) + ` ON CONFLICT (user_type, user_id, rp_id) DO NOTHING`
		} else if r.db.Dialect() == "sqlite" {
			insertUser = `INSERT OR IGNORE INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('admin', ?, ?, ?)`
		} else {
			insertUser = `INSERT IGNORE INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('admin', ?, ?, ?)`
		}
		if _, err := adminTxExec(ctx, tx, r.db.GetType(), insertUser, adminID, rpID, handleString); err != nil {
			return err
		}
		insert := `INSERT INTO passkeys (id, credential_id, user_type, user_id, rp_id, name, public_key, sign_count, transports, aaguid, state, pending_expires_at, created_at, last_used, credential_json) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`
		if isPostgres(r.db) {
			insert = adminPostgresSQL(insert)
		}
		if _, err := adminTxExec(ctx, tx, r.db.GetType(), insert,
			passkeyID,
			base64.RawURLEncoding.EncodeToString(credential.ID),
			adminID,
			rpID,
			name,
			base64.StdEncoding.EncodeToString(credential.PublicKey),
			credential.Authenticator.SignCount,
			string(transportData),
			hex.EncodeToString(credential.Authenticator.AAGUID),
			state,
			pendingExpiresAt,
			time.Now().UTC().Unix(),
			string(credentialData),
		); err != nil {
			return fmt.Errorf("store passkey: %w", err)
		}
		setID, err := newAdminMFAID()
		if err != nil {
			return err
		}
		insertKey := `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('admin', ?, ?, ?, 'pending_ack', NULL, ?)`
		if isPostgres(r.db) {
			insertKey = adminPostgresSQL(insertKey)
		}
		now := time.Now().UTC().Unix()
		for _, hash := range hashes {
			if _, err := adminTxExec(ctx, tx, r.db.GetType(), insertKey, adminID, setID, hash, now); err != nil {
				return err
			}
		}
		insertAck := `INSERT INTO recovery_acknowledgements (id_hash, user_type, user_id, credential_kind, credential_id, set_id, set_digest, expires_at, used_at) VALUES (?, 'admin', ?, 'passkey', ?, ?, ?, ?, NULL)`
		if isPostgres(r.db) {
			insertAck = adminPostgresSQL(insertAck)
		}
		if _, err := adminTxExec(ctx, tx, r.db.GetType(), insertAck, acknowledgementHash, adminID, passkeyID, setID, adminRecoveryKeySetHash(hashes), expires); err != nil {
			return err
		}
		return nil
	})
}

func (r *Repository) listPasskeys(ctx context.Context, adminID int, rpID string) ([]storedPasskey, error) {
	query := `SELECT id, name, created_at, COALESCE(last_used, 0), state FROM passkeys WHERE user_type = 'admin' AND user_id = ? ORDER BY created_at`
	args := []any{adminID}
	if rpID != "" {
		query = `SELECT id, name, created_at, COALESCE(last_used, 0), state FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND rp_id = ? ORDER BY created_at`
		args = append(args, rpID)
	}
	if isPostgres(r.db) {
		query = adminPostgresSQL(query)
	}
	var result []storedPasskey
	err := adminReadRows(ctx, r.db, query, args, func(rows *sql.Rows) error {
		for rows.Next() {
			var item storedPasskey
			var state string
			if err := rows.Scan(&item.ID, &item.Name, &item.Created, &item.LastUsed, &state); err != nil {
				return err
			}
			item.Enabled = state == "active"
			result = append(result, item)
		}
		return rows.Err()
	})
	return result, err
}

func (r *Repository) loadPasskey(ctx context.Context, credentialID []byte, rpID string) (*Account, *WebAuthnUser, error) {
	query := `SELECT user_id FROM passkeys WHERE user_type = 'admin' AND credential_id = ? AND rp_id = ? AND state = 'active'`
	if isPostgres(r.db) {
		query = adminPostgresSQL(query)
	}
	var adminID int
	if err := adminReadRow(ctx, r.db, query, []any{base64.RawURLEncoding.EncodeToString(credentialID), rpID}, func(row *sql.Row) error { return row.Scan(&adminID) }); err != nil {
		return nil, nil, err
	}
	account, err := r.GetByID(ctx, adminID)
	if err != nil || !account.Enabled {
		return nil, nil, ErrInvalidCredentials
	}
	user, err := r.passkeyUser(ctx, account, rpID, nil)
	return account, user, err
}

func (r *Repository) updatePasskey(ctx context.Context, credential *webauthn.Credential, rpID string) error {
	data, err := json.Marshal(credential)
	if err != nil {
		return err
	}
	query := `UPDATE passkeys SET credential_json = ?, sign_count = ?, last_used = ? WHERE user_type = 'admin' AND credential_id = ? AND rp_id = ? AND state = 'active'`
	if isPostgres(r.db) {
		query = adminPostgresSQL(query)
	}
	result, err := adminWriteExec(ctx, r.db, "passkeys", query, string(data), credential.Authenticator.SignCount, time.Now().UTC().Unix(), base64.RawURLEncoding.EncodeToString(credential.ID), rpID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return ErrInvalidCredentials
	}
	return nil
}

func (r *Repository) saveWebAuthnChallenge(ctx context.Context, token string, adminID int, purpose, rpID, origin, binding string, data []byte, expires time.Time) error {
	var session webauthn.SessionData
	if err := json.Unmarshal(data, &session); err != nil {
		return fmt.Errorf("decode WebAuthn session data: %w", err)
	}
	return r.saveCanonicalWebAuthnChallenge(ctx, token, adminID, purpose, rpID, origin, binding, session, data, expires)
}

func (r *Repository) saveCanonicalWebAuthnChallenge(ctx context.Context, token string, adminID int, purpose, rpID, origin, binding string, session webauthn.SessionData, data []byte, expires time.Time) error {
	hash := sha256.Sum256([]byte(token))
	query := `DELETE FROM webauthn_challenges WHERE expires_at <= ?`
	if isPostgres(r.db) {
		query = adminPostgresSQL(query)
	}
	purpose = canonicalAdminChallengePurpose(purpose)
	if purpose == "" {
		return fmt.Errorf("unsupported WebAuthn challenge purpose")
	}
	if origin == "" || (purpose == "registration" || purpose == "reauthentication") && binding == "" {
		return fmt.Errorf("WebAuthn challenge origin and binding are required")
	}
	insert := `INSERT INTO webauthn_challenges (id, purpose, user_type, user_id, binding, challenge, rp_id, origin, session_data, expires_at, used_at) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?, ?, NULL)`
	if isPostgres(r.db) {
		insert = adminPostgresSQL(insert)
	}
	return r.db.WriteForTable(ctx, "webauthn_challenges", func(tx *sql.Tx) error {
		if _, err := adminTxExec(ctx, tx, r.db.GetType(), query, time.Now().UTC().Unix()); err != nil {
			return err
		}
		_, err := adminTxExec(ctx, tx, r.db.GetType(), insert, hex.EncodeToString(hash[:]), purpose, adminID, binding, session.Challenge, rpID, origin, string(data), expires.UTC().Unix())
		return err
	})
}

func (r *Repository) consumeWebAuthnChallenge(ctx context.Context, token, purpose, rpID, origin, binding string) (webAuthnChallenge, error) {
	var stored webAuthnChallenge
	hash := sha256.Sum256([]byte(token))
	hashText := hex.EncodeToString(hash[:])
	expectedPurpose := canonicalAdminChallengePurpose(purpose)
	if expectedPurpose == "" {
		return stored, ErrInvalidCredentials
	}
	err := r.db.WriteForTable(ctx, "webauthn_challenges", func(tx *sql.Tx) error {
		query := `SELECT user_id, purpose, rp_id, origin, binding, session_data, expires_at FROM webauthn_challenges WHERE id = ? AND user_type = 'admin'`
		if isPostgres(r.db) {
			query = adminPostgresSQL(query) + ` FOR UPDATE`
		}
		var expires int64
		if err := adminTxQueryRow(ctx, tx, r.db.GetType(), query, hashText).Scan(&stored.AdminID, &stored.Purpose, &stored.RPID, &stored.Origin, &stored.Binding, &stored.Data, &expires); err != nil {
			return ErrInvalidCredentials
		}
		if stored.Purpose != expectedPurpose || stored.RPID != rpID || stored.Origin != origin || stored.Binding != binding || expires <= time.Now().UTC().Unix() {
			return ErrInvalidCredentials
		}
		delete := `DELETE FROM webauthn_challenges WHERE id = ? AND user_type = 'admin' AND user_id = ? AND expires_at > ?`
		if isPostgres(r.db) {
			delete = adminPostgresSQL(delete)
		}
		result, err := adminTxExec(ctx, tx, r.db.GetType(), delete, hashText, stored.AdminID, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil || rows != 1 {
			return ErrInvalidCredentials
		}
		return nil
	})
	if err != nil {
		return stored, err
	}
	stored.Purpose = purpose
	return stored, nil
}

func (r *Repository) deletePasskey(ctx context.Context, adminID int, rpID, id string) error {
	id = strings.TrimSpace(id)
	query := `DELETE FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND (id = ? OR credential_id = ?)`
	args := []any{adminID, id, id}
	if rpID != "" {
		query += ` AND rp_id = ?`
		args = append(args, rpID)
	}
	if isPostgres(r.db) {
		query = adminPostgresSQL(query)
	}
	result, err := adminWriteExec(ctx, r.db, "passkeys", query, args...)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return ErrInvalidCredentials
	}
	return nil
}

func (r *Repository) activatePasskeyAfterRecoveryAck(ctx context.Context, adminID int, acknowledgementHash string, now int64) error {
	return r.db.WriteForTable(ctx, "passkeys", func(tx *sql.Tx) error {
		selectAck := `SELECT credential_id, set_id, set_digest FROM recovery_acknowledgements WHERE id_hash = ? AND user_type = 'admin' AND user_id = ? AND credential_kind = 'passkey' AND expires_at > ? AND used_at IS NULL`
		consumeAck := `UPDATE recovery_acknowledgements SET used_at = ? WHERE id_hash = ? AND user_type = 'admin' AND user_id = ? AND credential_kind = 'passkey' AND expires_at > ? AND used_at IS NULL`
		update := `UPDATE passkeys SET state = 'active', pending_expires_at = NULL WHERE user_type = 'admin' AND user_id = ? AND id = ? AND state = 'pending_ack' AND pending_expires_at > ?`
		if isPostgres(r.db) {
			selectAck = adminPostgresSQL(selectAck) + ` FOR UPDATE`
			consumeAck = adminPostgresSQL(consumeAck)
			update = adminPostgresSQL(update)
		}
		var credentialID, setID, expectedSetHash string
		if err := adminTxQueryRow(ctx, tx, r.db.GetType(), selectAck, acknowledgementHash, adminID, now).Scan(&credentialID, &setID, &expectedSetHash); err != nil {
			return ErrInvalidCredentials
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
		if len(hashes) == 0 || subtle.ConstantTimeCompare([]byte(adminRecoveryKeySetHash(hashes)), []byte(expectedSetHash)) != 1 {
			return ErrInvalidCredentials
		}
		result, err := adminTxExec(ctx, tx, r.db.GetType(), consumeAck, now, acknowledgementHash, adminID, now)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return ErrInvalidCredentials
		}
		result, err = adminTxExec(ctx, tx, r.db.GetType(), update, adminID, credentialID, now)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return ErrInvalidCredentials
		}
		activateKeys := `UPDATE recovery_keys SET state = 'active' WHERE user_type = 'admin' AND user_id = ? AND set_id = ? AND state = 'pending_ack' AND used_at IS NULL`
		deleteOldKeys := `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND set_id <> ?`
		if isPostgres(r.db) {
			activateKeys = adminPostgresSQL(activateKeys)
			deleteOldKeys = adminPostgresSQL(deleteOldKeys)
		}
		result, err = adminTxExec(ctx, tx, r.db.GetType(), activateKeys, adminID, setID)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed == 0 {
			return fmt.Errorf("recovery keys must be saved before enabling the passkey")
		}
		if _, err := adminTxExec(ctx, tx, r.db.GetType(), deleteOldKeys, adminID, setID); err != nil {
			return err
		}
		return nil
	})
}

func (r *Repository) renamePasskey(ctx context.Context, adminID int, rpID, id, name string) error {
	_ = rpID
	query := `UPDATE passkeys SET name = ? WHERE user_type = 'admin' AND user_id = ? AND (id = ? OR credential_id = ?)`
	if isPostgres(r.db) {
		query = adminPostgresSQL(query)
	}
	result, err := adminWriteExec(ctx, r.db, "passkeys", query, name, adminID, strings.TrimSpace(id), strings.TrimSpace(id))
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return ErrInvalidCredentials
	}
	return nil
}

func (r *Repository) countPasskeys(ctx context.Context, adminID int, rpID string) (int, error) {
	query := `SELECT COUNT(*) FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND state = 'active'`
	args := []any{adminID}
	if rpID != "" {
		query = `SELECT COUNT(*) FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND rp_id = ? AND state = 'active'`
		args = append(args, rpID)
	}
	if isPostgres(r.db) {
		query = adminPostgresSQL(query)
	}
	var count int
	err := adminReadRow(ctx, r.db, query, args, func(row *sql.Row) error { return row.Scan(&count) })
	return count, err
}

func decodePasskeyFields(credential *webauthn.Credential, credentialID, publicKey string, signCount uint32, transports, aaguid string) error {
	var err error
	credential.ID, err = base64.RawURLEncoding.DecodeString(credentialID)
	if err != nil {
		return fmt.Errorf("decode stored passkey ID: %w", err)
	}
	credential.PublicKey, err = base64.StdEncoding.DecodeString(publicKey)
	if err != nil {
		return fmt.Errorf("decode stored passkey public key: %w", err)
	}
	credential.Authenticator.SignCount = signCount
	if transports != "" {
		if err := json.Unmarshal([]byte(transports), &credential.Transport); err != nil {
			return fmt.Errorf("decode stored passkey transports: %w", err)
		}
	}
	if aaguid != "" {
		credential.Authenticator.AAGUID, err = hex.DecodeString(aaguid)
		if err != nil {
			return fmt.Errorf("decode stored passkey AAGUID: %w", err)
		}
	}
	return nil
}

func newAdminPasskeyID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	encoded := hex.EncodeToString(value)
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

func canonicalAdminChallengePurpose(purpose string) string {
	switch purpose {
	case "registration", "register":
		return "register"
	case "authentication", "login":
		return "login"
	case "reauthentication", "reauth":
		return "reauth"
	default:
		return ""
	}
}
