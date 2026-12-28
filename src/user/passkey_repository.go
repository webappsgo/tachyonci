package user

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/tachyonci/src/database"
)

type storedUserPasskey struct {
	ID, Name          string
	Created, LastUsed int64
	Enabled           bool
}
type storedUserWebAuthnChallenge struct {
	UserID                               int
	Purpose, RPID, Origin, Binding, Data string
}

func passkeyReadRow(ctx context.Context, r *Repository, query string, args []any, dest ...any) error {
	resolved, err := userTxSQL(r.db.GetType(), query)
	if err != nil {
		return err
	}
	return r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(resolved, args...).Scan(dest...)
	})
}

func passkeyWrite(ctx context.Context, r *Repository, table, query string, args ...any) (int64, error) {
	var affected int64
	err := r.db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
		result, err := userTxExec(ctx, tx, r.db.GetType(), query, args...)
		if err != nil {
			return err
		}
		affected, err = result.RowsAffected()
		return err
	})
	return affected, err
}

func (r *Repository) ensureWebAuthnHandle(ctx context.Context, userID int, rpID string) ([]byte, error) {
	q := `SELECT user_handle FROM webauthn_users WHERE user_type = 'user' AND user_id = ? AND rp_id = ?`
	var value string
	err := passkeyReadRow(ctx, r, q, []any{userID, rpID}, &value)
	if err == nil {
		return base64.RawURLEncoding.DecodeString(value)
	}
	if err != sql.ErrNoRows {
		return nil, err
	}
	handle := make([]byte, 32)
	if _, err = rand.Read(handle); err != nil {
		return nil, err
	}
	value = base64.RawURLEncoding.EncodeToString(handle)
	switch r.db.GetType() {
	case "mssql", "sqlserver":
		q = `MERGE INTO webauthn_users AS target USING (VALUES ('user', ?, ?, ?)) AS source (user_type, user_id, rp_id, user_handle) ON target.user_type = source.user_type AND target.user_id = source.user_id AND target.rp_id = source.rp_id WHEN NOT MATCHED THEN INSERT (user_type, user_id, rp_id, user_handle) VALUES (source.user_type, source.user_id, source.rp_id, source.user_handle);`
	case "sqlite":
		q = `INSERT OR IGNORE INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('user', ?, ?, ?)`
	case "mysql", "mariadb":
		q = `INSERT IGNORE INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('user', ?, ?, ?)`
	default:
		q = `INSERT INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES ('user', ?, ?, ?) ON CONFLICT (user_type, user_id, rp_id) DO NOTHING`
	}
	if _, err = passkeyWrite(ctx, r, "webauthn_users", q, userID, rpID, value); err != nil {
		return nil, err
	}
	err = passkeyReadRow(ctx, r, `SELECT user_handle FROM webauthn_users WHERE user_type = 'user' AND user_id = ? AND rp_id = ?`, []any{userID, rpID}, &value)
	if err != nil {
		return nil, err
	}
	return base64.RawURLEncoding.DecodeString(value)
}

func (r *Repository) webAuthnUser(ctx context.Context, user *User, rpID string, handle []byte) (*WebAuthnUser, error) {
	result := &WebAuthnUser{Account: user, Handle: handle}
	handleQuery, err := userTxSQL(r.db.GetType(), `SELECT user_handle FROM webauthn_users WHERE user_type = 'user' AND user_id = ? AND rp_id = ?`)
	if err != nil {
		return nil, err
	}
	credentialQuery, err := userTxSQL(r.db.GetType(), `SELECT credential_json FROM passkeys WHERE user_type = 'user' AND user_id = ? AND rp_id = ? AND state = 'active'`)
	if err != nil {
		return nil, err
	}
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		if len(handle) == 0 {
			var encoded string
			if scanErr := read.QueryRow(handleQuery, user.ID, rpID).Scan(&encoded); scanErr == nil {
				decoded, decodeErr := base64.RawURLEncoding.DecodeString(encoded)
				if decodeErr != nil {
					return decodeErr
				}
				result.Handle = decoded
			} else if scanErr != sql.ErrNoRows {
				return scanErr
			}
		}
		rows, queryErr := read.Query(credentialQuery, user.ID, rpID)
		if queryErr != nil {
			return queryErr
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var raw string
			var credential webauthn.Credential
			if scanErr := rows.Scan(&raw); scanErr != nil {
				return scanErr
			}
			if decodeErr := json.Unmarshal([]byte(raw), &credential); decodeErr != nil {
				return fmt.Errorf("decode stored user passkey: %w", decodeErr)
			}
			result.Credentials = append(result.Credentials, credential)
		}
		return rows.Err()
	})
	return result, err
}

func (r *Repository) savePendingPasskey(ctx context.Context, userID int, rpID, name string, handle []byte, credential *webauthn.Credential, hashes []string, ackHash string, expires int64) error {
	if credential == nil || len(credential.ID) == 0 || len(handle) == 0 || ackHash == "" || expires <= time.Now().UTC().Unix() || len(hashes) == 0 {
		return fmt.Errorf("pending passkey registration is incomplete")
	}
	if err := r.expirePendingPasskeys(ctx); err != nil {
		return err
	}
	return r.db.WriteForTable(ctx, "passkeys", func(tx *sql.Tx) error {
		raw, err := json.Marshal(credential)
		if err != nil {
			return err
		}
		id, err := newUserMFAID()
		if err != nil {
			return err
		}
		setID, err := newUserMFAID()
		if err != nil {
			return err
		}
		transports, err := json.Marshal(credential.Transport)
		if err != nil {
			return err
		}
		for _, q := range []string{`DELETE FROM passkeys WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack'`, `DELETE FROM recovery_acknowledgements WHERE user_type = 'user' AND user_id = ?`, `DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack'`, `DELETE FROM webauthn_challenges WHERE user_type = 'user' AND user_id = ? AND purpose = 'register'`, `DELETE FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state = 'pending_setup'`} {
			if isPostgresUserDB(r.db.GetType()) {
				q = userPostgresSQL(q)
			}
			if _, err = userTxExec(ctx, tx, r.db.GetType(), q, userID); err != nil {
				return err
			}
		}
		now := time.Now().UTC().Unix()
		q := `INSERT INTO passkeys (id, credential_id, user_type, user_id, rp_id, name, public_key, credential_json, sign_count, transports, aaguid, state, pending_expires_at, created_at, last_used) VALUES (?, ?, 'user', ?, ?, ?, ?, ?, ?, ?, ?, 'pending_ack', ?, ?, NULL)`
		if isPostgresUserDB(r.db.GetType()) {
			q = userPostgresSQL(q)
		}
		credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
		pub := base64.RawURLEncoding.EncodeToString(credential.PublicKey)
		if _, err = userTxExec(ctx, tx, r.db.GetType(), q, id, credentialID, userID, rpID, name, pub, string(raw), credential.Authenticator.SignCount, string(transports), hex.EncodeToString(credential.Authenticator.AAGUID), expires, now); err != nil {
			return err
		}
		q = `INSERT INTO recovery_keys (user_type, user_id,set_id,key_hash,state,used_at,created_at) VALUES ('user', ?, ?, ?, 'pending_ack', NULL, ?)`
		if isPostgresUserDB(r.db.GetType()) {
			q = userPostgresSQL(q)
		}
		for _, h := range hashes {
			if _, err = userTxExec(ctx, tx, r.db.GetType(), q, userID, setID, h, now); err != nil {
				return err
			}
		}
		q = `INSERT INTO recovery_acknowledgements (id_hash, user_type, user_id, credential_kind, credential_id, set_id, set_digest, expires_at, used_at) VALUES (?, 'user', ?, 'passkey', ?, ?, ?, ?, NULL)`
		if isPostgresUserDB(r.db.GetType()) {
			q = userPostgresSQL(q)
		}
		if _, err = userTxExec(ctx, tx, r.db.GetType(), q, ackHash, userID, id, setID, recoveryKeySetHash(hashes), expires); err != nil {
			return err
		}
		return nil

	})
}

func (r *Repository) invalidatePendingUserMFA(ctx context.Context, userID int) error {
	return r.db.WriteForTable(ctx, "passkeys", func(tx *sql.Tx) error {
		for _, q := range []string{`DELETE FROM passkeys WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack'`, `DELETE FROM recovery_acknowledgements WHERE user_type = 'user' AND user_id = ?`, `DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack'`, `DELETE FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state = 'pending_setup'`, `DELETE FROM webauthn_challenges WHERE user_type = 'user' AND user_id = ? AND purpose = 'register'`} {
			if isPostgresUserDB(r.db.GetType()) {
				q = userPostgresSQL(q)
			}
			if _, e := userTxExec(ctx, tx, r.db.GetType(), q, userID); e != nil {
				return e
			}
		}
		return nil

	})
}

func (r *Repository) listPasskeys(ctx context.Context, userID int) ([]storedUserPasskey, error) {
	if e := r.expirePendingPasskeys(ctx); e != nil {
		return nil, e
	}
	q := `SELECT id,name,created_at,COALESCE(last_used,0),state FROM passkeys WHERE user_type = 'user' AND user_id = ? ORDER BY created_at`
	q, e := userTxSQL(r.db.GetType(), q)
	if e != nil {
		return nil, e
	}
	var out []storedUserPasskey
	e = r.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, queryErr := read.Query(q, userID)
		if queryErr != nil {
			return queryErr
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var x storedUserPasskey
			var state string
			if scanErr := rows.Scan(&x.ID, &x.Name, &x.Created, &x.LastUsed, &state); scanErr != nil {
				return scanErr
			}
			x.Enabled = state == "active"
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, e
}
func (r *Repository) expirePendingPasskeys(ctx context.Context) error {
	now := time.Now().UTC().Unix()
	return r.db.WriteForTable(ctx, "passkeys", func(tx *sql.Tx) error {
		for _, statement := range []struct {
			table string
			query string
			args  []any
		}{
			{"passkeys", `DELETE FROM passkeys WHERE user_type = 'user' AND state = 'pending_ack' AND pending_expires_at <= ?`, []any{now}},
			{"recovery_acknowledgements", `DELETE FROM recovery_acknowledgements WHERE user_type = 'user' AND expires_at <= ?`, []any{now}},
			{"recovery_keys", `DELETE FROM recovery_keys WHERE user_type = 'user' AND state = 'pending_ack' AND NOT EXISTS (SELECT 1 FROM recovery_acknowledgements a WHERE a.user_type = 'user' AND a.user_id = recovery_keys.user_id AND a.set_id = recovery_keys.set_id)`, nil},
		} {
			if _, err := userTxExec(ctx, tx, r.db.GetType(), statement.query, statement.args...); err != nil {
				return fmt.Errorf("expire pending %s: %w", statement.table, err)
			}
		}
		return nil
	})
}
func (r *Repository) loadPasskey(ctx context.Context, credentialID []byte, rpID string) (*User, *WebAuthnUser, error) {
	q := `SELECT user_id FROM passkeys WHERE user_type = 'user' AND credential_id = ? AND rp_id = ? AND state = 'active'`
	var id int
	if e := passkeyReadRow(ctx, r, q, []any{base64.RawURLEncoding.EncodeToString(credentialID), rpID}, &id); e != nil {
		return nil, nil, e
	}
	u, e := r.GetByID(ctx, id)
	if e != nil || u.IsAdmin {
		return nil, nil, ErrInvalidCredentials
	}
	w, e := r.webAuthnUser(ctx, u, rpID, nil)
	return u, w, e
}
func (r *Repository) updatePasskey(ctx context.Context, c *webauthn.Credential, rpID string) error {
	if c == nil || len(c.ID) == 0 {
		return ErrInvalidCredentials
	}
	raw, e := json.Marshal(c)
	if e != nil {
		return e
	}
	t, e := json.Marshal(c.Transport)
	if e != nil {
		return e
	}
	q := `UPDATE passkeys SET credential_json = ?, public_key = ?, sign_count = ?, transports = ?, aaguid = ?, last_used = ? WHERE user_type = 'user' AND credential_id = ? AND rp_id = ? AND state = 'active'`
	n, e := passkeyWrite(ctx, r, "passkeys", q, string(raw), base64.RawURLEncoding.EncodeToString(c.PublicKey), c.Authenticator.SignCount, string(t), hex.EncodeToString(c.Authenticator.AAGUID), time.Now().UTC().Unix(), base64.RawURLEncoding.EncodeToString(c.ID), rpID)
	if e != nil {
		return e
	}
	if n != 1 {
		return ErrInvalidCredentials
	}
	return nil
}

func (r *Repository) saveChallenge(ctx context.Context, token string, userID int, purpose, rpID, origin, binding string, session []byte, expires time.Time) error {
	var data webauthn.SessionData
	if err := json.Unmarshal(session, &data); err != nil {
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
	if userID <= 0 && purpose != "login" {
		return fmt.Errorf("WebAuthn challenge requires a user account")
	}
	digest := sha256.Sum256([]byte(token))
	var args []any
	query := `INSERT INTO webauthn_challenges (id, purpose, user_type, user_id, binding, challenge, rp_id, origin, session_data, expires_at, used_at) VALUES (?, ?, 'user', ?, ?, ?, ?, ?, ?, ?, NULL)`
	if userID <= 0 {
		query = `INSERT INTO webauthn_challenges (id, purpose, user_type, user_id, binding, challenge, rp_id, origin, session_data, expires_at, used_at) VALUES (?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, NULL)`
		args = []any{hex.EncodeToString(digest[:]), purpose, binding, data.Challenge, rpID, origin, string(session), expires.UTC().Unix()}
	} else {
		args = []any{hex.EncodeToString(digest[:]), purpose, userID, binding, data.Challenge, rpID, origin, string(session), expires.UTC().Unix()}
	}
	return r.db.WriteForTable(ctx, "webauthn_challenges", func(tx *sql.Tx) error {
		cleanup := `DELETE FROM webauthn_challenges WHERE expires_at <= ? AND (user_type = 'user' OR (user_type IS NULL AND purpose = 'login'))`
		if _, err := userTxExec(ctx, tx, r.db.GetType(), cleanup, time.Now().UTC().Unix()); err != nil {
			return err
		}
		_, err := userTxExec(ctx, tx, r.db.GetType(), query, args...)
		return err
	})
}

func (r *Repository) consumeChallenge(ctx context.Context, token, purpose, rpID, origin, binding string) (storedUserWebAuthnChallenge, error) {
	var out storedUserWebAuthnChallenge
	digest := sha256.Sum256([]byte(token))
	err := r.db.WriteForTable(ctx, "webauthn_challenges", func(tx *sql.Tx) error {
		query := `SELECT COALESCE(user_id, 0), purpose, rp_id, origin, binding, session_data, expires_at FROM webauthn_challenges WHERE id = ? AND used_at IS NULL AND (user_type = 'user' OR (user_type IS NULL AND user_id IS NULL AND purpose = 'login'))`
		if isPostgresUserDB(r.db.GetType()) {
			query = userPostgresSQL(query) + ` FOR UPDATE`
		}
		var expires int64
		if scanErr := userTxQueryRow(ctx, tx, r.db.GetType(), query, hex.EncodeToString(digest[:])).Scan(&out.UserID, &out.Purpose, &out.RPID, &out.Origin, &out.Binding, &out.Data, &expires); scanErr != nil {
			return ErrInvalidCredentials
		}
		switch purpose {
		case "registration":
			purpose = "register"
		case "authentication":
			purpose = "login"
		case "reauthentication":
			purpose = "reauth"
		}
		if out.Purpose != purpose || out.RPID != rpID || out.Origin != origin || out.Binding != binding || expires <= time.Now().UTC().Unix() {
			return ErrInvalidCredentials
		}
		query = `DELETE FROM webauthn_challenges WHERE id = ? AND used_at IS NULL AND user_type = 'user' AND user_id = ?`
		args := []any{hex.EncodeToString(digest[:]), out.UserID}
		if out.UserID == 0 && out.Purpose == "login" {
			query = `DELETE FROM webauthn_challenges WHERE id = ? AND used_at IS NULL AND user_type IS NULL AND user_id IS NULL AND purpose = 'login'`
			args = []any{hex.EncodeToString(digest[:])}
		}
		if isPostgresUserDB(r.db.GetType()) {
			query = userPostgresSQL(query)
		}
		result, err := userTxExec(ctx, tx, r.db.GetType(), query, args...)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrInvalidCredentials
		}
		return nil
	})
	return out, err
}

func (r *Repository) storeRecoveryCodes(ctx context.Context, userID int, hashes []string) error {
	return r.db.WriteForTable(ctx, "passkeys", func(tx *sql.Tx) error {
		if len(hashes) == 0 {
			return fmt.Errorf("recovery keys are required")
		}
		set, e := newUserMFAID()
		if e != nil {
			return e
		}
		q := `SELECT COUNT(*) FROM passkeys WHERE user_type = 'user' AND user_id = ? AND state = 'active'`
		if isPostgresUserDB(r.db.GetType()) {
			q = userPostgresSQL(q)
		}
		var n int
		if e = userTxQueryRow(ctx, tx, r.db.GetType(), q, userID).Scan(&n); e != nil {
			return e
		}
		if n == 0 {
			return ErrInvalidCredentials
		}
		for _, q = range []string{`DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND state = 'active'`, `DELETE FROM recovery_acknowledgements WHERE user_type = 'user' AND user_id = ?`} {
			if isPostgresUserDB(r.db.GetType()) {
				q = userPostgresSQL(q)
			}
			if _, e := userTxExec(ctx, tx, r.db.GetType(), q, userID); e != nil {
				return e
			}
		}
		q = `INSERT INTO recovery_keys (user_type, user_id,set_id,key_hash,state,used_at,created_at) VALUES ('user', ?, ?, ?, 'active', NULL, ?)`
		if isPostgresUserDB(r.db.GetType()) {
			q = userPostgresSQL(q)
		}
		now := time.Now().UTC().Unix()
		for _, h := range hashes {
			if _, e = userTxExec(ctx, tx, r.db.GetType(), q, userID, set, h, now); e != nil {
				return e
			}
		}
		return nil

	})
}
func (r *Repository) replaceRecoveryCodes(ctx context.Context, userID int, hashes []string) error {
	return r.storeRecoveryCodes(ctx, userID, hashes)
}
func (r *Repository) enablePasskeyAfterRecoveryAck(ctx context.Context, userID int, ackHash string) error {
	return r.db.WriteForTable(ctx, "passkeys", func(tx *sql.Tx) error {
		var e error
		q := `SELECT credential_id,set_id,set_digest,expires_at FROM recovery_acknowledgements WHERE user_type = 'user' AND id_hash = ? AND user_id = ? AND credential_kind = 'passkey' AND used_at IS NULL`
		if isPostgresUserDB(r.db.GetType()) {
			q = userPostgresSQL(q) + ` FOR UPDATE`
		}
		var id, set, expectedSetHash string
		var expiry int64
		if e = userTxQueryRow(ctx, tx, r.db.GetType(), q, ackHash, userID).Scan(&id, &set, &expectedSetHash, &expiry); e != nil {
			if errors.Is(e, sql.ErrNoRows) {
				return ErrInvalidCredentials
			}
			return e
		}
		now := time.Now().UTC().Unix()
		if expiry <= now {
			return ErrInvalidCredentials
		}
		keyQuery := `SELECT key_hash FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND set_id = ? AND state = 'pending_ack' AND used_at IS NULL`
		if isPostgresUserDB(r.db.GetType()) {
			keyQuery = userPostgresSQL(keyQuery)
		}
		rows, e := userTxQuery(ctx, tx, r.db.GetType(), keyQuery, userID, set)
		if e != nil {
			return e
		}
		var hashes []string
		for rows.Next() {
			var hash string
			if e = rows.Scan(&hash); e != nil {
				_ = rows.Close()
				return e
			}
			hashes = append(hashes, hash)
		}
		if e = rows.Close(); e != nil {
			return e
		}
		if len(hashes) == 0 || subtle.ConstantTimeCompare([]byte(recoveryKeySetHash(hashes)), []byte(expectedSetHash)) != 1 {
			return ErrInvalidCredentials
		}
		q = `UPDATE recovery_acknowledgements SET used_at = ? WHERE user_type = 'user' AND id_hash = ? AND used_at IS NULL AND expires_at > ?`
		if isPostgresUserDB(r.db.GetType()) {
			q = userPostgresSQL(q)
		}
		res, e := userTxExec(ctx, tx, r.db.GetType(), q, now, ackHash, now)
		if e != nil {
			return e
		}
		n, e := res.RowsAffected()
		if e != nil || n != 1 {
			return ErrInvalidCredentials
		}
		q = `UPDATE passkeys SET state = 'active',pending_expires_at = NULL WHERE user_type = 'user' AND id = ? AND user_id = ? AND state = 'pending_ack' AND pending_expires_at > ?`
		if isPostgresUserDB(r.db.GetType()) {
			q = userPostgresSQL(q)
		}
		res, e = userTxExec(ctx, tx, r.db.GetType(), q, id, userID, now)
		if e != nil {
			return e
		}
		n, e = res.RowsAffected()
		if e != nil || n != 1 {
			return ErrInvalidCredentials
		}
		q = `UPDATE recovery_keys SET state = 'active' WHERE user_type = 'user' AND user_id = ? AND set_id = ? AND state = 'pending_ack' AND used_at IS NULL`
		if isPostgresUserDB(r.db.GetType()) {
			q = userPostgresSQL(q)
		}
		res, e = userTxExec(ctx, tx, r.db.GetType(), q, userID, set)
		if e != nil {
			return e
		}
		n, e = res.RowsAffected()
		if e != nil || n == 0 {
			return ErrInvalidCredentials
		}
		q = `DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND state = 'active' AND set_id <> ?`
		if isPostgresUserDB(r.db.GetType()) {
			q = userPostgresSQL(q)
		}
		if _, e = userTxExec(ctx, tx, r.db.GetType(), q, userID, set); e != nil {
			return e
		}
		return nil

	})
}
func (r *Repository) countRecoveryCodes(ctx context.Context, userID int) (int, error) {
	q := `SELECT COUNT(*) FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND state IN ('active', 'pending_ack') AND used_at IS NULL`
	var n int
	e := passkeyReadRow(ctx, r, q, []any{userID}, &n)
	return n, e
}
func (r *Repository) recoveryAcknowledged(ctx context.Context, userID int) (bool, error) {
	q := `SELECT EXISTS (SELECT 1 FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND state = 'active' AND used_at IS NULL)`
	var v bool
	e := passkeyReadRow(ctx, r, q, []any{userID}, &v)
	return v, e
}
func (r *Repository) consumeRecoveryCode(ctx context.Context, userID int, hash string) (bool, error) {
	q := `UPDATE recovery_keys SET used_at = ? WHERE user_type = 'user' AND user_id = ? AND key_hash = ? AND state = 'active' AND used_at IS NULL AND EXISTS (SELECT 1 FROM passkeys WHERE user_type = 'user' AND user_id = ? AND state = 'active')`
	n, e := passkeyWrite(ctx, r, "recovery_keys", q, time.Now().UTC().Unix(), userID, hash, userID)
	return n == 1, e
}
func (r *Repository) deletePasskey(ctx context.Context, userID int, id string) error {
	q := `DELETE FROM passkeys WHERE user_type = 'user' AND id = ? AND user_id = ?`
	n, e := passkeyWrite(ctx, r, "passkeys", q, strings.TrimSpace(id), userID)
	if e != nil {
		return e
	}
	if n != 1 {
		return ErrInvalidCredentials
	}
	return nil
}
func (r *Repository) renamePasskey(ctx context.Context, userID int, id, name string) error {
	q := `UPDATE passkeys SET name = ? WHERE user_type = 'user' AND id = ? AND user_id = ?`
	n, e := passkeyWrite(ctx, r, "passkeys", q, name, strings.TrimSpace(id), userID)
	if e != nil {
		return e
	}
	if n != 1 {
		return ErrInvalidCredentials
	}
	return nil
}
