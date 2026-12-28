package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"
	"testing"
)

func TestSQLiteLegacyMFAColumnsUpgradeIdempotently(t *testing.T) {
	ctx := context.Background()
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("open SQLite database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	legacySchema := []string{
		`CREATE TABLE usr_totp_secrets (user_id INTEGER PRIMARY KEY, secret TEXT NOT NULL DEFAULT '', pending_secret TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 0, recovery_acknowledged INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO usr_totp_secrets (user_id, secret, enabled, recovery_acknowledged) VALUES (41, 'enc:v1:active-secret', 1, 1)`,
		`CREATE TABLE usr_passkeys (credential_hash TEXT PRIMARY KEY, credential_id TEXT NOT NULL, user_id INTEGER NOT NULL, rp_id TEXT NOT NULL, name TEXT NOT NULL, credential_json TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, last_used INTEGER)`,
		`INSERT INTO usr_passkeys (credential_hash, credential_id, user_id, rp_id, name, credential_json, enabled, created_at) VALUES ('legacy-hash', 'credential-id', 41, 'example.test', 'Laptop', '{"id":"credential-id"}', 1, 1700000000)`,
		`CREATE TABLE usr_totp_recovery_codes (user_id INTEGER NOT NULL, code_hash TEXT NOT NULL, used_at INTEGER, created_at INTEGER NOT NULL, PRIMARY KEY (user_id, code_hash))`,
		`INSERT INTO usr_totp_recovery_codes (user_id, code_hash, used_at, created_at) VALUES (41, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', NULL, 1700000000), (41, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 1700000001, 1700000000)`,
		`CREATE TABLE usr_totp_setup_acknowledgements (user_id INTEGER NOT NULL, acknowledgement_hash TEXT NOT NULL, credential_hash TEXT NOT NULL, recovery_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER, PRIMARY KEY (user_id, acknowledgement_hash))`,
		`CREATE TABLE usr_passkey_acknowledgements (acknowledgement_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, credential_hash TEXT NOT NULL, expires_at INTEGER NOT NULL)`,
		`INSERT INTO usr_passkey_acknowledgements (acknowledgement_hash, user_id, credential_hash, expires_at) VALUES ('legacy-passkey-ack', 41, 'legacy-hash', 2100000000)`,
		`CREATE TABLE usr_webauthn_challenges (challenge_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL DEFAULT 0, purpose TEXT NOT NULL, rp_id TEXT NOT NULL, session_data TEXT NOT NULL, expires_at INTEGER NOT NULL)`,
		`INSERT INTO usr_webauthn_challenges (challenge_hash, user_id, purpose, rp_id, session_data, expires_at) VALUES ('challenge-hash', 41, 'registration', 'example.test', '{}', 1900000000)`,
	}
	for _, statement := range legacySchema {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatalf("create legacy fixture: %v\nSQL: %s", err, statement)
		}
	}
	secretDigest := sha256.Sum256([]byte("enc:v1:active-secret"))
	if _, err := db.ExecContext(ctx, `INSERT INTO usr_totp_setup_acknowledgements (user_id, acknowledgement_hash, credential_hash, recovery_hash, expires_at) VALUES (41, 'legacy-totp-ack', ?, 'old-set-hash', 2100000000)`, hex.EncodeToString(secretDigest[:])); err != nil {
		t.Fatalf("insert legacy TOTP acknowledgment: %v", err)
	}

	driver := &SQLiteDriver{}
	if err := driver.Migrate(ctx, db); err != nil {
		t.Fatalf("first migration: %v", err)
	}
	assertCanonicalMFAUserRows(t, db)
	if err := driver.Migrate(ctx, db); err != nil {
		t.Fatalf("second migration: %v", err)
	}
	assertCanonicalMFAUserRows(t, db)

	var pendingSecret string
	if err := db.QueryRowContext(ctx, `SELECT pending_secret FROM usr_totp_secrets WHERE user_id = 41`).Scan(&pendingSecret); err != nil {
		t.Fatalf("read preserved legacy TOTP column: %v", err)
	}
}

func TestSQLiteLegacyAdminMFADataMigratesIdempotently(t *testing.T) {
	ctx := WithMFAMigrationEncryptionKey(context.Background(), "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("open SQLite database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	driver := &SQLiteDriver{}
	legacy := []string{
		`CREATE TABLE usr_totp_secrets (user_id INTEGER PRIMARY KEY, secret TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 0, recovery_acknowledged INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO usr_totp_secrets (user_id, secret, enabled, recovery_acknowledged) VALUES (73, 'enc:v1:user-secret', 1, 1)`,
		`CREATE TABLE admin_totp_secrets (admin_id INTEGER PRIMARY KEY, secret TEXT NOT NULL DEFAULT '', pending_secret TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 0, recovery_acknowledged INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE admin_totp_recovery_codes (admin_id INTEGER NOT NULL, code_hash TEXT NOT NULL, used_at INTEGER, created_at INTEGER NOT NULL, PRIMARY KEY (admin_id, code_hash))`,
		`CREATE TABLE admin_totp_setup_acknowledgements (admin_id INTEGER PRIMARY KEY, acknowledgement_hash TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL, used_at INTEGER)`,
		`CREATE TABLE admin_webauthn_users (admin_id INTEGER NOT NULL, rp_id TEXT NOT NULL, user_handle TEXT NOT NULL, PRIMARY KEY (admin_id, rp_id), UNIQUE(rp_id, user_handle))`,
		`CREATE TABLE admin_passkeys (credential_hash TEXT PRIMARY KEY, credential_id TEXT NOT NULL, admin_id INTEGER NOT NULL, rp_id TEXT NOT NULL, name TEXT NOT NULL, credential_json TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, last_used INTEGER)`,
		`CREATE TABLE admin_webauthn_challenges (challenge_hash TEXT PRIMARY KEY, admin_id INTEGER NOT NULL DEFAULT 0, purpose TEXT NOT NULL, rp_id TEXT NOT NULL, session_data TEXT NOT NULL, expires_at INTEGER NOT NULL)`,
		`INSERT INTO admin_totp_secrets (admin_id, secret, enabled, recovery_acknowledged) VALUES (73, 'encrypted-admin-secret', 1, 1)`,
		`INSERT INTO admin_totp_recovery_codes (admin_id, code_hash, used_at, created_at) VALUES (73, 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', NULL, 1700000000), (73, 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', 1700000001, 1700000000)`,
		`INSERT INTO admin_totp_setup_acknowledgements (admin_id, acknowledgement_hash, expires_at, used_at) VALUES (73, 'admin-ack', 2100000000, NULL)`,
		`INSERT INTO admin_passkeys (credential_hash, credential_id, admin_id, rp_id, name, credential_json, enabled, created_at) VALUES ('admin-passkey-hash', 'admin-credential', 73, 'example.test', 'Security key', '{"id":"admin-credential"}', 1, 1700000000)`,
		`INSERT INTO admin_webauthn_users (admin_id, rp_id, user_handle) VALUES (73, 'example.test', 'stable-handle')`,
		`INSERT INTO admin_webauthn_challenges (challenge_hash, admin_id, purpose, rp_id, session_data, expires_at) VALUES ('expired-challenge-hash', 73, 'registration', 'example.test', '{"challenge":"secret"}', 2100000000)`,
	}
	for _, statement := range legacy {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatalf("create legacy administrator MFA fixture: %v\nSQL: %s", err, statement)
		}
	}
	for run := 1; run <= 2; run++ {
		if err := driver.Migrate(ctx, db); err != nil {
			t.Fatalf("migration %d: %v", run, err)
		}
	}
	var state string
	if err := db.QueryRow(`SELECT state FROM totp_secrets WHERE user_type = 'admin' AND user_id = 73`).Scan(&state); err != nil || state != "active" {
		t.Fatalf("canonical administrator TOTP state = %q (%v)", state, err)
	}
	var encryptedSecret string
	if err := db.QueryRow(`SELECT secret FROM totp_secrets WHERE user_type = 'admin' AND user_id = 73`).Scan(&encryptedSecret); err != nil || !strings.HasPrefix(encryptedSecret, "enc:v1:") {
		t.Fatalf("canonical administrator TOTP secret is not encrypted: %v", err)
	}
	var totpCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM totp_secrets WHERE user_id = 73`).Scan(&totpCount); err != nil || totpCount != 2 {
		t.Fatalf("canonical account-kind TOTP rows for colliding ID 73 = %d (%v); want admin and user", totpCount, err)
	}
	var userSecret string
	if err := db.QueryRow(`SELECT secret FROM totp_secrets WHERE user_type = 'user' AND user_id = 73`).Scan(&userSecret); err != nil || userSecret != "enc:v1:user-secret" {
		t.Fatalf("canonical user TOTP secret = %q (%v)", userSecret, err)
	}
	var passkeyID, passkeyState string
	if err := db.QueryRow(`SELECT id, state FROM passkeys WHERE user_type = 'admin' AND user_id = 73`).Scan(&passkeyID, &passkeyState); err != nil || passkeyID != "admin-passkey-hash" || passkeyState != "active" {
		t.Fatalf("canonical administrator passkey = %q/%q (%v)", passkeyID, passkeyState, err)
	}
	var handle string
	if err := db.QueryRow(`SELECT user_handle FROM webauthn_users WHERE user_type = 'admin' AND user_id = 73 AND rp_id = 'example.test'`).Scan(&handle); err != nil || handle != "stable-handle" {
		t.Fatalf("canonical administrator WebAuthn handle = %q (%v)", handle, err)
	}
	var challengeExpiry, challengeUsed int64
	if err := db.QueryRow(`SELECT expires_at, used_at FROM webauthn_challenges WHERE id = 'expired-challenge-hash'`).Scan(&challengeExpiry, &challengeUsed); err != nil || challengeExpiry != 0 || challengeUsed != 2100000000 {
		t.Fatalf("legacy administrator challenge state = %d/%d (%v)", challengeExpiry, challengeUsed, err)
	}
	var keys int
	if err := db.QueryRow(`SELECT COUNT(*) FROM recovery_keys WHERE user_type = 'admin' AND user_id = 73 AND set_id = 'legacy-admin-73'`).Scan(&keys); err != nil || keys != 2 {
		t.Fatalf("migrated administrator recovery keys = %d (%v)", keys, err)
	}
	var ackHash string
	if err := db.QueryRow(`SELECT set_digest FROM recovery_acknowledgements WHERE id_hash = 'admin-ack'`).Scan(&ackHash); err != nil || ackHash != recoverySetDigest([]string{"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}) {
		t.Fatalf("migrated administrator acknowledgment set = %q (%v)", ackHash, err)
	}
}

func TestSQLiteLegacyRecoveryDigestMigratesAdditively(t *testing.T) {
	ctx := context.Background()
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("open SQLite database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(ctx, `CREATE TABLE recovery_acknowledgements (id_hash TEXT PRIMARY KEY, set_hash TEXT NOT NULL DEFAULT '')`); err != nil {
		t.Fatalf("create legacy acknowledgment table: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO recovery_acknowledgements (id_hash, set_hash) VALUES ('legacy', 'digest-value')`); err != nil {
		t.Fatalf("insert legacy acknowledgment: %v", err)
	}
	for run := 1; run <= 2; run++ {
		if err := migrateLegacyUserMFASchema(ctx, db, "sqlite"); err != nil {
			t.Fatalf("migration %d: %v", run, err)
		}
	}
	var digest string
	if err := db.QueryRowContext(ctx, `SELECT set_digest FROM recovery_acknowledgements WHERE id_hash = 'legacy'`).Scan(&digest); err != nil {
		t.Fatalf("read migrated digest: %v", err)
	}
	if digest != "digest-value" {
		t.Fatalf("migrated digest = %q, want %q", digest, "digest-value")
	}
	var oldDigest string
	if err := db.QueryRowContext(ctx, `SELECT set_hash FROM recovery_acknowledgements WHERE id_hash = 'legacy'`).Scan(&oldDigest); err != nil || oldDigest != digest {
		t.Fatalf("legacy digest was not preserved: %q (%v)", oldDigest, err)
	}
}

func TestSQLitePlaintextLegacyTOTPRequiresEncryptionKeyAndRetries(t *testing.T) {
	ctx := context.Background()
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("open SQLite database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(ctx, `CREATE TABLE usr_totp_secrets (user_id INTEGER PRIMARY KEY, secret TEXT NOT NULL, enabled INTEGER NOT NULL)`); err != nil {
		t.Fatalf("create legacy TOTP table: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO usr_totp_secrets (user_id, secret, enabled) VALUES (29, 'legacy-plaintext', 1)`); err != nil {
		t.Fatalf("insert legacy TOTP row: %v", err)
	}
	driver := &SQLiteDriver{}
	if err := driver.Migrate(ctx, db); err == nil || !strings.Contains(err.Error(), "configured 32-byte security encryption key") {
		t.Fatalf("migration without key error = %v; want safe encryption-key failure", err)
	}
	var sourceSecret string
	if err := db.QueryRowContext(ctx, `SELECT secret FROM usr_totp_secrets WHERE user_id = 29`).Scan(&sourceSecret); err != nil || sourceSecret != "legacy-plaintext" {
		t.Fatalf("plaintext source row changed after failed migration: %q (%v)", sourceSecret, err)
	}
	var copied int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'user' AND user_id = 29`).Scan(&copied); err != nil || copied != 0 {
		t.Fatalf("canonical row exists after failed migration: %d (%v)", copied, err)
	}
	keyCtx := WithMFAMigrationEncryptionKey(ctx, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err := driver.Migrate(keyCtx, db); err != nil {
		t.Fatalf("migration with encryption key: %v", err)
	}
	var encrypted string
	if err := db.QueryRowContext(ctx, `SELECT secret FROM totp_secrets WHERE user_type = 'user' AND user_id = 29`).Scan(&encrypted); err != nil || !strings.HasPrefix(encrypted, "enc:v1:") {
		t.Fatalf("migrated user TOTP is not encrypted: %v", err)
	}
}

func TestSQLiteFreshMigrationCreatesOnlyCanonicalMFASchema(t *testing.T) {
	ctx := context.Background()
	db, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatalf("open SQLite database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := (&SQLiteDriver{}).Migrate(ctx, db); err != nil {
		t.Fatalf("migrate fresh database: %v", err)
	}
	for _, table := range []string{
		"admin_totp_secrets", "admin_totp_recovery_codes", "admin_totp_setup_acknowledgements",
		"admin_webauthn_users", "admin_passkeys", "admin_webauthn_challenges",
		"usr_totp_recovery_codes", "usr_passkey_acknowledgements", "usr_totp_setup_acknowledgements",
		"usr_totp_secrets", "usr_passkeys", "usr_webauthn_challenges", "usr_recovery_keys",
		"usr_recovery_acknowledgements", "usr_webauthn_users",
	} {
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&count); err != nil {
			t.Fatalf("check legacy table %q: %v", table, err)
		}
		if count != 0 {
			t.Errorf("fresh migration created legacy table %q", table)
		}
	}
}

func assertCanonicalMFAUserRows(t *testing.T, db *sql.DB) {
	t.Helper()
	var id, userID int
	var secret, state string
	var pendingExpiry sql.NullInt64
	if err := db.QueryRow(`SELECT id, user_id, secret, state, pending_expires_at FROM totp_secrets WHERE user_type = 'user' AND user_id = 41`).Scan(&id, &userID, &secret, &state, &pendingExpiry); err != nil {
		t.Fatalf("read canonical TOTP row: %v", err)
	}
	if id <= 0 || userID != 41 || secret != "enc:v1:active-secret" || state != "active" || pendingExpiry.Valid {
		t.Errorf("canonical TOTP row = id %d user %d secret %q state %q expires %v", id, userID, secret, state, pendingExpiry)
	}
	setHash := recoverySetDigest([]string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})
	var migratedKeys, activeKeys int
	if err := db.QueryRow(`SELECT COUNT(*), SUM(CASE WHEN state = 'active' THEN 1 ELSE 0 END) FROM recovery_keys WHERE user_type = 'user' AND user_id = 41 AND set_id = 'legacy-user-41'`).Scan(&migratedKeys, &activeKeys); err != nil || migratedKeys != 2 || activeKeys != 2 {
		t.Errorf("migrated recovery keys = %d total, %d active (%v); want 2/2", migratedKeys, activeKeys, err)
	}
	var totpAckHash, passkeyAckHash string
	if err := db.QueryRow(`SELECT set_digest FROM recovery_acknowledgements WHERE id_hash = 'legacy-totp-ack'`).Scan(&totpAckHash); err != nil {
		t.Fatalf("read migrated TOTP acknowledgment: %v", err)
	}
	if err := db.QueryRow(`SELECT set_digest FROM recovery_acknowledgements WHERE id_hash = 'legacy-passkey-ack'`).Scan(&passkeyAckHash); err != nil {
		t.Fatalf("read migrated passkey acknowledgment: %v", err)
	}
	if totpAckHash != setHash || passkeyAckHash != setHash {
		t.Errorf("migrated acknowledgment set hashes = %q/%q, want %q", totpAckHash, passkeyAckHash, setHash)
	}
	secretDigest := sha256.Sum256([]byte("enc:v1:active-secret"))
	if err := db.QueryRow(`SELECT credential_id FROM recovery_acknowledgements WHERE id_hash = 'legacy-totp-ack'`).Scan(&totpAckHash); err != nil || totpAckHash != hex.EncodeToString(secretDigest[:]) {
		t.Errorf("migrated TOTP credential binding = %q (%v)", totpAckHash, err)
	}
	if err := db.QueryRow(`SELECT credential_id FROM recovery_acknowledgements WHERE id_hash = 'legacy-passkey-ack'`).Scan(&passkeyAckHash); err != nil || passkeyAckHash != "legacy-hash" {
		t.Errorf("migrated passkey credential binding = %q (%v)", passkeyAckHash, err)
	}

	var passkeyID, credentialID, rpID, passkeyState, credentialJSON string
	if err := db.QueryRow(`SELECT id, credential_id, rp_id, state, credential_json FROM passkeys WHERE user_type = 'user' AND user_id = 41`).Scan(&passkeyID, &credentialID, &rpID, &passkeyState, &credentialJSON); err != nil {
		t.Fatalf("read canonical passkey row: %v", err)
	}
	if passkeyID != "legacy-hash" || credentialID != "credential-id" || rpID != "example.test" || passkeyState != "active" || credentialJSON != `{"id":"credential-id"}` {
		t.Errorf("canonical passkey row = id %q credential %q RP %q state %q JSON %q", passkeyID, credentialID, rpID, passkeyState, credentialJSON)
	}

	var sourceChallenge string
	if err := db.QueryRow(`SELECT challenge_hash FROM usr_webauthn_challenges WHERE challenge_hash = 'challenge-hash'`).Scan(&sourceChallenge); err != nil {
		t.Fatalf("read preserved legacy WebAuthn challenge: %v", err)
	}
	var challengeID, challenge, challengePurpose string
	var challengeExpiry, challengeUsed sql.NullInt64
	if err := db.QueryRow(`SELECT id, challenge, purpose, expires_at, used_at FROM webauthn_challenges WHERE user_type = 'user' AND id = 'challenge-hash'`).Scan(&challengeID, &challenge, &challengePurpose, &challengeExpiry, &challengeUsed); err != nil {
		t.Fatalf("read canonical WebAuthn challenge: %v", err)
	}
	if sourceChallenge != "challenge-hash" || challengeID != sourceChallenge || challenge != sourceChallenge || challengePurpose != "register" || challengeExpiry.Int64 != 0 || !challengeUsed.Valid || challengeUsed.Int64 != 1900000000 {
		t.Errorf("canonical challenge migration = id %q challenge %q purpose %q expires %v used %v; source %q", challengeID, challenge, challengePurpose, challengeExpiry, challengeUsed, sourceChallenge)
	}
}
