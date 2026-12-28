package user

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestAuthManagerPersistsAndRevokesSessions(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	secrets, _, err := db.InitializeGeneratedAppSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewAuthManager(testJWTSecret)
	if err != nil {
		t.Fatal(err)
	}
	account, err := NewService(db).Register(ctx, &CreateUserRequest{
		Username: "session-user", Email: "session-user@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	manager.SetSessionDatabase(db)
	manager.SetCookieSigningKey(secrets["cookie_signing_key"])
	token, err := manager.GenerateToken(account)
	if err != nil {
		t.Fatalf("GenerateToken() error = %v", err)
	}
	claims, err := manager.ValidateToken(token)
	if err != nil {
		t.Fatalf("ValidateToken() before revocation error = %v", err)
	}
	if claims.ID == "" {
		t.Fatal("session token has no session ID")
	}
	if err := manager.SetOIDCSessionIdentity(token, "provider-session", "provider-subject"); err != nil {
		t.Fatalf("SetOIDCSessionIdentity() error = %v", err)
	}
	var originalCreatedAt int64
	if err := db.QueryRow(ctx, "SELECT created_at FROM user_sessions WHERE id = ?", claims.ID).Scan(&originalCreatedAt); err != nil {
		t.Fatal(err)
	}
	var storedHash string
	if err := db.QueryRow(ctx, "SELECT token_hash FROM user_sessions WHERE id = ?", claims.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	tokenHash := sha256.Sum256([]byte(token))
	if storedHash != fmt.Sprintf("%x", tokenHash[:]) || storedHash == token {
		t.Fatal("user session did not persist only the SHA-256 cookie hash")
	}
	rotated, expiresAt, err := manager.RotateSessionWithMetadata(ctx, token, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("RotateSessionWithMetadata() error = %v", err)
	}
	if !expiresAt.After(time.Now()) {
		t.Fatalf("rotated session expiry = %v", expiresAt)
	}
	if !expiresAt.Before(claims.ExpiresAt.Time) {
		t.Fatalf("idle refresh expiry %v reset or exceeded absolute expiry %v", expiresAt, claims.ExpiresAt.Time)
	}
	if _, err := manager.ValidateToken(token); err == nil {
		t.Fatal("ValidateToken() accepted the rotated session")
	}
	rotatedClaims, err := manager.ValidateToken(rotated)
	if err != nil {
		t.Fatalf("ValidateToken() rejected rotated session: %v", err)
	}
	if !rotatedClaims.ExpiresAt.Equal(claims.ExpiresAt.Time) {
		t.Fatalf("rotation changed absolute JWT expiry: got %v, want %v", rotatedClaims.ExpiresAt, claims.ExpiresAt)
	}
	var idpSID, idpSub string
	if err := db.QueryRow(ctx, "SELECT idp_sid, idp_sub FROM user_sessions WHERE id = ?", rotatedClaims.ID).Scan(&idpSID, &idpSub); err != nil || idpSID != "provider-session" || idpSub != "provider-subject" {
		t.Fatalf("rotated user IdP identity = %q/%q, %v", idpSID, idpSub, err)
	}
	var createdAt, absoluteExpiry int64
	if err := db.QueryRow(ctx, "SELECT created_at, expires_at FROM user_sessions WHERE id = ?", rotatedClaims.ID).Scan(&createdAt, &absoluteExpiry); err != nil {
		t.Fatal(err)
	}
	if absoluteExpiry != claims.ExpiresAt.Unix() {
		t.Fatalf("rotated persisted absolute expiry = %d, want %d", absoluteExpiry, claims.ExpiresAt.Unix())
	}
	if createdAt != originalCreatedAt {
		t.Fatalf("rotation changed absolute lifetime origin: got %d, want %d", createdAt, originalCreatedAt)
	}
	if _, err := db.Exec(ctx, "UPDATE user_sessions SET expires_at = 0 WHERE id = ?", rotatedClaims.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ValidateToken(token); err == nil {
		t.Fatal("ValidateToken() accepted a revoked session")
	}
}

func TestLoginSuccessRollsBackSessionAndAccountStateWhenActivityWriteFails(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	secrets, _, err := db.InitializeGeneratedAppSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	account, err := NewService(db).Register(ctx, &CreateUserRequest{Username: "login-rollback", Email: "login-rollback@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE users SET failed_attempts = 3, locked_until = 12345 WHERE id = ?`, account.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.WriteForTable(ctx, "user_activity", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TRIGGER reject_login_activity BEFORE INSERT ON user_activity WHEN NEW.result = 'success' BEGIN SELECT RAISE(ABORT, 'login activity blocked'); END`)
		return err
	}); err != nil {
		t.Fatalf("create rejecting activity trigger: %v", err)
	}
	manager, err := NewAuthManager(testJWTSecret)
	if err != nil {
		t.Fatal(err)
	}
	manager.SetSessionDatabase(db)
	manager.SetCookieSigningKey(secrets["cookie_signing_key"])
	if _, err := manager.GenerateLoginTokenWithMetadata(ctx, account, "127.0.0.1", "test-agent", "local"); err == nil {
		t.Fatal("GenerateLoginTokenWithMetadata succeeded despite rejected activity write")
	}
	var sessionCount, activityCount int
	var failedAttempts int
	var lockedUntil sql.NullInt64
	var lastLogin sql.NullInt64
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM user_sessions WHERE user_id = ?`, account.ID).Scan(&sessionCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM user_activity WHERE user_id = ?`, account.ID).Scan(&activityCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT failed_attempts, locked_until, last_login FROM users WHERE id = ?`, account.ID).Scan(&failedAttempts, &lockedUntil, &lastLogin); err != nil {
		t.Fatal(err)
	}
	if sessionCount != 0 || activityCount != 0 || failedAttempts != 3 || !lockedUntil.Valid || lockedUntil.Int64 != 12345 || lastLogin.Valid {
		t.Fatalf("partial login commit: sessions=%d activity=%d failed_attempts=%d locked_until=%v last_login=%v", sessionCount, activityCount, failedAttempts, lockedUntil, lastLogin)
	}
}

func TestUserSessionActivityExtendsOnlyOnGETAndFailsOpenOnWriteError(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	secrets, _, err := db.InitializeGeneratedAppSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	account, err := NewService(db).Register(ctx, &CreateUserRequest{Username: "activity-user", Email: "activity@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewAuthManager(testJWTSecret)
	if err != nil {
		t.Fatal(err)
	}
	manager.SetSessionDatabase(db)
	manager.SetCookieSigningKey(secrets["cookie_signing_key"])
	manager.SetSessionLifetime(7*24*time.Hour, time.Hour, true)

	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			token, generateErr := manager.GenerateToken(account)
			if generateErr != nil {
				t.Fatal(generateErr)
			}
			claims, validateErr := manager.ValidateToken(token)
			if validateErr != nil {
				t.Fatal(validateErr)
			}
			old := time.Now().UTC().Unix() - 120
			if _, execErr := db.Exec(ctx, "UPDATE user_sessions SET last_active = ? WHERE id = ?", old, claims.ID); execErr != nil {
				t.Fatal(execErr)
			}
			if _, validateErr = manager.ValidateTokenForRequest(token, method); validateErr != nil {
				t.Fatalf("ValidateTokenForRequest(%s) rejected session: %v", method, validateErr)
			}
			var got int64
			if scanErr := db.QueryRow(ctx, "SELECT last_active FROM user_sessions WHERE id = ?", claims.ID).Scan(&got); scanErr != nil {
				t.Fatal(scanErr)
			}
			if got != old {
				t.Fatalf("%s wrote last_active during the request: got %d, want %d", method, got, old)
			}
			if method == http.MethodGet {
				if err := manager.FlushSessionActivity(ctx); err != nil {
					t.Fatal(err)
				}
				if err := db.QueryRow(ctx, "SELECT last_active FROM user_sessions WHERE id = ?", claims.ID).Scan(&got); err != nil {
					t.Fatal(err)
				}
				if got <= old {
					t.Fatalf("flushed GET last_active = %d, want greater than %d", got, old)
				}
			}
		})
	}

	recentToken, err := manager.GenerateToken(account)
	if err != nil {
		t.Fatal(err)
	}
	recentClaims, err := manager.ValidateToken(recentToken)
	if err != nil {
		t.Fatal(err)
	}
	recent := time.Now().UTC().Unix() - 30
	if _, err := db.Exec(ctx, "UPDATE user_sessions SET last_active = ? WHERE id = ?", recent, recentClaims.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ValidateTokenForRequest(recentToken, http.MethodGet); err != nil {
		t.Fatalf("GET authentication rejected a recently active session: %v", err)
	}
	var recentActivity int64
	if err := db.QueryRow(ctx, "SELECT last_active FROM user_sessions WHERE id = ?", recentClaims.ID).Scan(&recentActivity); err != nil {
		t.Fatal(err)
	}
	if recentActivity != recent {
		t.Fatalf("GET last_active inside the one-minute window = %d, want unchanged %d", recentActivity, recent)
	}

	token, err := manager.GenerateToken(account)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := manager.ValidateToken(token)
	if err != nil {
		t.Fatal(err)
	}
	oldActivity := claims.IssuedAt.Unix() - 120
	if _, err := db.Exec(ctx, "UPDATE user_sessions SET last_active = ? WHERE id = ?", oldActivity, claims.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.WriteForTable(ctx, "user_sessions", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "CREATE TRIGGER reject_user_activity BEFORE UPDATE OF last_active ON user_sessions BEGIN SELECT RAISE(ABORT, 'activity write blocked'); END")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ValidateTokenForRequest(token, http.MethodGet); err != nil {
		t.Fatalf("GET authentication failed when activity write failed: %v", err)
	}
	if err := manager.FlushSessionActivity(ctx); err == nil {
		t.Fatal("session activity flush succeeded despite rejected write")
	}
	var activity int64
	if err := db.QueryRow(ctx, "SELECT last_active FROM user_sessions WHERE id = ?", claims.ID).Scan(&activity); err != nil {
		t.Fatal(err)
	}
	if activity != oldActivity {
		t.Fatalf("failed activity update changed last_active to %d, want unchanged %d", activity, oldActivity)
	}
	if _, err := db.Exec(ctx, "DROP TRIGGER reject_user_activity"); err != nil {
		t.Fatal(err)
	}
	if err := manager.FlushSessionActivity(ctx); err != nil {
		t.Fatalf("flush retained session activity after recovery: %v", err)
	}
	if err := db.QueryRow(ctx, "SELECT last_active FROM user_sessions WHERE id = ?", claims.ID).Scan(&activity); err != nil {
		t.Fatal(err)
	}
	if activity <= oldActivity {
		t.Fatalf("recovered activity flush = %d, want greater than %d", activity, oldActivity)
	}
}
