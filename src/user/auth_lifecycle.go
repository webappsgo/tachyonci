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
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

var (
	ErrInvalidLifecycleToken = errors.New("invalid or expired lifecycle token")
)

const defaultLifecycleTokenTTL = 30 * time.Minute

// AuthLifecycleService manages one-time email verification and password reset
// tokens. Only SHA-256 token digests are stored in the database.
type AuthLifecycleService struct {
	db    *database.Database
	users *Service
	now   func() time.Time
}

// NewAuthLifecycleService creates the token lifecycle service after the
// database migrations have prepared its tables.
func NewAuthLifecycleService(db *database.Database, users *Service) (*AuthLifecycleService, error) {
	if db == nil || users == nil {
		return nil, errors.New("database and user service are required")
	}
	return &AuthLifecycleService{db: db, users: users, now: time.Now}, nil
}

// CreatePasswordResetToken issues a one-time password reset token for the
// account associated with email. The raw token must only be sent to that email
// address and must never be logged.
func (s *AuthLifecycleService) CreatePasswordResetToken(ctx context.Context, email string, ttl time.Duration) (string, error) {
	user, err := s.users.repo.GetByEmail(ctx, strings.TrimSpace(email))
	if err != nil {
		return "", err
	}
	return s.issueToken(ctx, "password_resets", user.ID, user.Email, ttl)
}

// ResetPassword consumes the reset token and changes the matching user's
// password atomically. Replays, expired tokens, and malformed tokens all
// return ErrInvalidLifecycleToken.
func (s *AuthLifecycleService) ResetPassword(ctx context.Context, token, newPassword string) error {
	request := &UpdateUserRequest{Password: newPassword}
	if err := request.Validate(); err != nil {
		return err
	}
	match, err := s.findPasswordReset(ctx, token)
	if err != nil {
		return err
	}
	passwordHash, err := s.users.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("hash reset password: %w", err)
	}
	query := `UPDATE password_resets SET used_at = ? WHERE id = ? AND user_type = 'user' AND used_at IS NULL AND expires_at > ?`
	return s.db.WriteForTable(ctx, "password_resets", func(tx *sql.Tx) error {
		result, err := userTxExec(ctx, tx, s.db.GetType(), query, s.now().Unix(), match.id, s.now().Unix())
		if err != nil {
			return fmt.Errorf("consume password reset token: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrInvalidLifecycleToken
		}
		if err := s.users.SetAccountPasswordTx(ctx, tx, "user", match.userID, newPassword, passwordHash, false); err != nil {
			return fmt.Errorf("update account password: %w", err)
		}
		clearLock := `DELETE FROM user_account_locks WHERE user_id = ?`
		if _, err := userTxExec(ctx, tx, s.db.GetType(), clearLock, match.userID); err != nil {
			return fmt.Errorf("clear account lock after password reset: %w", err)
		}
		clearFailures := `DELETE FROM user_login_failures WHERE user_id = ?`
		if _, err := userTxExec(ctx, tx, s.db.GetType(), clearFailures, match.userID); err != nil {
			return fmt.Errorf("clear login failures after password reset: %w", err)
		}
		return nil
	})
}

// ValidatePasswordReset checks a reset token without consuming it.
func (s *AuthLifecycleService) ValidatePasswordReset(ctx context.Context, token string) error {
	_, err := s.findPasswordReset(ctx, token)
	return err
}

// CreateEmailVerificationToken issues a one-time verification link bound to
// the user's current email address.
func (s *AuthLifecycleService) CreateEmailVerificationToken(ctx context.Context, userID int, ttl time.Duration) (string, error) {
	user, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return "", err
	}
	return s.issueToken(ctx, "email_verifications", user.ID, user.Email, ttl)
}

// VerifyEmail consumes a verification token. The token cannot verify an email
// address that has changed since the link was issued.
func (s *AuthLifecycleService) VerifyEmail(ctx context.Context, token string) error {
	match, err := s.findEmailVerification(ctx, token)
	if err != nil {
		return err
	}
	user, err := s.users.GetByID(ctx, match.userID)
	if err != nil || !strings.EqualFold(user.Email, match.email) {
		return ErrInvalidLifecycleToken
	}
	query := `UPDATE email_verifications SET verified_at = ? WHERE id = ? AND user_type = 'user' AND verified_at IS NULL AND expires_at > ?`
	var changed int64
	err = s.db.WriteForTable(ctx, "email_verifications", func(tx *sql.Tx) error {
		result, err := userTxExec(ctx, tx, s.db.GetType(), query, s.now().Unix(), match.id, s.now().Unix())
		if err != nil {
			return err
		}
		changed, err = result.RowsAffected()
		return err
	})
	if err != nil {
		return fmt.Errorf("consume email verification token: %w", err)
	}
	if changed != 1 {
		return ErrInvalidLifecycleToken
	}
	return nil
}

// ValidateEmail checks a verification token without consuming it.
func (s *AuthLifecycleService) ValidateEmail(ctx context.Context, token string) error {
	match, err := s.findEmailVerification(ctx, token)
	if err != nil {
		return err
	}
	user, err := s.users.GetByID(ctx, match.userID)
	if err != nil || !strings.EqualFold(user.Email, match.email) {
		return ErrInvalidLifecycleToken
	}
	return nil
}

// IsEmailVerified reports whether the user's current email has a consumed,
// unexpired verification record. A changed email therefore needs fresh proof.
func (s *AuthLifecycleService) IsEmailVerified(ctx context.Context, userID int) (bool, error) {
	user, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return false, err
	}
	query, err := userTxSQL(s.db.GetType(), `SELECT COUNT(*) FROM email_verifications WHERE user_type = 'user' AND user_id = ? AND email = ? AND verified_at IS NOT NULL`)
	if err != nil {
		return false, err
	}
	var count int
	if err := s.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, userID, user.Email).Scan(&count)
	}); err != nil {
		return false, err
	}
	return count > 0, nil
}

// CleanupExpired removes expired and consumed one-time tokens. It is suitable
// for the application's periodic maintenance scheduler.
func (s *AuthLifecycleService) CleanupExpired(ctx context.Context) error {
	now := s.now().Unix()
	return s.db.WriteForTable(ctx, "password_resets", func(tx *sql.Tx) error {
		for _, statement := range []string{
			`DELETE FROM password_resets WHERE expires_at <= ? OR used_at IS NOT NULL`,
			`DELETE FROM email_verifications WHERE expires_at <= ? OR verified_at IS NOT NULL`,
		} {
			if _, err := userTxExec(ctx, tx, s.db.GetType(), statement, now); err != nil {
				return fmt.Errorf("clean up auth lifecycle tokens: %w", err)
			}
		}
		return nil
	})
}

type lifecycleTokenMatch struct {
	id     int64
	userID int
	email  string
}

func (s *AuthLifecycleService) issueToken(ctx context.Context, table string, userID int, email string, ttl time.Duration) (string, error) {
	if table != "password_resets" && table != "email_verifications" {
		return "", errors.New("unsupported lifecycle token table")
	}
	if ttl <= 0 {
		ttl = defaultLifecycleTokenTTL
	}
	if ttl > 24*time.Hour {
		return "", errors.New("lifecycle token lifetime cannot exceed 24 hours")
	}
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("generate lifecycle token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(bytes)
	digest := lifecycleTokenHash(token)
	now := s.now().Unix()
	deleteQuery := `DELETE FROM ` + table + ` WHERE user_type = 'user' AND user_id = ? AND ` + map[string]string{"password_resets": "used_at IS NULL", "email_verifications": "verified_at IS NULL"}[table]
	insertQuery := `INSERT INTO ` + table + ` (token_hash, user_type, user_id, ` + map[string]string{"password_resets": "created_at, expires_at", "email_verifications": "email, created_at, expires_at"}[table] + `) VALUES (` + map[string]string{"password_resets": "?, 'user', ?, ?, ?", "email_verifications": "?, 'user', ?, ?, ?, ?"}[table] + `)`
	var err error
	err = s.db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
		if _, err := userTxExec(ctx, tx, s.db.GetType(), deleteQuery, userID); err != nil {
			return fmt.Errorf("expire earlier lifecycle tokens: %w", err)
		}
		if table == "password_resets" {
			_, err = userTxExec(ctx, tx, s.db.GetType(), insertQuery, digest, userID, now, s.now().Add(ttl).Unix())
		} else {
			_, err = userTxExec(ctx, tx, s.db.GetType(), insertQuery, digest, userID, email, now, s.now().Add(ttl).Unix())
		}
		return err
	})
	if err != nil {
		return "", fmt.Errorf("store lifecycle token digest: %w", err)
	}
	return token, nil
}

func (s *AuthLifecycleService) findPasswordReset(ctx context.Context, token string) (lifecycleTokenMatch, error) {
	return s.findToken(ctx, "password_resets", token, false)
}

func (s *AuthLifecycleService) findEmailVerification(ctx context.Context, token string) (lifecycleTokenMatch, error) {
	return s.findToken(ctx, "email_verifications", token, true)
}

func (s *AuthLifecycleService) findToken(ctx context.Context, table, token string, hasEmail bool) (lifecycleTokenMatch, error) {
	if table != "password_resets" && table != "email_verifications" {
		return lifecycleTokenMatch{}, ErrInvalidLifecycleToken
	}
	if table != "password_resets" && table != "email_verifications" {
		return lifecycleTokenMatch{}, ErrInvalidLifecycleToken
	}
	if len(token) < 32 || len(token) > 128 {
		return lifecycleTokenMatch{}, ErrInvalidLifecycleToken
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 32 {
		return lifecycleTokenMatch{}, ErrInvalidLifecycleToken
	}
	want := lifecycleTokenHash(token)
	usedColumn := "used_at"
	if hasEmail {
		usedColumn = "verified_at"
	}
	query, err := userTxSQL(s.db.GetType(), `SELECT id, token_hash, user_id, `+map[bool]string{true: "email", false: "''"}[hasEmail]+` FROM `+table+` WHERE user_type = 'user' AND `+usedColumn+` IS NULL AND expires_at > ?`)
	if err != nil {
		return lifecycleTokenMatch{}, err
	}
	match := lifecycleTokenMatch{}
	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, s.now().Unix())
		if err != nil {
			return fmt.Errorf("read active lifecycle tokens: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var candidate lifecycleTokenMatch
			var digest string
			if err := rows.Scan(&candidate.id, &digest, &candidate.userID, &candidate.email); err != nil {
				return err
			}
			if subtle.ConstantTimeCompare([]byte(digest), []byte(want)) == 1 {
				match = candidate
			}
		}
		return rows.Err()
	})
	if err != nil {
		return lifecycleTokenMatch{}, err
	}
	if match.id == 0 {
		return lifecycleTokenMatch{}, ErrInvalidLifecycleToken
	}
	return match, nil
}

func lifecycleTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func lifecyclePlaceholders(dbType, query string) string {
	return database.BindSQLPlaceholders(dbType, query)
}
