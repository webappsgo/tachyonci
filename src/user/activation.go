package user

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

// CreatePendingActivation creates an account without a usable password and
// issues a short-lived activation token whose digest is stored in the database.
func (s *AuthLifecycleService) CreatePendingActivation(ctx context.Context, username, email, role string, ttl time.Duration) (*User, string, time.Time, error) {
	if role == "" {
		role = "user"
	}
	role, err := NormalizeRoleName(role)
	if err != nil {
		return nil, "", time.Time{}, ErrInvalidRole
	}
	if _, err := s.users.repo.GetRoleByName(ctx, role); err != nil {
		return nil, "", time.Time{}, ErrInvalidRole
	}
	if strings.TrimSpace(username) != username || strings.TrimSpace(email) != email {
		return nil, "", time.Time{}, ErrInvalidUsername
	}
	if err := (&CreateUserRequest{Username: username, Email: email, Password: "activation-pending"}).Validate(); err != nil {
		return nil, "", time.Time{}, err
	}
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	if ttl > 30*24*time.Hour {
		return nil, "", time.Time{}, fmt.Errorf("activation token lifetime cannot exceed 30 days")
	}
	exists, err := s.users.repo.UsernameExists(ctx, username)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	if exists {
		return nil, "", time.Time{}, ErrUserExists
	}
	exists, err = s.users.repo.EmailExists(ctx, email)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	if exists {
		return nil, "", time.Time{}, ErrEmailExists
	}
	apiToken, err := s.users.GenerateAPIToken()
	if err != nil {
		return nil, "", time.Time{}, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", time.Time{}, fmt.Errorf("generate activation token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	expires := s.now().UTC().Add(ttl)
	createdAt := s.now().UTC()
	account := &User{Username: username, Email: email, Role: role, APIToken: apiToken, CreatedAt: createdAt}
	err = s.db.WriteForTable(ctx, "users", func(tx *sql.Tx) error {
		roleID, err := roleIDTx(ctx, tx, s.db.GetType(), role)
		if err != nil {
			return fmt.Errorf("resolve pending account role: %w", err)
		}
		userInsert := `INSERT INTO users (username, email, password_hash, api_token_hash, is_admin, created_at, role_id) VALUES (?, ?, '', ?, ?, ?, ?)`
		if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
			userInsert = `INSERT INTO users (username, email, password_hash, api_token_hash, is_admin, created_at, role_id) VALUES ($1, $2, '', $3, $4, $5, $6) RETURNING id`
			if err := userTxQueryRow(ctx, tx, s.db.GetType(), userInsert, username, email, hashAPIToken(apiToken), false, createdAt, roleID).Scan(&account.ID); err != nil {
				return fmt.Errorf("create pending account: %w", err)
			}
		} else {
			result, err := userTxExec(ctx, tx, s.db.GetType(), userInsert, username, email, hashAPIToken(apiToken), false, createdAt, roleID)
			if err != nil {
				return fmt.Errorf("create pending account: %w", err)
			}
			id, err := result.LastInsertId()
			if err != nil {
				return fmt.Errorf("read pending account ID: %w", err)
			}
			account.ID = int(id)
		}
		activationInsert := lifecyclePlaceholders(s.db.GetType(), `INSERT INTO user_activations (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`)
		if _, err := userTxExec(ctx, tx, s.db.GetType(), activationInsert, lifecycleTokenHash(token), account.ID, createdAt.Unix(), expires.Unix()); err != nil {
			return fmt.Errorf("store activation token digest: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, "", time.Time{}, fmt.Errorf("create pending account transaction: %w", err)
	}
	return account, token, expires, nil
}

// ValidateActivation reports whether an activation token is current without
// consuming it.
func (s *AuthLifecycleService) ValidateActivation(ctx context.Context, token string) (*User, error) {
	match, err := s.findActivation(ctx, token)
	if err != nil {
		return nil, err
	}
	account, err := s.users.GetByID(ctx, match.userID)
	if err != nil || account.IsAdmin || account.PasswordHash != "" {
		return nil, ErrInvalidLifecycleToken
	}
	return account, nil
}

// Activate consumes the one-use token and sets the account password in one
// transaction so a failed update leaves the token usable.
func (s *AuthLifecycleService) Activate(ctx context.Context, token, password string) error {
	request := &UpdateUserRequest{Password: password}
	if err := request.Validate(); err != nil {
		return err
	}
	match, err := s.findActivation(ctx, token)
	if err != nil {
		return err
	}
	hash, err := s.users.HashPassword(password)
	if err != nil {
		return fmt.Errorf("hash activated account password: %w", err)
	}
	return s.db.WriteForTable(ctx, "user_activations", func(tx *sql.Tx) error {
		consume := lifecyclePlaceholders(s.db.GetType(), `UPDATE user_activations SET used_at = ? WHERE id = ? AND user_id = ? AND used_at IS NULL AND expires_at > ?`)
		result, err := userTxExec(ctx, tx, s.db.GetType(), consume, s.now().UTC().Unix(), match.id, match.userID, s.now().UTC().Unix())
		if err != nil {
			return fmt.Errorf("consume activation token: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrInvalidLifecycleToken
		}
		update := lifecyclePlaceholders(s.db.GetType(), `UPDATE users SET password_hash = ?, password_changed_at = ?, verified = ?, account_status = 'active' WHERE id = ? AND password_hash = '' AND is_admin = ?`)
		result, err = userTxExec(ctx, tx, s.db.GetType(), update, hash, s.now().UTC().Unix(), true, match.userID, false)
		if err != nil {
			return fmt.Errorf("set activated account password: %w", err)
		}
		changed, err = result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrInvalidLifecycleToken
		}
		clearLocks := lifecyclePlaceholders(s.db.GetType(), `DELETE FROM user_account_locks WHERE user_id = ?`)
		if _, err := userTxExec(ctx, tx, s.db.GetType(), clearLocks, match.userID); err != nil {
			return fmt.Errorf("clear account locks after activation: %w", err)
		}
		clearFailures := lifecyclePlaceholders(s.db.GetType(), `DELETE FROM user_login_failures WHERE user_id = ?`)
		if _, err := userTxExec(ctx, tx, s.db.GetType(), clearFailures, match.userID); err != nil {
			return fmt.Errorf("clear login failures after activation: %w", err)
		}
		return nil
	})
}

func (s *AuthLifecycleService) findActivation(ctx context.Context, token string) (lifecycleTokenMatch, error) {
	if len(token) < 32 || len(token) > 128 {
		return lifecycleTokenMatch{}, ErrInvalidLifecycleToken
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 32 {
		return lifecycleTokenMatch{}, ErrInvalidLifecycleToken
	}
	query := lifecyclePlaceholders(s.db.GetType(), `SELECT id, token_hash, user_id, expires_at FROM user_activations WHERE used_at IS NULL AND expires_at > ?`)
	want := lifecycleTokenHash(token)
	match := lifecycleTokenMatch{}
	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, s.now().UTC().Unix())
		if err != nil {
			return fmt.Errorf("read active activation tokens: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var candidate lifecycleTokenMatch
			var digest string
			var expiresAt int64
			if err := rows.Scan(&candidate.id, &digest, &candidate.userID, &expiresAt); err != nil {
				return err
			}
			if subtle.ConstantTimeCompare([]byte(digest), []byte(want)) == 1 && expiresAt > s.now().UTC().Unix() {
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
