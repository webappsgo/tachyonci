package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

// BeginPrimaryRecovery creates a scoped token without changing the account.
func (s *Service) BeginPrimaryRecovery(ctx context.Context) (string, error) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()

	if _, err := s.primaryAccount(ctx); err != nil {
		return "", err
	}
	token, err := s.token.RotateForRecovery("credentials")
	if err != nil {
		return "", fmt.Errorf("begin administrator credentials recovery: %w", err)
	}
	return token, nil
}

// PrimaryRecoveryPending reports whether a setup token is specifically marked
// for recovery of an existing primary administrator.
func (s *Service) PrimaryRecoveryPending() bool {
	scope := s.token.RecoveryScope()
	if scope != "restore" && scope != "credentials" {
		return false
	}
	_, err := s.primaryAccount(context.Background())
	return err == nil
}

func (s *Service) RecoveryScope() string { return s.token.RecoveryScope() }

// CompletePrimaryRecovery installs a new password on the existing primary
// administrator, issues a fresh API token, and consumes the one-time setup
// token. It never creates, deletes, or renames an administrator account.
func (s *Service) CompletePrimaryRecovery(ctx context.Context, token, password string) (*Account, error) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if !s.PrimaryRecoveryPending() || s.token.RecoveryScope() != "credentials" || !s.token.Verify(token) {
		return nil, ErrSetupUnavailable
	}
	if strings.TrimSpace(password) != password {
		return nil, fmt.Errorf("administrator password must contain at least 8 characters and no surrounding whitespace")
	}
	primary, err := s.primaryAccount(ctx)
	if err != nil {
		return nil, err
	}
	passwordHash, err := s.password.HashPassword(password)
	if err != nil {
		return nil, fmt.Errorf("hash primary administrator password: %w", err)
	}
	apiToken, tokenHash, err := newAdminAPIToken()
	if err != nil {
		return nil, err
	}
	update, revoke, insert := recoveryCompletionQueries(s.repo.db.GetType())
	now := time.Now().UTC().Unix()
	err = s.repo.db.WriteForTable(ctx, "admins", func(tx *sql.Tx) error {
		if _, err := adminTxExec(ctx, tx, s.repo.db.GetType(), update, passwordHash, now, now, primary.ID); err != nil {
			return fmt.Errorf("set primary administrator password: %w", err)
		}
		for _, query := range []string{
			`DELETE FROM account_locks WHERE account_kind = 'admin' AND account_id = ?`,
			`DELETE FROM login_failures WHERE account_kind = 'admin' AND account_id = ?`,
		} {
			if _, err := adminTxExec(ctx, tx, s.repo.db.GetType(), query, primary.ID); err != nil {
				return fmt.Errorf("clear primary administrator login lockout: %w", err)
			}
		}
		if _, err := adminTxExec(ctx, tx, s.repo.db.GetType(), revoke, primary.ID); err != nil {
			return fmt.Errorf("revoke primary administrator profile tokens: %w", err)
		}
		if _, err := adminTxExec(ctx, tx, s.repo.db.GetType(), insert, primary.ID, hex.EncodeToString(tokenHash[:]), apiToken[:8]); err != nil {
			return fmt.Errorf("store primary administrator API token: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("update primary administrator credentials: %w", err)
	}
	primary.PasswordHash = passwordHash
	primary.PasswordChangedAt = now
	primary.MustChangePassword = false
	primary.SetupAPIToken = apiToken
	return primary, nil
}

// FinalizePrimaryRecovery consumes the recovery token after server-side
// administrator sessions have been revoked.
func (s *Service) FinalizePrimaryRecovery() error {
	if err := s.token.Invalidate(); err != nil {
		return fmt.Errorf("remove consumed setup token: %w", err)
	}
	return nil
}

func (s *Service) primaryAccount(ctx context.Context) (*Account, error) {
	var account *Account
	err := s.repo.db.Read(ctx, func(read database.ReadQuerier) error {
		var count int
		if err := read.QueryRow(`SELECT COUNT(*) FROM admins WHERE role = 'superadmin'`).Scan(&count); err != nil {
			return fmt.Errorf("count primary administrator accounts: %w", err)
		}
		if count != 1 {
			return ErrSetupUnavailable
		}
		query := `SELECT id, username, password, email, role, enabled, created_at, last_login, failed_attempts, locked_until, password_changed_at, must_change_password FROM admins WHERE role = 'superadmin'`
		var err error
		account, err = scanAccount(read.QueryRow(query))
		if err != nil {
			return fmt.Errorf("load primary administrator: %w", err)
		}
		return nil
	})
	if err != nil && err != ErrSetupUnavailable {
		return nil, err
	}
	if err != nil {
		return nil, ErrSetupUnavailable
	}
	return account, nil
}

func writePrivateAtomic(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".setup-token-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer func() { _ = os.Remove(temp) }()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temp, path)
}

func newAdminAPIToken() (string, [32]byte, error) {
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return "", [32]byte{}, fmt.Errorf("generate primary administrator API token: %w", err)
	}
	token := "adm_" + base64.RawURLEncoding.EncodeToString(secret)
	return token, sha256.Sum256([]byte(token)), nil
}

func recoveryCompletionQueries(databaseType string) (string, string, string) {
	if databaseType == "postgres" || databaseType == "postgresql" {
		return `UPDATE admins SET password = $1, password_changed_at = $2, must_change_password = FALSE, updated_at = $3, failed_attempts = 0, locked_until = 0 WHERE id = $4 AND role = 'superadmin'`,
			`DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = $1 AND name = 'profile'`,
			`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES ('admin', $1, 'profile', $2, $3, 'global')`
	}
	return `UPDATE admins SET password = ?, password_changed_at = ?, must_change_password = FALSE, updated_at = ?, failed_attempts = 0, locked_until = 0 WHERE id = ? AND role = 'superadmin'`,
		`DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND name = 'profile'`,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES ('admin', ?, 'profile', ?, ?, 'global')`
}
