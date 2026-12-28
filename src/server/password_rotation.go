package server

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
	users "github.com/webappsgo/tachyonci/src/user"
)

func (s *Server) rotateUserPasswordSession(ctx context.Context, account *users.User, sessionID, password, ipAddress, userAgent string) (string, error) {
	hash, err := s.userService.HashPassword(password)
	if err != nil {
		return "", err
	}
	var token string
	err = s.db.WriteForTable(ctx, "user_sessions", func(tx *sql.Tx) error {
		if err := s.userService.SetAccountPasswordTx(ctx, tx, "user", account.ID, password, hash, false); err != nil {
			return err
		}
		account.MustChangePassword = false
		var err error
		token, err = s.authManager.GenerateTokenWithMetadataTx(ctx, tx, account, ipAddress, userAgent)
		if err != nil {
			return err
		}
		return revokeRotatedSession(ctx, tx, s.db.GetType(), "user_sessions", "user_id", sessionID, account.ID)
	})
	if err != nil {
		return "", fmt.Errorf("rotate password and session: %w", err)
	}
	return token, nil
}

func (s *Server) rotateAdminPasswordSession(ctx context.Context, account *admin.Account, sessionID, password, ipAddress, userAgent string) (string, error) {
	if strings.TrimSpace(password) != password || len(password) < 8 {
		return "", users.ErrPasswordPolicy
	}
	hash, err := s.userService.HashPassword(password)
	if err != nil {
		return "", err
	}
	if s.db.GetType() == "sqlite" && s.db.SQLiteStoresAvailable() {
		if err := s.userService.SetAccountPassword(ctx, "admin", account.ID, password, hash, false); err != nil {
			return "", fmt.Errorf("commit administrator password change: %w", err)
		}
		updated, err := s.adminService.GetByID(ctx, account.ID)
		if err != nil {
			return "", fmt.Errorf("read changed administrator password timestamp: %w", err)
		}
		account.PasswordChangedAt = updated.PasswordChangedAt
		account.MustChangePassword = false
		var token string
		err = s.db.WriteForTable(ctx, "admin_sessions", func(tx *sql.Tx) error {
			var err error
			token, err = s.adminSessions.GenerateWithMetadataTx(ctx, tx, account, "password", ipAddress, userAgent)
			if err != nil {
				return err
			}
			return revokeRotatedSession(ctx, tx, s.db.GetType(), "admin_sessions", "admin_id", sessionID, account.ID)
		})
		if err != nil {
			return "", fmt.Errorf("rotate administrator session after password change: %w", err)
		}
		return token, nil
	}
	previousMustChange := account.MustChangePassword
	var token string
	err = s.db.Write(ctx, func(tx *sql.Tx) error {
		if err := s.userService.SetAccountPasswordTx(ctx, tx, "admin", account.ID, password, hash, false); err != nil {
			return err
		}
		account.MustChangePassword = false
		var err error
		token, err = s.adminSessions.GenerateWithMetadataTx(ctx, tx, account, "password", ipAddress, userAgent)
		if err != nil {
			return err
		}
		return revokeRotatedSession(ctx, tx, s.db.GetType(), "admin_sessions", "admin_id", sessionID, account.ID)
	})
	if err != nil {
		account.MustChangePassword = previousMustChange
		return "", fmt.Errorf("rotate password and session in one transaction: %w", err)
	}
	return token, nil
}

func revokeRotatedSession(ctx context.Context, tx *sql.Tx, dbType, table, accountColumn, sessionID string, accountID int) error {
	query, err := resolveServerSQL("UPDATE "+table+" SET expires_at = 0 WHERE id = ? AND "+accountColumn+" = ?", dbType)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, query, sessionID, accountID)
	if err != nil {
		return fmt.Errorf("revoke previous session: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check previous session revocation: %w", err)
	}
	if changed != 1 {
		return fmt.Errorf("previous session was not found")
	}
	return nil
}
