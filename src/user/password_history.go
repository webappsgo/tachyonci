package user

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type passwordRecentlyUsedError struct{}

func (passwordRecentlyUsedError) Error() string { return "Password was used recently" }

var ErrPasswordRecentlyUsed error = passwordRecentlyUsedError{}

func (s *Service) SetAccountPassword(ctx context.Context, accountKind string, accountID int, password, passwordHash string, mustChange bool) error {
	table := ""
	switch accountKind {
	case "user":
		table = "users"
	case "admin":
		table = "admins"
	default:
		return fmt.Errorf("unsupported account kind %q", accountKind)
	}
	return s.repo.db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
		return s.SetAccountPasswordTx(ctx, tx, accountKind, accountID, password, passwordHash, mustChange)
	})
}

func (s *Service) updateUserPassword(ctx context.Context, user *User, password string) error {
	return s.repo.db.WriteForTable(ctx, "users", func(tx *sql.Tx) error {
		if err := s.SetAccountPasswordTx(ctx, tx, "user", user.ID, password, user.PasswordHash, user.MustChangePassword); err != nil {
			return err
		}
		query := `UPDATE users SET email = ?, is_admin = ? WHERE id = ?`
		args := []interface{}{user.Email, user.IsAdmin, user.ID}
		if user.APIToken != "" {
			query = `UPDATE users SET email = ?, is_admin = ?, api_token_hash = ? WHERE id = ?`
			args = []interface{}{user.Email, user.IsAdmin, hashAPIToken(user.APIToken), user.ID}
		}
		query = lifecyclePlaceholders(s.repo.db.GetType(), query)
		result, err := userTxExec(ctx, tx, s.repo.db.GetType(), query, args...)
		if err != nil {
			return fmt.Errorf("update user profile with password: %w", err)
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return fmt.Errorf("update user profile with password: account was not updated")
		}
		return nil
	})
}

func (s *Service) SetAccountPasswordTx(ctx context.Context, tx *sql.Tx, accountKind string, accountID int, password, passwordHash string, mustChange bool) error {
	var table, column string
	switch accountKind {
	case "user":
		table, column = "users", "password_hash"
	case "admin":
		table, column = "admins", "password"
	default:
		return fmt.Errorf("unsupported account kind %q", accountKind)
	}
	selectCurrentSQL := fmt.Sprintf("SELECT %s FROM %s WHERE id = ?", column, table)
	if s.repo.db.GetType() == "postgres" || s.repo.db.GetType() == "postgresql" || s.repo.db.GetType() == "mysql" {
		selectCurrentSQL += " FOR UPDATE"
	}
	selectCurrent := lifecyclePlaceholders(s.repo.db.GetType(), selectCurrentSQL)
	var currentHash string
	if err := userTxQueryRow(ctx, tx, s.repo.db.GetType(), selectCurrent, accountID).Scan(&currentHash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%s account %d does not exist", accountKind, accountID)
		}
		return fmt.Errorf("read current password: %w", err)
	}
	if s.passwordPolicy.HistoryCount > 0 {
		currentHashValid := currentHash != ""
		if currentHashValid {
			verifyErr := s.VerifyPassword(currentHash, password)
			if verifyErr == nil {
				return ErrPasswordRecentlyUsed
			}
			if errors.Is(verifyErr, ErrInvalidPasswordHash) {
				currentHashValid = false
			}
		}
		query := lifecyclePlaceholders(s.repo.db.GetType(), `SELECT hash FROM password_history WHERE account_kind = ? AND account_id = ? ORDER BY created_at DESC, id DESC`)
		rows, err := userTxQuery(ctx, tx, s.repo.db.GetType(), query, accountKind, accountID)
		if err != nil {
			return fmt.Errorf("read password history: %w", err)
		}
		for rows.Next() {
			var previousHash string
			if err := rows.Scan(&previousHash); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan password history: %w", err)
			}
			if s.VerifyPassword(previousHash, password) == nil {
				_ = rows.Close()
				return ErrPasswordRecentlyUsed
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate password history: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close password history: %w", err)
		}
		if currentHashValid {
			insert := lifecyclePlaceholders(s.repo.db.GetType(), `INSERT INTO password_history (account_kind, account_id, hash, created_at) VALUES (?, ?, ?, ?)`)
			if _, err := userTxExec(ctx, tx, s.repo.db.GetType(), insert, accountKind, accountID, currentHash, time.Now().UTC().Unix()); err != nil {
				return fmt.Errorf("store previous password: %w", err)
			}
		}
		if err := s.prunePasswordHistory(ctx, tx, accountKind, accountID); err != nil {
			return err
		}
	}
	now := time.Now().UTC().Unix()
	query := lifecyclePlaceholders(s.repo.db.GetType(), `UPDATE users SET password_hash = ?, password_changed_at = ?, must_change_password = ? WHERE id = ?`)
	args := []interface{}{passwordHash, now, mustChange, accountID}
	if accountKind == "admin" {
		query = lifecyclePlaceholders(s.repo.db.GetType(), `UPDATE admins SET password = ?, password_changed_at = ?, must_change_password = ?, updated_at = ?, failed_attempts = 0, locked_until = 0 WHERE id = ?`)
		args = []interface{}{passwordHash, now, mustChange, now, accountID}
	}
	result, err := userTxExec(ctx, tx, s.repo.db.GetType(), query, args...)
	if err != nil {
		return fmt.Errorf("update %s password: %w", accountKind, err)
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return fmt.Errorf("update %s password: account was not updated", accountKind)
	}
	if err := s.repo.ClearAccountLoginFailuresTx(ctx, tx, accountKind, accountID); err != nil {
		return fmt.Errorf("clear %s login lockout after password change: %w", accountKind, err)
	}
	return nil
}

func (s *Service) prunePasswordHistory(ctx context.Context, tx *sql.Tx, accountKind string, accountID int) error {
	query := lifecyclePlaceholders(s.repo.db.GetType(), `SELECT id FROM password_history WHERE account_kind = ? AND account_id = ? ORDER BY created_at DESC, id DESC`)
	rows, err := userTxQuery(ctx, tx, s.repo.db.GetType(), query, accountKind, accountID)
	if err != nil {
		return fmt.Errorf("read password history for pruning: %w", err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan password history id: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate password history ids: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close password history ids: %w", err)
	}
	deleteQuery := lifecyclePlaceholders(s.repo.db.GetType(), `DELETE FROM password_history WHERE id = ?`)
	if len(ids) <= s.passwordPolicy.HistoryCount {
		return nil
	}
	for _, id := range ids[s.passwordPolicy.HistoryCount:] {
		if _, err := userTxExec(ctx, tx, s.repo.db.GetType(), deleteQuery, id); err != nil {
			return fmt.Errorf("prune password history: %w", err)
		}
	}
	return nil
}
