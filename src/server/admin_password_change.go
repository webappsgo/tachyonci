package server

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
)

func (s *Server) changeAdminPasswordAndSession(ctx context.Context, account *admin.Account, sessionID, currentPassword, newPassword string) (bool, error) {
	if s.db.GetType() == "sqlite" && s.db.SQLiteStoresAvailable() {
		if err := s.adminService.ChangePassword(ctx, account.ID, currentPassword, newPassword); err != nil {
			return false, err
		}
		updated, err := s.adminService.GetByID(ctx, account.ID)
		if err != nil {
			return true, fmt.Errorf("read changed administrator password timestamp: %w", err)
		}
		err = s.db.WriteForTable(ctx, "admin_sessions", func(tx *sql.Tx) error {
			return updateAdminPasswordSessionsTx(ctx, tx, s.db.GetType(), account.ID, sessionID, updated.PasswordChangedAt)
		})
		if err != nil {
			return true, fmt.Errorf("update administrator sessions after password change: %w", err)
		}
		return true, nil
	}
	err := s.db.Write(ctx, func(tx *sql.Tx) error {
		if err := s.adminService.ChangePasswordTx(ctx, tx, account.ID, currentPassword, newPassword); err != nil {
			return err
		}
		query, err := resolveServerSQL(`SELECT password_changed_at FROM admins WHERE id = ?`, s.db.GetType())
		if err != nil {
			return err
		}
		var changedAt int64
		if err := tx.QueryRowContext(ctx, query, account.ID).Scan(&changedAt); err != nil {
			return fmt.Errorf("read changed administrator password timestamp: %w", err)
		}
		return updateAdminPasswordSessionsTx(ctx, tx, s.db.GetType(), account.ID, sessionID, changedAt)
	})
	return err == nil, err
}

func updateAdminPasswordSessionsTx(ctx context.Context, tx *sql.Tx, dbType string, adminID int, sessionID string, passwordChangedAt int64) error {
	if sessionID == "" {
		query, err := resolveServerSQL(`DELETE FROM admin_sessions WHERE admin_id = ?`, dbType)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, query, adminID)
		return err
	}
	query, err := resolveServerSQL(`UPDATE admin_sessions SET created_at = ? WHERE id = ? AND admin_id = ?`, dbType)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, query, passwordChangedAt, sessionID, adminID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return fmt.Errorf("current administrator session was not updated")
	}
	query, err = resolveServerSQL(`DELETE FROM admin_sessions WHERE admin_id = ? AND id <> ?`, dbType)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, query, adminID, sessionID)
	return err
}

func (s *Server) adminSessionIDForRequest(r *http.Request, adminID int) string {
	cookie, err := r.Cookie(admin.AdminCookieName)
	if err != nil || cookie.Value == "" {
		return ""
	}
	claims, err := s.adminSessions.Validate(cookie.Value)
	if err != nil || claims.AdminID != adminID {
		return ""
	}
	return claims.ID
}

func (s *Server) recordAdminPasswordChanged(r *http.Request, account *admin.Account) {
	if account == nil {
		return
	}
	if s.auditService != nil {
		if err := s.auditService.Log(r.Context(), &audit.AuditEvent{
			Timestamp: time.Now().UTC(), UserID: int64(account.ID), Username: account.Username,
			ActorType: "admin", ActorID: account.Username, Action: "admin.password_changed", Category: "admin",
			Severity: "info", Resource: "admin.profile.password", IPAddress: loginClientAddress(r),
			UserAgent: r.UserAgent(), Success: true,
		}); err != nil {
			log.Printf("write administrator audit event admin.password_changed: %v", err)
		}
	}
	if err := s.createAccountNotification(r.Context(), account.ID, true, "password_changed", i18n.T(requestPageLanguage(r), "admin_notification_preferences.event_password_changed"), "", s.adminSecurityPath(account.Username), "password_changed", map[string]string{"method": "password", "ip": loginClientAddress(r)}); err != nil {
		log.Printf("administrator password notification failed for account %d: %v", account.ID, err)
	}
}
