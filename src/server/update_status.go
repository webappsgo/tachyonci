package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
)

type UpdateStatus struct {
	CurrentVersion   string    `json:"current_version"`
	AvailableVersion string    `json:"available_version"`
	Channel          string    `json:"channel"`
	PublishedAt      time.Time `json:"published_at"`
	State            string    `json:"state"`
	ManualCommand    string    `json:"manual_command,omitempty"`
}

func (s *Server) StoreUpdateStatus(ctx context.Context, status UpdateStatus) error {
	previous, found, err := s.loadUpdateStatus(ctx)
	if err != nil {
		return err
	}
	data, err := json.Marshal(status)
	if err != nil {
		return fmt.Errorf("encode update status: %w", err)
	}
	query := `INSERT INTO server_settings (key, value, type, category) VALUES (?, ?, 'json', 'update') ON CONFLICT(key) DO UPDATE SET value = excluded.value, type = excluded.type, category = excluded.category, updated_at = CURRENT_TIMESTAMP`
	if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
		query = `INSERT INTO server_settings (key, value, type, category) VALUES ($1, $2, 'json', 'update') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, type = EXCLUDED.type, category = EXCLUDED.category, updated_at = CURRENT_TIMESTAMP`
	} else if s.db.GetType() == "mysql" || s.db.GetType() == "mariadb" {
		query = "INSERT INTO server_settings (`key`, value, type, category) VALUES (?, ?, 'json', 'update') ON DUPLICATE KEY UPDATE value = VALUES(value), type = VALUES(type), category = VALUES(category)"
	}
	if _, err := s.writeScheduledTable(ctx, "server_settings", query, "update.status", string(data)); err != nil {
		return fmt.Errorf("store update status: %w", err)
	}
	if status.AvailableVersion != "" && (!found || previous.AvailableVersion != status.AvailableVersion) {
		if err := s.notifyAdminsUpdateAvailable(ctx, status); err != nil {
			return fmt.Errorf("notify administrators about update: %w", err)
		}
	}
	if !found || previous.State != status.State {
		var event, title, body, template string
		variables := make(map[string]string)
		switch status.State {
		case "staged":
			event, title, body, template = "update_staged", i18n.T("en", "admin_notification_preferences.event_update_staged"), status.AvailableVersion, "update_staged"
			variables["new_version"] = status.AvailableVersion
		case "failed":
			event, title, body, template = "update_failed", i18n.T("en", "admin_notification_preferences.event_update_failed"), status.AvailableVersion, "update_failed"
			variables["new_version"] = status.AvailableVersion
			variables["error"] = "The update could not be staged."
		case "installed":
			event, title, body, template = "update_installed", i18n.T("en", "admin_notification_preferences.event_update_installed"), status.AvailableVersion, "update_installed"
			variables["previous_version"] = status.CurrentVersion
			variables["new_version"] = status.AvailableVersion
		}
		if event != "" {
			if err := s.NotifyAdministrators(ctx, event, title, body, "/server/"+s.config.Server.AdminPath+"/updates", template, variables); err != nil {
				return fmt.Errorf("notify administrators about update state %s: %w", status.State, err)
			}
		}
	}
	return nil
}

func (s *Server) UpdateStatus(ctx context.Context) (UpdateStatus, bool, error) {
	return s.loadUpdateStatus(ctx)
}

func (s *Server) notifyAdminsUpdateAvailable(ctx context.Context, status UpdateStatus) error {
	if s == nil || s.db == nil || s.config == nil {
		return nil
	}
	type recipient struct {
		id    int
		email string
	}
	admins := make([]recipient, 0)
	if err := s.readScheduledRows(ctx, "SELECT id, COALESCE(email, '') FROM admins WHERE enabled = 1 ORDER BY id", nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var account recipient
			if err := rows.Scan(&account.id, &account.email); err != nil {
				return err
			}
			admins = append(admins, account)
		}
		return rows.Err()
	}); err != nil {
		return err
	}
	message := status.AvailableVersion + " · " + status.Channel
	for _, account := range admins {
		prefs, err := s.getAdminNotificationPreferences(ctx, account.id)
		if err != nil {
			return err
		}
		if prefs.WebUI["update_available"] {
			var exists int
			if err := s.readScheduledRow(ctx, "SELECT COUNT(*) FROM admin_notifications WHERE admin_id = ? AND type = ? AND message = ?", []any{account.id, "update_available", message}, func(row *sql.Row) error { return row.Scan(&exists) }); err != nil {
				return err
			}
			if exists == 0 {
				title := i18n.T("en", "update_available")
				if _, err := s.writeScheduledTable(ctx, "admin_notifications", "INSERT INTO admin_notifications (admin_id, type, title, message, url) VALUES (?, ?, ?, ?, ?)", account.id, "update_available", title, message, "/server/"+s.config.Server.AdminPath+"/updates"); err != nil {
					return err
				}
				if err := s.trimNotificationOwner(ctx, account.id, true); err != nil {
					return err
				}
			}
		}
		if prefs.Email["update_available"] && account.email != "" && s.emailMailer != nil && s.emailMailer.Configured() {
			err := s.sendAuthLifecycleTemplate(ctx, "update_available", account.email, map[string]string{
				"previous_version": status.CurrentVersion,
				"new_version":      status.AvailableVersion,
				"channel":          status.Channel,
			})
			if err != nil {
				slog.Error("update available email could not be sent", "admin_id", account.id, "version", status.AvailableVersion, "error", err)
			}
		}
	}
	return nil
}

func (s *Server) loadUpdateStatus(ctx context.Context) (UpdateStatus, bool, error) {
	if s == nil || s.db == nil {
		return UpdateStatus{}, false, nil
	}
	query := `SELECT value FROM server_settings WHERE key = ?`
	if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
		query = `SELECT value FROM server_settings WHERE key = $1`
	} else if s.db.GetType() == "mysql" || s.db.GetType() == "mariadb" {
		query = "SELECT value FROM server_settings WHERE `key` = ?"
	}
	var raw string
	if err := s.readScheduledRow(ctx, query, []any{"update.status"}, func(row *sql.Row) error { return row.Scan(&raw) }); err != nil {
		if err == sql.ErrNoRows {
			return UpdateStatus{}, false, nil
		}
		return UpdateStatus{}, false, fmt.Errorf("read update status: %w", err)
	}
	var status UpdateStatus
	if err := json.Unmarshal([]byte(raw), &status); err != nil {
		return UpdateStatus{}, false, fmt.Errorf("decode update status: %w", err)
	}
	return status, true, nil
}

func (s *Server) RecordUpdateAudit(ctx context.Context, action, version string, success bool, details string) error {
	if s.auditService == nil {
		return nil
	}
	return s.auditService.Log(ctx, &audit.AuditEvent{
		Timestamp: time.Now().UTC(), Username: "system", Action: action,
		Resource: "update", Details: fmt.Sprintf("version=%s %s", version, details), Success: success,
	})
}
