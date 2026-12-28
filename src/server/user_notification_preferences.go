package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

type userNotificationPreferenceRow struct {
	Event          string
	Label          string
	WebUI          bool
	Email          bool
	EmailAvailable bool
	Required       bool
}

var userNotificationEvents = []userNotificationPreferenceRow{
	{Event: "password_changed", Label: "user_notification_settings.event_password_changed", WebUI: true, Email: true, EmailAvailable: true, Required: true},
	{Event: "two_factor_changed", Label: "user_notification_settings.event_two_factor_changed", WebUI: true, Email: true, EmailAvailable: true, Required: true},
	{Event: "login_alert", Label: "user_notification_settings.event_login_alert", WebUI: true, Email: true, EmailAvailable: true, Required: true},
	{Event: "recovery_key_used", Label: "user_notification_settings.event_recovery_key_used", WebUI: true, Email: true, EmailAvailable: true, Required: true},
	{Event: "recovery_keys_low", Label: "user_notification_settings.event_recovery_keys_low", WebUI: true, Email: true, EmailAvailable: true, Required: true},
	{Event: "api_token_created", Label: "user_notification_settings.event_api_token_created", WebUI: true},
	{Event: "api_token_revoked", Label: "user_notification_settings.event_api_token_revoked", WebUI: true},
	{Event: "profile_updated", Label: "user_notification_settings.event_profile_updated", WebUI: true},
}

type userNotificationPreferenceDocument struct {
	Notifications struct {
		WebUI   map[string]bool `json:"webui"`
		Email   map[string]bool `json:"email"`
		WebPush map[string]bool `json:"webpush,omitempty"`
	} `json:"notifications"`
}

func notificationPreferenceDefaults() userNotificationPreferenceDocument {
	var document userNotificationPreferenceDocument
	document.Notifications.WebUI = make(map[string]bool)
	document.Notifications.Email = make(map[string]bool)
	for _, event := range userNotificationEvents {
		if event.Required {
			document.Notifications.WebUI[event.Event] = true
			if event.EmailAvailable {
				document.Notifications.Email[event.Event] = true
			}
			continue
		}
		document.Notifications.WebUI[event.Event] = event.WebUI
		if event.EmailAvailable {
			document.Notifications.Email[event.Event] = event.Email
		}
	}
	return document
}

func (s *Server) readUserNotificationPreferences(ctx context.Context, userID int) (userNotificationPreferenceDocument, error) {
	document := notificationPreferenceDefaults()
	if err := s.ensureUserPreferenceRow(ctx, userID); err != nil {
		return document, err
	}
	var encoded string
	query, err := resolveServerSQL("SELECT notifications FROM user_preferences WHERE user_id = ?", s.db.GetType())
	if err != nil {
		return document, err
	}
	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, userID).Scan(&encoded)
	})
	if err == sql.ErrNoRows {
		return document, nil
	}
	if err != nil {
		return document, err
	}
	var stored userNotificationPreferenceDocument
	if json.Unmarshal([]byte(encoded), &stored) != nil {
		return document, fmt.Errorf("stored notification preferences are invalid")
	}
	for key, value := range stored.Notifications.WebUI {
		if optionalUserNotificationEvent(key) {
			document.Notifications.WebUI[key] = value
		}
	}
	for key, value := range stored.Notifications.Email {
		if optionalUserEmailNotificationEvent(key) {
			document.Notifications.Email[key] = value
		}
	}
	for _, event := range userNotificationEvents {
		if event.Required {
			document.Notifications.WebUI[event.Event] = true
			if event.EmailAvailable {
				document.Notifications.Email[event.Event] = true
			}
		}
	}
	return document, nil
}

func optionalUserNotificationEvent(key string) bool {
	for _, event := range userNotificationEvents {
		if event.Event == key && !event.Required {
			return true
		}
	}
	return false
}

func optionalUserEmailNotificationEvent(key string) bool {
	for _, event := range userNotificationEvents {
		if event.Event == key && !event.Required && event.EmailAvailable {
			return true
		}
	}
	return false
}

func (s *Server) saveUserNotificationPreferences(ctx context.Context, userID int, document userNotificationPreferenceDocument) error {
	defaults, err := s.readUserNotificationPreferences(ctx, userID)
	if err != nil {
		return err
	}
	for key := range document.Notifications.WebUI {
		if !knownUserNotificationEvent(key) {
			return fmt.Errorf("unknown WebUI notification event")
		}
		if requiredUserNotificationEvent(key) && !document.Notifications.WebUI[key] {
			return fmt.Errorf("required security notifications cannot be disabled")
		}
	}
	if document.Notifications.WebPush != nil {
		return fmt.Errorf("web push preferences are unavailable")
	}
	for key := range document.Notifications.Email {
		if !knownUserNotificationEvent(key) || !emailUserNotificationEvent(key) {
			return fmt.Errorf("unknown email notification event")
		}
		if requiredUserNotificationEvent(key) && !document.Notifications.Email[key] {
			return fmt.Errorf("required security notifications cannot be disabled")
		}
	}
	for key, supplied := range document.Notifications.WebUI {
		defaults.Notifications.WebUI[key] = supplied
	}
	for key, supplied := range document.Notifications.Email {
		defaults.Notifications.Email[key] = supplied
	}
	for _, event := range userNotificationEvents {
		if event.Required {
			delete(defaults.Notifications.WebUI, event.Event)
			delete(defaults.Notifications.Email, event.Event)
		}
	}
	encoded, err := json.Marshal(defaults)
	if err != nil {
		return err
	}
	query, err := resolveServerSQL("UPDATE user_preferences SET notifications = ?, updated_at = ? WHERE user_id = ?", s.db.GetType())
	if err != nil {
		return err
	}
	if err := s.db.WriteForTable(ctx, "user_preferences", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, string(encoded), time.Now().UTC().Unix(), userID)
		return err
	}); err != nil {
		return err
	}
	return nil
}

func (s *Server) ensureUserPreferenceRow(ctx context.Context, userID int) error {
	query := "INSERT INTO user_preferences (user_id) VALUES (?) ON CONFLICT(user_id) DO NOTHING"
	switch s.db.GetType() {
	case "sqlite":
		query = "INSERT OR IGNORE INTO user_preferences (user_id) VALUES (?)"
	case "mysql", "mariadb":
		query = "INSERT IGNORE INTO user_preferences (user_id) VALUES (?)"
	case "mssql", "sqlserver":
		query = "MERGE INTO user_preferences WITH (HOLDLOCK) AS target USING (VALUES (?)) AS source (user_id) ON target.user_id = source.user_id WHEN NOT MATCHED BY TARGET THEN INSERT (user_id) VALUES (source.user_id);"
	}
	query, err := resolveServerSQL(query, s.db.GetType())
	if err != nil {
		return err
	}
	return s.db.WriteForTable(ctx, "user_preferences", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, userID)
		return err
	})
}

func knownUserNotificationEvent(key string) bool {
	for _, event := range userNotificationEvents {
		if event.Event == key {
			return true
		}
	}
	return false
}

func requiredUserNotificationEvent(key string) bool {
	for _, event := range userNotificationEvents {
		if event.Event == key {
			return event.Required
		}
	}
	return false
}

func emailUserNotificationEvent(key string) bool {
	for _, event := range userNotificationEvents {
		if event.Event == key {
			return event.EmailAvailable
		}
	}
	return false
}
