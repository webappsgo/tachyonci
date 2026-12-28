package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

type adminNotification struct {
	ID        int64      `json:"id"`
	Type      string     `json:"type"`
	Title     string     `json:"title"`
	Message   string     `json:"message"`
	URL       string     `json:"url,omitempty"`
	ReadAt    *time.Time `json:"read_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

type adminNotificationPreferences struct {
	WebUI map[string]bool `json:"webui"`
	Email map[string]bool `json:"email"`
}

type adminUISettings struct {
	Theme                  string `json:"theme"`
	FontSize               string `json:"font_size"`
	ReduceMotion           bool   `json:"reduce_motion"`
	DateFormat             string `json:"date_format"`
	TimeFormat             string `json:"time_format"`
	UpdateDismissedVersion string `json:"update_dismissed_version,omitempty"`
}

type adminAppearanceResource struct {
	Theme        string `json:"theme"`
	FontSize     string `json:"font_size"`
	ReduceMotion bool   `json:"reduce_motion"`
	DateFormat   string `json:"date_format"`
	TimeFormat   string `json:"time_format"`
}

func adminAppearance(settings adminUISettings) adminAppearanceResource {
	return adminAppearanceResource{Theme: settings.Theme, FontSize: settings.FontSize, ReduceMotion: settings.ReduceMotion, DateFormat: settings.DateFormat, TimeFormat: settings.TimeFormat}
}

func (s *Server) readNotificationQueryRow(ctx context.Context, query string, args []any, dest ...any) error {
	return s.db.Read(ctx, func(read database.ReadQuerier) error {
		resolved, err := resolveServerSQL(query, s.db.GetType())
		if err != nil {
			return err
		}
		return read.QueryRow(resolved, args...).Scan(dest...)
	})
}

func (s *Server) readNotificationRows(ctx context.Context, query string, args []any, consume func(*sql.Rows) error) error {
	return s.db.Read(ctx, func(read database.ReadQuerier) error {
		resolved, err := resolveServerSQL(query, s.db.GetType())
		if err != nil {
			return err
		}
		rows, err := read.Query(resolved, args...)
		if err != nil {
			return err
		}
		consumeErr := consume(rows)
		rowsErr := rows.Err()
		closeErr := rows.Close()
		return errors.Join(consumeErr, rowsErr, closeErr)
	})
}

func (s *Server) writeNotification(ctx context.Context, table, query string, args ...any) (int64, error) {
	var count int64
	err := s.db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
		resolved, err := resolveServerSQL(query, s.db.GetType())
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, resolved, args...)
		if err != nil {
			return err
		}
		count, err = result.RowsAffected()
		return err
	})
	return count, err
}

type adminNotificationRow struct {
	Key            string
	Label          string
	WebUI          bool
	Email          bool
	EmailAvailable bool
	Required       bool
}

type adminNotificationPageData struct {
	PageData
	Notifications []adminNotification
	Rows          []adminNotificationRow
	Preferences   adminNotificationPreferences
	Error         string
	Saved         bool
}

type adminPreferencePageData struct {
	PageData
	Settings adminUISettings
	Error    string
	Saved    bool
}

var adminNotificationEventDefaults = map[string]adminNotificationRow{
	"login_alert":        {Key: "login_alert", Label: "admin_notification_preferences.event_login_alert", WebUI: true, Email: true, EmailAvailable: true, Required: true},
	"password_changed":   {Key: "password_changed", Label: "admin_notification_preferences.event_password_changed", WebUI: true, Email: true, EmailAvailable: true, Required: true},
	"two_factor_changed": {Key: "two_factor_changed", Label: "admin_notification_preferences.event_two_factor_changed", WebUI: true, Email: true, EmailAvailable: true, Required: true},
	"recovery_key_used":  {Key: "recovery_key_used", Label: "admin_notification_preferences.event_recovery_key_used", WebUI: true, Email: true, EmailAvailable: true, Required: true},
	"recovery_keys_low":  {Key: "recovery_keys_low", Label: "admin_notification_preferences.event_recovery_keys_low", WebUI: true, Email: true, EmailAvailable: true, Required: true},
	"token_regenerated":  {Key: "token_regenerated", Label: "admin_notification_preferences.event_token_regenerated", WebUI: true, Email: true, EmailAvailable: true, Required: true},
	"api_token_created":  {Key: "api_token_created", Label: "admin_notification_preferences.event_api_token_created", WebUI: true},
	"api_token_revoked":  {Key: "api_token_revoked", Label: "admin_notification_preferences.event_api_token_revoked", WebUI: true},
	"profile_updated":    {Key: "profile_updated", Label: "admin_notification_preferences.event_profile_updated", WebUI: true},
	"backup_complete":    {Key: "backup_complete", Label: "admin_notification_preferences.event_backup_complete", WebUI: true, EmailAvailable: true},
	"backup_failed":      {Key: "backup_failed", Label: "admin_notification_preferences.event_backup_failed", WebUI: true, Email: true, EmailAvailable: true},
	"ssl_expiring":       {Key: "ssl_expiring", Label: "admin_notification_preferences.event_ssl_expiring", WebUI: true, Email: true, EmailAvailable: true},
	"ssl_renewed":        {Key: "ssl_renewed", Label: "admin_notification_preferences.event_ssl_renewed", WebUI: true},
	"ssl_renewal_failed": {Key: "ssl_renewal_failed", Label: "admin_notification_preferences.event_ssl_renewal_failed", WebUI: true, Email: true, EmailAvailable: true},
	"update_available":   {Key: "update_available", Label: "admin_notification_preferences.event_update_available", WebUI: true, EmailAvailable: true},
	"update_installed":   {Key: "update_installed", Label: "admin_notification_preferences.event_update_installed", WebUI: true, Email: true, EmailAvailable: true},
	"update_failed":      {Key: "update_failed", Label: "admin_notification_preferences.event_update_failed", WebUI: true, Email: true, EmailAvailable: true},
	"update_staged":      {Key: "update_staged", Label: "admin_notification_preferences.event_update_staged", WebUI: true, Email: true, EmailAvailable: true},
	"scheduler_error":    {Key: "scheduler_error", Label: "admin_notification_preferences.event_scheduler_error", WebUI: true, Email: true, EmailAvailable: true},
	"disk_low":           {Key: "disk_low", Label: "admin_notification_preferences.event_disk_low", WebUI: true, Email: true, EmailAvailable: true},
	"database_error":     {Key: "database_error", Label: "admin_notification_preferences.event_database_error", WebUI: true, Email: true, EmailAvailable: true},
	"database_recovered": {Key: "database_recovered", Label: "admin_notification_preferences.event_database_recovered", WebUI: true, Email: true, EmailAvailable: true},
	"geoip_outdated":     {Key: "geoip_outdated", Label: "admin_notification_preferences.event_geoip_outdated", WebUI: true},
	"tor_ready":          {Key: "tor_ready", Label: "admin_notification_preferences.event_tor_ready", WebUI: true},
	"admin_login":        {Key: "admin_login", Label: "admin_notification_preferences.event_admin_login", WebUI: true},
}

type adminNotificationConnections struct {
	sync.Mutex
	byAdmin map[int][]*websocket.Conn
}

var adminNotificationSockets = adminNotificationConnections{byAdmin: make(map[int][]*websocket.Conn)}
var userNotificationSockets = adminNotificationConnections{byAdmin: make(map[int][]*websocket.Conn)}

func (s *Server) createAccountNotification(ctx context.Context, ownerID int, adminOwner bool, event, title, message, pageURL, emailTemplate string, variables map[string]string) error {
	if s == nil || s.db == nil || ownerID <= 0 || event == "" {
		return errors.New("notification owner or event is invalid")
	}
	webEnabled, emailEnabled := false, false
	var recipient string
	if adminOwner {
		defaults, ok := adminNotificationEventDefaults[event]
		if !ok {
			return fmt.Errorf("unknown administrator notification event %q", event)
		}
		prefs, err := s.getAdminNotificationPreferences(ctx, ownerID)
		if err != nil {
			return err
		}
		webEnabled = defaults.Required || prefs.WebUI[event]
		emailEnabled = defaults.EmailAvailable && (defaults.Required || prefs.Email[event])
		if emailEnabled {
			if err := s.readNotificationQueryRow(ctx, "SELECT COALESCE(email, '') FROM admins WHERE id = ? AND enabled = 1", []any{ownerID}, &recipient); err != nil {
				return err
			}
		}
	} else {
		defaults := userNotificationRowByEvent(event)
		if defaults == nil {
			return fmt.Errorf("unknown user notification event %q", event)
		}
		prefs, err := s.readUserNotificationPreferences(ctx, ownerID)
		if err != nil {
			return err
		}
		webEnabled = defaults.Required || prefs.Notifications.WebUI[event]
		emailEnabled = defaults.EmailAvailable && (defaults.Required || prefs.Notifications.Email[event])
		if emailEnabled {
			query := "SELECT CASE WHEN COALESCE(p.use_account_email, 1) = 1 OR COALESCE(p.notification_verified, 0) <> 1 OR COALESCE(p.notification_email, '') = '' THEN u.email ELSE p.notification_email END FROM users u LEFT JOIN user_email_preferences p ON p.user_id = u.id WHERE u.id = ? AND u.account_status = 'active'"
			if err := s.readNotificationQueryRow(ctx, query, []any{ownerID}, &recipient); err != nil {
				return err
			}
		}
	}
	if webEnabled {
		table, ownerColumn := "user_notifications", "user_id"
		if adminOwner {
			table, ownerColumn = "admin_notifications", "admin_id"
		}
		query := "INSERT INTO " + table + " (" + ownerColumn + ", type, title, message, url) VALUES (?, ?, ?, ?, ?)"
		if _, err := s.writeNotification(ctx, table, query, ownerID, event, title, message, pageURL); err != nil {
			return fmt.Errorf("store %s notification: %w", event, err)
		}
		if err := s.trimNotificationOwner(ctx, ownerID, adminOwner); err != nil {
			return err
		}
	}
	if emailEnabled && recipient != "" && emailTemplate != "" && s.emailMailer != nil && s.emailMailer.Configured() && s.emailMailer.config.Enabled {
		if variables == nil {
			variables = make(map[string]string)
		}
		variables["recipient_email"] = recipient
		if adminOwner {
			var username string
			if err := s.readNotificationQueryRow(ctx, "SELECT username FROM admins WHERE id = ?", []any{ownerID}, &username); err != nil {
				return err
			}
			variables["recipient_username"] = username
		} else {
			var username string
			if err := s.readNotificationQueryRow(ctx, "SELECT username FROM users WHERE id = ?", []any{ownerID}, &username); err != nil {
				return err
			}
			variables["recipient_username"] = username
		}
		if err := s.sendAuthLifecycleTemplate(ctx, emailTemplate, recipient, variables); err != nil {
			return fmt.Errorf("send %s notification email: %w", event, err)
		}
	}
	return nil
}

func userNotificationRowByEvent(event string) *userNotificationPreferenceRow {
	for index := range userNotificationEvents {
		if userNotificationEvents[index].Event == event {
			return &userNotificationEvents[index]
		}
	}
	return nil
}

func (s *Server) notifyRecoveryKeyUsed(ctx context.Context, r *http.Request, ownerID int, adminOwner bool, remaining int) {
	language := requestPageLanguage(r)
	eventKey := "user_notification_settings.event_recovery_key_used"
	link := "/users/security"
	if adminOwner {
		eventKey = "admin_notification_preferences.event_recovery_key_used"
		link = "/server/" + s.config.Server.AdminPath + "/security"
		if account, err := s.adminService.GetByID(ctx, ownerID); err == nil {
			link = s.adminSecurityPath(account.Username)
		}
	}
	if err := s.createAccountNotification(ctx, ownerID, adminOwner, "recovery_key_used", i18n.T(language, eventKey), "", link, "recovery_key_used", map[string]string{"remaining_count": strconv.Itoa(remaining)}); err != nil {
		log.Printf("recovery-key notification failed for account %d: %v", ownerID, err)
	}
	if remaining > 3 {
		return
	}
	lowEventKey := "user_notification_settings.event_recovery_keys_low"
	lowTemplateLink := link
	if adminOwner {
		lowEventKey = "admin_notification_preferences.event_recovery_keys_low"
	}
	if err := s.createAccountNotification(ctx, ownerID, adminOwner, "recovery_keys_low", i18n.T(language, lowEventKey), "", link, "recovery_keys_low", map[string]string{"remaining_count": strconv.Itoa(remaining), "recovery_link": lowTemplateLink}); err != nil {
		log.Printf("low recovery-key notification failed for account %d: %v", ownerID, err)
	}
}

func (s *Server) notifyTwoFactorChanged(ctx context.Context, r *http.Request, ownerID int, adminOwner bool, enabled bool) {
	key := "user_notification_settings.event_two_factor_changed"
	link := "/users/security"
	template := "2fa_disabled"
	if enabled {
		template = "2fa_enabled"
	}
	if adminOwner {
		key = "admin_notification_preferences.event_two_factor_changed"
		link = "/server/" + s.config.Server.AdminPath + "/security"
		if account, err := s.adminService.GetByID(ctx, ownerID); err == nil {
			link = s.adminSecurityPath(account.Username)
		}
	}
	if err := s.createAccountNotification(ctx, ownerID, adminOwner, "two_factor_changed", i18n.T(requestPageLanguage(r), key), "", link, template, map[string]string{"method": "authenticator"}); err != nil {
		log.Printf("two-factor notification failed for account %d: %v", ownerID, err)
	}
}

func (s *Server) notifyUserOptionalEvent(r *http.Request, ownerID int, event, titleKey, pageURL string) {
	if err := s.createAccountNotification(r.Context(), ownerID, false, event, i18n.T(requestPageLanguage(r), titleKey), "", pageURL, "", nil); err != nil {
		log.Printf("user %s notification failed for account %d: %v", event, ownerID, err)
	}
}

func (s *Server) notifyUserPasswordChanged(r *http.Request, ownerID int) {
	if err := s.createAccountNotification(r.Context(), ownerID, false, "password_changed", i18n.T(requestPageLanguage(r), "user_notification_settings.event_password_changed"), "", "/users/security", "password_changed", map[string]string{"method": "password", "ip": loginClientAddress(r)}); err != nil {
		log.Printf("user password notification failed for account %d: %v", ownerID, err)
	}
}

func (s *Server) NotifyAdministrators(ctx context.Context, event, title, message, pageURL, emailTemplate string, variables map[string]string) error {
	if s == nil || s.db == nil {
		return errors.New("notification database is unavailable")
	}
	var ownerIDs []int
	if err := s.readNotificationRows(ctx, "SELECT id FROM admins WHERE enabled = 1 ORDER BY id", nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var id int
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ownerIDs = append(ownerIDs, id)
		}
		return nil
	}); err != nil {
		return err
	}
	var failures []error
	for _, ownerID := range ownerIDs {
		if err := s.createAccountNotification(ctx, ownerID, true, event, title, message, pageURL, emailTemplate, variables); err != nil {
			failures = append(failures, fmt.Errorf("notify administrator %d: %w", ownerID, err))
		}
	}
	return errors.Join(failures...)
}

func (s *Server) trimNotificationOwner(ctx context.Context, ownerID int, adminOwner bool) error {
	table, ownerColumn := "user_notifications", "user_id"
	if adminOwner {
		table, ownerColumn = "admin_notifications", "admin_id"
	}
	query := "SELECT id FROM " + table + " WHERE " + ownerColumn + " = ? ORDER BY id DESC"
	if s.db.GetType() == "mssql" || s.db.GetType() == "sqlserver" {
		query += " OFFSET 100 ROWS FETCH NEXT 500 ROWS ONLY"
	} else {
		query += " LIMIT 500 OFFSET 100"
	}
	deleteQuery := "DELETE FROM " + table + " WHERE " + ownerColumn + " = ? AND id = ?"
	for {
		stale := make([]int64, 0, 500)
		if err := s.readNotificationRows(ctx, query, []any{ownerID}, func(rows *sql.Rows) error {
			for rows.Next() {
				var id int64
				if err := rows.Scan(&id); err != nil {
					return err
				}
				stale = append(stale, id)
			}
			return nil
		}); err != nil {
			return err
		}
		if len(stale) == 0 {
			return nil
		}
		if err := s.db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
			resolved, err := resolveServerSQL(deleteQuery, s.db.GetType())
			if err != nil {
				return err
			}
			for _, id := range stale {
				if _, err := tx.ExecContext(ctx, resolved, ownerID, id); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return fmt.Errorf("enforce notification count for owner %d: %w", ownerID, err)
		}
		if len(stale) < 500 {
			return nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *Server) registerAdminPersonalNotificationRoutes(api string) {
	policyAPI := api + "/server/" + s.config.Server.AdminPath + "/notifications"
	handler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminNotificationPolicyAPI))
	for _, method := range []string{http.MethodGet, http.MethodPatch} {
		s.addRegisteredRoute(Route{
			Method: method, Kind: string(RouteClassAPI), Path: policyAPI,
			OperationID: routeOperationID(method, policyAPI), Summary: "Read or update administrator notification preferences",
			Auth: "operator", Handler: http.HandlerFunc(handler.ServeHTTP),
		})
	}
}

func (s *Server) adminPersonalAccount(w http.ResponseWriter, r *http.Request) (*admin.Account, bool) {
	account := admin.FromContext(r.Context())
	if account == nil {
		var err error
		account, err = s.adminMiddleware.SessionFromRequest(r)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
			return nil, false
		}
	}
	username := r.PathValue("admin_username")
	if username != "" && username != account.Username {
		apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.admin_profile_mismatch")
		return nil, false
	}
	return account, true
}

func (s *Server) handleAdminUIPreferences(w http.ResponseWriter, r *http.Request) {
	account, ok := s.adminPersonalAccount(w, r)
	if !ok {
		return
	}
	settings, err := s.getAdminUISettings(r.Context(), account.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.settings_unavailable"), err)
		return
	}
	data := adminPreferencePageData{PageData: PageData{Active: "preferences", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}}, Settings: settings, Saved: r.URL.Query().Get("saved") == "1"}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "admin_preferences_page.title")
	data.NoIndex = true
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
			s.rejectCSRF(w, r)
			return
		}
		next, err := s.getAdminUISettings(r.Context(), account.ID)
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.settings_unavailable"), err)
			return
		}
		next.Theme = r.FormValue("theme")
		next.FontSize = r.FormValue("font_size")
		next.ReduceMotion = r.FormValue("reduce_motion") == "on"
		next.DateFormat = r.FormValue("date_format")
		next.TimeFormat = r.FormValue("time_format")
		if err := validateAdminUISettings(next); err != nil {
			data.Error = "admin_preferences_page.error_invalid"
			w.WriteHeader(http.StatusBadRequest)
		} else if err := s.saveAdminUISettings(r.Context(), account.ID, next); err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "errors.settings_unavailable"), err)
			return
		} else {
			http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/"+account.Username+"/preferences?saved=1", http.StatusSeeOther)
			return
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "admin/preferences.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "errors.settings_unavailable"), err)
	}
}

func (s *Server) handleAdminUIPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	account, ok := s.adminPersonalAccount(w, r)
	if !ok {
		return
	}
	if r.PathValue("admin_username") != account.Username {
		apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.admin_profile_mismatch")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		settings, err := s.getAdminUISettings(r.Context(), account.ID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.admin_preferences_unavailable")
			return
		}
		apiresponse.Success(w, adminAppearance(settings))
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	var patch struct {
		Theme        *string `json:"theme"`
		FontSize     *string `json:"font_size"`
		ReduceMotion *bool   `json:"reduce_motion"`
		DateFormat   *string `json:"date_format"`
		TimeFormat   *string `json:"time_format"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&patch) != nil || decoder.Decode(new(any)) != io.EOF || (patch.Theme == nil && patch.FontSize == nil && patch.ReduceMotion == nil && patch.DateFormat == nil && patch.TimeFormat == nil) {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid administrator preferences")
		return
	}
	settings, err := s.getAdminUISettings(r.Context(), account.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.admin_preferences_unavailable")
		return
	}
	if patch.Theme != nil {
		settings.Theme = *patch.Theme
	}
	if patch.FontSize != nil {
		settings.FontSize = *patch.FontSize
	}
	if patch.ReduceMotion != nil {
		settings.ReduceMotion = *patch.ReduceMotion
	}
	if patch.DateFormat != nil {
		settings.DateFormat = *patch.DateFormat
	}
	if patch.TimeFormat != nil {
		settings.TimeFormat = *patch.TimeFormat
	}
	if err := validateAdminUISettings(settings); err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid administrator preferences")
		return
	}
	if err := s.saveAdminUISettings(r.Context(), account.ID, settings); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.admin_preferences_unavailable")
		return
	}
	apiresponse.Success(w, adminAppearance(settings))
}

func (s *Server) handleAdminPersonalNotifications(w http.ResponseWriter, r *http.Request) {
	account, ok := s.adminPersonalAccount(w, r)
	if !ok {
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		s.handleAdminPersonalNotificationsAPI(w, r, account)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
			s.rejectCSRF(w, r)
			return
		}
		var writeErr error
		switch {
		case strings.HasSuffix(r.URL.Path, "/read-all"):
			_, writeErr = s.writeNotification(r.Context(), "admin_notifications", "UPDATE admin_notifications SET read_at = CURRENT_TIMESTAMP WHERE admin_id = ? AND read_at IS NULL", account.ID)
		case strings.HasSuffix(r.URL.Path, "/clear"):
			_, writeErr = s.writeNotification(r.Context(), "admin_notifications", "DELETE FROM admin_notifications WHERE admin_id = ?", account.ID)
		case r.PathValue("notification_id") != "":
			if err := s.markAdminNotificationRead(r.Context(), account.ID, r.PathValue("notification_id")); err != nil {
				http.NotFound(w, r)
				return
			}
		default:
			http.NotFound(w, r)
			return
		}
		if writeErr != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Administrator notifications could not be updated", writeErr)
			return
		}
		http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/"+account.Username+"/notifications", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	items, err := s.listAdminNotifications(r.Context(), account.ID, r.URL.Query().Get("unread") == "true")
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Administrator notifications are unavailable", err)
		return
	}
	data := adminNotificationPageData{PageData: PageData{Active: "notifications", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}}, Notifications: items}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "admin_notifications_page.title")
	data.NoIndex = true
	w.Header().Set("Cache-Control", "no-store")
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "admin/notifications.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Administrator notifications could not be rendered", err)
	}
}

func (s *Server) handleAdminPersonalNotificationsAPI(w http.ResponseWriter, r *http.Request, account *admin.Account) {
	if r.PathValue("admin_username") != "" && r.PathValue("admin_username") != account.Username {
		apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.admin_profile_mismatch")
		return
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	switch {
	case r.Method == http.MethodGet:
		items, err := s.listAdminNotifications(r.Context(), account.ID, r.URL.Query().Get("unread") == "true")
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notifications_unavailable")
			return
		}
		apiresponse.Success(w, map[string]any{"notifications": items})
	case r.Method == http.MethodDelete && strings.HasSuffix(path, "/notifications"):
		if _, err := s.writeNotification(r.Context(), "admin_notifications", "DELETE FROM admin_notifications WHERE admin_id = ?", account.ID); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notifications_unavailable")
			return
		}
		apiresponse.Success(w, map[string]bool{"deleted": true})
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/read-all"):
		if _, err := s.writeNotification(r.Context(), "admin_notifications", "UPDATE admin_notifications SET read_at = CURRENT_TIMESTAMP WHERE admin_id = ? AND read_at IS NULL", account.ID); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notifications_unavailable")
			return
		}
		apiresponse.Success(w, map[string]bool{"updated": true})
	case r.Method == http.MethodPost && r.PathValue("notification_id") != "":
		if err := s.markAdminNotificationRead(r.Context(), account.ID, r.PathValue("notification_id")); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.notification_not_found")
			return
		}
		apiresponse.Success(w, map[string]bool{"updated": true})
	default:
		w.Header().Set("Allow", "GET, DELETE, POST")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleAdminNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	account, ok := s.adminPersonalAccount(w, r)
	if !ok {
		return
	}
	prefs, err := s.getAdminNotificationPreferences(r.Context(), account.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Notification preferences are unavailable", err)
		return
	}
	data := adminNotificationPageData{PageData: PageData{Active: "notifications", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}}, Preferences: prefs, Rows: adminNotificationRows(prefs), Saved: r.URL.Query().Get("saved") == "1"}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "admin_notification_preferences.title")
	for index := range data.Rows {
		data.Rows[index].Label = i18n.T(data.Lang, data.Rows[index].Label)
	}
	data.NoIndex = true
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
			s.rejectCSRF(w, r)
			return
		}
		for key, row := range adminNotificationEventDefaults {
			if row.Required {
				continue
			}
			prefs.WebUI[key] = r.FormValue("webui_"+key) == "on"
			if row.EmailAvailable {
				prefs.Email[key] = r.FormValue("email_"+key) == "on"
			}
		}
		if err := s.saveAdminNotificationPreferences(r.Context(), account.ID, prefs); err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Notification preferences could not be saved", err)
			return
		}
		http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/"+account.Username+"/notifications/preferences?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "admin/notification_preferences.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Notification preferences could not be rendered", err)
	}
}

func (s *Server) handleAdminNotificationPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	account, ok := s.adminPersonalAccount(w, r)
	if !ok {
		return
	}
	if r.PathValue("admin_username") != account.Username {
		apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.admin_profile_mismatch")
		return
	}
	if r.Method == http.MethodGet {
		prefs, err := s.getAdminNotificationPreferences(r.Context(), account.ID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notification_preferences_unavailable")
			return
		}
		apiresponse.Success(w, prefs)
		return
	}
	var prefs adminNotificationPreferences
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&prefs) != nil || prefs.WebUI == nil || prefs.Email == nil || decoder.Decode(new(any)) != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.notification_preferences_invalid")
		return
	}
	if err := validateAdminNotificationPreferences(prefs); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.notification_preferences_invalid")
		return
	}
	if err := s.saveAdminNotificationPreferences(r.Context(), account.ID, prefs); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notification_preferences_unavailable")
		return
	}
	apiresponse.Success(w, prefs)
}

func (s *Server) handleAdminNotificationPolicyAPI(w http.ResponseWriter, r *http.Request) {
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		apiresponse.Success(w, s.config.Server.Notifications)
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	var request struct {
		BackupSuccess     *bool `json:"backup_success"`
		BackupFailure     *bool `json:"backup_failure"`
		SSLExpiring       *bool `json:"ssl_expiring"`
		SSLExpiringDays   *int  `json:"ssl_expiring_days"`
		SSLRenewalFailure *bool `json:"ssl_renewal_failure"`
		SecurityAlerts    *bool `json:"security_alerts"`
		UpdateAvailable   *bool `json:"update_available"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.notification_policy_invalid")
		return
	}
	settings := s.config.Server.Notifications
	if request.BackupSuccess != nil {
		settings.BackupSuccess = *request.BackupSuccess
	}
	if request.BackupFailure != nil {
		settings.BackupFailure = *request.BackupFailure
	}
	if request.SSLExpiring != nil {
		settings.SSLExpiring = *request.SSLExpiring
	}
	if request.SSLExpiringDays != nil {
		settings.SSLExpiringDays = *request.SSLExpiringDays
	}
	if request.SSLRenewalFailure != nil {
		settings.SSLRenewalFailure = *request.SSLRenewalFailure
	}
	if request.SecurityAlerts != nil {
		settings.SecurityAlerts = *request.SecurityAlerts
	}
	if request.UpdateAvailable != nil {
		settings.UpdateAvailable = *request.UpdateAvailable
	}
	if settings.SSLExpiringDays < 1 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.notification_policy_invalid")
		return
	}
	if err := config.SetNotificationSettings(settings); err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "notification policy is unavailable")
		return
	}
	s.config.Server.Notifications = settings
	s.logNotificationPolicyUpdate(r, int64(account.ID), account.Username)
	apiresponse.Success(w, settings)
}

func (s *Server) handleAdminNotificationPolicyPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	data := AdminSectionPageData{
		PageData:    PageData{Title: "Notifications", Active: "notifications", User: account},
		Description: "Configure server-wide notification events.", NotificationPolicy: s.config.Server.Notifications,
		NotificationPolicyPage: true,
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = "The submitted notification policy could not be read."
		} else if !s.validateSetupFormCSRF(r) {
			s.rejectCSRF(w, r)
			return
		} else {
			days, err := strconv.Atoi(strings.TrimSpace(r.FormValue("ssl_expiring_days")))
			settings := config.NotificationConfig{
				BackupSuccess:     r.FormValue("backup_success") == "on",
				BackupFailure:     r.FormValue("backup_failure") == "on",
				SSLExpiring:       r.FormValue("ssl_expiring") == "on",
				SSLExpiringDays:   days,
				SSLRenewalFailure: r.FormValue("ssl_renewal_failure") == "on",
				SecurityAlerts:    r.FormValue("security_alerts") == "on",
				UpdateAvailable:   r.FormValue("update_available") == "on",
			}
			if err != nil || days < 1 {
				data.Error = "Days before SSL expiry must be at least 1."
			} else if err := config.SetNotificationSettings(settings); err != nil {
				data.Error = "The notification policy could not be saved."
			} else {
				s.config.Server.Notifications = settings
				s.logNotificationPolicyUpdate(r, account.ID, account.Username)
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/notifications?saved=1", http.StatusSeeOther)
				return
			}
			data.NotificationPolicy = settings
			w.WriteHeader(http.StatusBadRequest)
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if r.URL.Query().Get("saved") == "1" {
		data.Notice = "Notification policy saved."
	}
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Notification policy page could not be rendered", err)
	}
}

func (s *Server) logNotificationPolicyUpdate(r *http.Request, adminID int64, username string) {
	if s.auditService == nil {
		return
	}
	_ = s.auditService.Log(r.Context(), &audit.AuditEvent{
		Timestamp: time.Now().UTC(), UserID: adminID, Username: username,
		ActorType: "admin", ActorID: username, Action: "admin.notification_policy_updated",
		Category: "admin", Severity: "warning", Resource: "server.notifications",
		Details: "server-wide notification event policy updated", IPAddress: loginClientAddress(r),
		UserAgent: r.UserAgent(), Success: true,
	})
}

func (s *Server) listAdminNotifications(ctx context.Context, adminID int, unread bool) ([]adminNotification, error) {
	query := "SELECT id, type, title, message, url, read_at, created_at FROM admin_notifications WHERE admin_id = ?"
	if unread {
		query += " AND read_at IS NULL"
	}
	query += " ORDER BY created_at DESC, id DESC LIMIT 100"
	items := make([]adminNotification, 0)
	err := s.readNotificationRows(ctx, query, []any{adminID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item adminNotification
			var readAt sql.NullTime
			if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Message, &item.URL, &readAt, &item.CreatedAt); err != nil {
				return err
			}
			if readAt.Valid {
				item.ReadAt = &readAt.Time
			}
			items = append(items, item)
		}
		return nil
	})
	return items, err
}

func (s *Server) markAdminNotificationRead(ctx context.Context, adminID int, rawID string) error {
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id < 1 {
		return errors.New("invalid notification id")
	}
	count, err := s.writeNotification(ctx, "admin_notifications", "UPDATE admin_notifications SET read_at = CURRENT_TIMESTAMP WHERE admin_id = ? AND id = ?", adminID, id)
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("notification not found")
	}
	return nil
}

func defaultAdminNotificationPreferences() adminNotificationPreferences {
	prefs := adminNotificationPreferences{WebUI: make(map[string]bool), Email: make(map[string]bool)}
	for key, row := range adminNotificationEventDefaults {
		prefs.WebUI[key] = row.WebUI
		if row.EmailAvailable {
			prefs.Email[key] = row.Email
		}
	}
	return prefs
}

func adminNotificationRows(prefs adminNotificationPreferences) []adminNotificationRow {
	keys := make([]string, 0, len(adminNotificationEventDefaults))
	for key := range adminNotificationEventDefaults {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	rows := make([]adminNotificationRow, 0, len(keys))
	for _, key := range keys {
		row := adminNotificationEventDefaults[key]
		row.WebUI = prefs.WebUI[key]
		row.Email = prefs.Email[key]
		rows = append(rows, row)
	}
	return rows
}

func validateAdminNotificationPreferences(prefs adminNotificationPreferences) error {
	for key := range prefs.WebUI {
		if _, ok := adminNotificationEventDefaults[key]; !ok {
			return errors.New("unknown notification event")
		}
	}
	for key := range prefs.Email {
		row, ok := adminNotificationEventDefaults[key]
		if !ok || !row.EmailAvailable {
			return errors.New("unknown notification event")
		}
	}
	for key, row := range adminNotificationEventDefaults {
		if row.Required && (!prefs.WebUI[key] || (row.EmailAvailable && !prefs.Email[key])) {
			return errors.New("required security notifications cannot be disabled")
		}
	}
	return nil
}

func (s *Server) getAdminNotificationPreferences(ctx context.Context, adminID int) (adminNotificationPreferences, error) {
	defaults := defaultAdminNotificationPreferences()
	for event, enabled := range s.config.Server.Email.NotificationEmailDefaults {
		if _, ok := adminNotificationEventDefaults[event]; ok {
			defaults.Email[event] = enabled
		}
	}
	prefs := defaults
	var raw []byte
	err := s.readNotificationQueryRow(ctx, "SELECT preferences FROM admin_notification_preferences WHERE admin_id = ?", []any{adminID}, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return prefs, nil
	}
	if err != nil {
		return prefs, err
	}
	if err := json.Unmarshal(raw, &prefs); err != nil {
		return prefs, err
	}
	if prefs.WebUI == nil {
		prefs.WebUI = make(map[string]bool)
	}
	if prefs.Email == nil {
		prefs.Email = make(map[string]bool)
	}
	for key, value := range defaults.WebUI {
		if _, exists := prefs.WebUI[key]; !exists {
			prefs.WebUI[key] = value
		}
	}
	for key, value := range defaults.Email {
		if _, exists := prefs.Email[key]; !exists {
			prefs.Email[key] = value
		}
	}
	return prefs, validateAdminNotificationPreferences(prefs)
}

func (s *Server) saveAdminNotificationPreferences(ctx context.Context, adminID int, prefs adminNotificationPreferences) error {
	if err := validateAdminNotificationPreferences(prefs); err != nil {
		return err
	}
	persisted := adminNotificationPreferences{WebUI: make(map[string]bool), Email: make(map[string]bool)}
	for key, value := range prefs.WebUI {
		if !adminNotificationEventDefaults[key].Required {
			persisted.WebUI[key] = value
		}
	}
	for key, value := range prefs.Email {
		if !adminNotificationEventDefaults[key].Required {
			persisted.Email[key] = value
		}
	}
	encoded, err := json.Marshal(persisted)
	if err != nil {
		return err
	}
	query := "INSERT INTO admin_notification_preferences (admin_id, preferences) VALUES (?, ?) ON CONFLICT(admin_id) DO UPDATE SET preferences = excluded.preferences, updated_at = CURRENT_TIMESTAMP"
	if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
		query = "INSERT INTO admin_notification_preferences (admin_id, preferences) VALUES ($1, $2) ON CONFLICT(admin_id) DO UPDATE SET preferences = EXCLUDED.preferences, updated_at = CURRENT_TIMESTAMP"
	} else if s.db.GetType() == "mysql" {
		query = "INSERT INTO admin_notification_preferences (admin_id, preferences) VALUES (?, ?) ON DUPLICATE KEY UPDATE preferences = VALUES(preferences), updated_at = CURRENT_TIMESTAMP"
	}
	_, err = s.writeNotification(ctx, "admin_notification_preferences", query, adminID, string(encoded))
	return err
}

func (s *Server) getAdminUISettings(ctx context.Context, adminID int) (adminUISettings, error) {
	settings := adminUISettings{Theme: "dark", FontSize: "medium", DateFormat: "auto", TimeFormat: "auto"}
	var raw []byte
	err := s.readNotificationQueryRow(ctx, "SELECT preferences FROM admin_ui_preferences WHERE admin_id = ?", []any{adminID}, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return settings, nil
	}
	if err != nil {
		return settings, err
	}
	if err := json.Unmarshal(raw, &settings); err != nil {
		return settings, err
	}
	return settings, validateAdminUISettings(settings)
}

func (s *Server) saveAdminUISettings(ctx context.Context, adminID int, settings adminUISettings) error {
	encoded, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	query := "INSERT INTO admin_ui_preferences (admin_id, preferences) VALUES (?, ?) ON CONFLICT(admin_id) DO UPDATE SET preferences = excluded.preferences, updated_at = CURRENT_TIMESTAMP"
	if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
		query = "INSERT INTO admin_ui_preferences (admin_id, preferences) VALUES ($1, $2) ON CONFLICT(admin_id) DO UPDATE SET preferences = EXCLUDED.preferences, updated_at = CURRENT_TIMESTAMP"
	} else if s.db.GetType() == "mysql" {
		query = "INSERT INTO admin_ui_preferences (admin_id, preferences) VALUES (?, ?) ON DUPLICATE KEY UPDATE preferences = VALUES(preferences), updated_at = CURRENT_TIMESTAMP"
	}
	_, err = s.writeNotification(ctx, "admin_ui_preferences", query, adminID, string(encoded))
	return err
}

func validateAdminUISettings(settings adminUISettings) error {
	if settings.Theme != "dark" && settings.Theme != "light" && settings.Theme != "auto" {
		return errors.New("choose a valid theme")
	}
	if settings.FontSize != "small" && settings.FontSize != "medium" && settings.FontSize != "large" {
		return errors.New("choose a valid font size")
	}
	if settings.DateFormat != "auto" && settings.DateFormat != "YYYY-MM-DD" && settings.DateFormat != "MM/DD/YYYY" && settings.DateFormat != "DD/MM/YYYY" {
		return errors.New("choose a valid date format")
	}
	if settings.TimeFormat != "auto" && settings.TimeFormat != "12h" && settings.TimeFormat != "24h" {
		return errors.New("choose a valid time format")
	}
	return nil
}

func (s *Server) handleAdminNotificationsWebSocket(w http.ResponseWriter, r *http.Request) {
	account, ok := s.adminPersonalAccount(w, r)
	if !ok || !s.webSocketOriginAllowed(r) {
		if ok {
			localizedHTTPError(w, r, http.StatusForbidden, "errors.websocket_origin_required")
		}
		return
	}
	s.serveNotificationWebSocket(w, r, account.ID, true)
}

func (s *Server) handleUserNotificationsWebSocket(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		localizedHTTPError(w, r, http.StatusUnauthorized, "errors.websocket_auth_required")
		return
	}
	if !s.webSocketOriginAllowed(r) {
		localizedHTTPError(w, r, http.StatusForbidden, "errors.websocket_origin_required")
		return
	}
	s.serveNotificationWebSocket(w, r, user.ID, false)
}

func (s *Server) webSocketOriginAllowed(r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, "/api/") && r.Header.Get("Origin") == "" {
		return true
	}
	return s.ownOriginAllowed(r, r.Header.Get("Origin"))
}

func (s *Server) serveNotificationWebSocket(w http.ResponseWriter, r *http.Request, ownerID int, adminOwner bool) {
	connections := &userNotificationSockets
	if adminOwner {
		connections = &adminNotificationSockets
	}
	upgrader := websocket.Upgrader{ReadBufferSize: 1024, WriteBufferSize: 1024, CheckOrigin: func(req *http.Request) bool {
		return s.webSocketOriginAllowed(req)
	}}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	registerNotificationSocket(connections, ownerID, conn)
	defer unregisterNotificationSocket(connections, ownerID, conn)
	defer func() { _ = conn.Close() }()
	conn.SetReadLimit(64 * 1024)
	_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	conn.SetPongHandler(func(string) error { return conn.SetReadDeadline(time.Now().Add(60 * time.Second)) })
	if err := s.writeNotificationCount(conn, ownerID, adminOwner); err != nil {
		return
	}
	lastID, err := s.latestNotificationID(r.Context(), ownerID, adminOwner)
	if err != nil {
		return
	}
	type readResult struct {
		frame struct {
			Type string          `json:"type"`
			ID   json.RawMessage `json:"id"`
		}
		err error
	}
	frames := make(chan readResult, 1)
	go func() {
		for {
			var result readResult
			var payload []byte
			_, payload, result.err = conn.ReadMessage()
			if result.err == nil {
				decoder := json.NewDecoder(strings.NewReader(string(payload)))
				decoder.DisallowUnknownFields()
				result.err = decoder.Decode(&result.frame)
				if result.err == nil && decoder.Decode(new(any)) != io.EOF {
					result.err = errors.New("invalid notification frame")
				}
			}
			frames <- result
			if result.err != nil {
				return
			}
		}
	}()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	updates := time.NewTicker(5 * time.Second)
	defer updates.Stop()
	for {
		select {
		case result := <-frames:
			if result.err != nil {
				var closeErr *websocket.CloseError
				if errors.As(result.err, &closeErr) {
					return
				}
				closeCode := websocket.ClosePolicyViolation
				if netErr, ok := result.err.(interface{ Timeout() bool }); ok && netErr.Timeout() {
					closeCode = websocket.CloseGoingAway
				}
				_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(closeCode, "connection closed"), time.Now().Add(time.Second))
				return
			}
			switch result.frame.Type {
			case "pong":
				_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
			case "read":
				id, idErr := notificationFrameID(result.frame.ID)
				if idErr != nil || s.markNotificationRead(r, ownerID, adminOwner, id) != nil {
					_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "invalid notification"), time.Now().Add(time.Second))
					return
				}
				if err := s.writeNotificationCount(conn, ownerID, adminOwner); err != nil {
					return
				}
			case "read_all":
				if err := s.markAllNotificationsRead(r, ownerID, adminOwner); err != nil {
					return
				}
				if err := s.writeNotificationCount(conn, ownerID, adminOwner); err != nil {
					return
				}
			default:
				_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "invalid message"), time.Now().Add(time.Second))
				return
			}
		case <-r.Context().Done():
			return
		case <-ping.C:
			if err := conn.WriteJSON(map[string]string{"type": "ping"}); err != nil {
				return
			}
		case <-updates.C:
			items, err := s.listNotifications(r.Context(), ownerID, adminOwner)
			if err != nil {
				return
			}
			for index := len(items) - 1; index >= 0; index-- {
				item := items[index]
				if item.ID <= lastID {
					continue
				}
				if err := conn.WriteJSON(map[string]any{"type": "notification", "id": item.ID, "level": item.Type, "title": item.Title, "body": item.Message, "created_at": item.CreatedAt}); err != nil {
					return
				}
				lastID = item.ID
			}
			if err := s.writeNotificationCount(conn, ownerID, adminOwner); err != nil {
				return
			}
		}
	}
}

func notificationFrameID(raw json.RawMessage) (string, error) {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		id, err := strconv.ParseInt(text, 10, 64)
		if err != nil || id < 1 {
			if err != nil {
				return "", err
			}
			return "", errors.New("invalid notification id")
		}
		return text, nil
	}
	var number json.Number
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if err := decoder.Decode(&number); err != nil {
		return "", err
	}
	id, err := strconv.ParseInt(number.String(), 10, 64)
	if err != nil || id < 1 {
		if err != nil {
			return "", err
		}
		return "", errors.New("invalid notification id")
	}
	return number.String(), nil
}

func registerNotificationSocket(group *adminNotificationConnections, ownerID int, conn *websocket.Conn) {
	group.Lock()
	defer group.Unlock()
	group.byAdmin[ownerID] = append(group.byAdmin[ownerID], conn)
	if len(group.byAdmin[ownerID]) > 5 {
		oldest := group.byAdmin[ownerID][0]
		group.byAdmin[ownerID] = group.byAdmin[ownerID][1:]
		_ = oldest.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseTryAgainLater, "connection limit"), time.Now().Add(time.Second))
		_ = oldest.Close()
	}
}

func unregisterNotificationSocket(group *adminNotificationConnections, ownerID int, conn *websocket.Conn) {
	group.Lock()
	defer group.Unlock()
	items := group.byAdmin[ownerID]
	for index, item := range items {
		if item == conn {
			items = append(items[:index], items[index+1:]...)
			break
		}
	}
	if len(items) == 0 {
		delete(group.byAdmin, ownerID)
	} else {
		group.byAdmin[ownerID] = items
	}
}

func (s *Server) writeNotificationCount(conn *websocket.Conn, ownerID int, adminOwner bool) error {
	table, owner := "user_notifications", "user_id"
	if adminOwner {
		table, owner = "admin_notifications", "admin_id"
	}
	query := "SELECT COUNT(*) FROM " + table + " WHERE " + owner + " = ? AND read_at IS NULL"
	var count int
	if err := s.readNotificationQueryRow(context.Background(), query, []any{ownerID}, &count); err != nil {
		return err
	}
	return conn.WriteJSON(map[string]any{"type": "unread_count", "count": count})
}

func (s *Server) listNotifications(ctx context.Context, ownerID int, adminOwner bool) ([]adminNotification, error) {
	table, owner := "user_notifications", "user_id"
	if adminOwner {
		table, owner = "admin_notifications", "admin_id"
	}
	query := "SELECT id, type, title, message, url, read_at, created_at FROM " + table + " WHERE " + owner + " = ? ORDER BY id DESC LIMIT 100"
	items := make([]adminNotification, 0)
	err := s.readNotificationRows(ctx, query, []any{ownerID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item adminNotification
			var readAt sql.NullTime
			if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Message, &item.URL, &readAt, &item.CreatedAt); err != nil {
				return err
			}
			if readAt.Valid {
				item.ReadAt = &readAt.Time
			}
			items = append(items, item)
		}
		return nil
	})
	return items, err
}

func (s *Server) latestNotificationID(ctx context.Context, ownerID int, adminOwner bool) (int64, error) {
	items, err := s.listNotifications(ctx, ownerID, adminOwner)
	if err != nil || len(items) == 0 {
		return 0, err
	}
	return items[0].ID, nil
}

func (s *Server) markNotificationRead(r *http.Request, ownerID int, adminOwner bool, rawID string) error {
	if adminOwner {
		return s.markAdminNotificationRead(r.Context(), ownerID, rawID)
	}
	return s.markUserNotificationRead(r, ownerID, rawID)
}

func (s *Server) markAllNotificationsRead(r *http.Request, ownerID int, adminOwner bool) error {
	table, owner := "user_notifications", "user_id"
	if adminOwner {
		table, owner = "admin_notifications", "admin_id"
	}
	_, err := s.writeNotification(r.Context(), table, "UPDATE "+table+" SET read_at = CURRENT_TIMESTAMP WHERE "+owner+" = ? AND read_at IS NULL", ownerID)
	return err
}
