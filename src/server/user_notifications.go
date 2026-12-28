package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

type userNotification struct {
	ID        int64      `json:"id"`
	Type      string     `json:"type"`
	Title     string     `json:"title"`
	Message   string     `json:"message"`
	URL       string     `json:"url,omitempty"`
	ReadAt    *time.Time `json:"read_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

func (s *Server) handleUserNotifications(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		s.handleUserNotificationsAPI(w, r, user)
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := s.listUserNotifications(r, user.ID, r.URL.Query().Get("unread") == "true")
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_notifications.load_error"), err)
			return
		}
		data := struct {
			PageData
			Notifications []userNotification
		}{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "user_notifications.title"), Active: "notifications", User: &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}}, Notifications: items}
		s.populatePageData(&data.PageData, r)
		data.NoIndex = true
		if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_notifications.tmpl", data); err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_notifications.render_error"), err)
		}
	case http.MethodPost:
		if !s.validatePrivacyFormCSRF(w, r) {
			return
		}
		if err := r.ParseForm(); err != nil {
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.notification_action_invalid")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/read-all") {
			if err := s.markAllUserNotificationsRead(r.Context(), user.ID); err != nil {
				s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_notifications.load_error"), err)
				return
			}
		} else if strings.HasSuffix(r.URL.Path, "/clear") {
			if err := s.clearUserNotifications(r.Context(), user.ID); err != nil {
				s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_notifications.load_error"), err)
				return
			}
		} else if id := r.PathValue("notification_id"); id != "" {
			if err := s.markUserNotificationRead(r, user.ID, id); err != nil {
				http.NotFound(w, r)
				return
			}
		} else {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/users/notifications", http.StatusSeeOther)
	default:
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleUserNotificationsAPI(w http.ResponseWriter, r *http.Request, user *users.User) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	switch {
	case strings.HasSuffix(path, "/preferences"):
		s.handleUserNotificationPreferencesAPI(w, r, user)
	case strings.HasSuffix(path, "/read-all") && r.Method == http.MethodPost:
		if err := s.markAllUserNotificationsRead(r.Context(), user.ID); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notifications_unavailable")
			return
		}
		apiresponse.Success(w, map[string]bool{"updated": true})
	case strings.HasSuffix(path, "/read") && r.Method == http.MethodPost:
		id := r.PathValue("notification_id")
		if id == "" {
			parts := strings.Split(path, "/")
			if len(parts) >= 2 {
				id = parts[len(parts)-2]
			}
		}
		if err := s.markUserNotificationRead(r, user.ID, id); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.notification_not_found")
			return
		}
		apiresponse.Success(w, map[string]bool{"updated": true})
	case path == "/api/"+s.config.Server.APIVersion+"/users/notifications" && r.Method == http.MethodDelete:
		if err := s.clearUserNotifications(r.Context(), user.ID); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notifications_unavailable")
			return
		}
		apiresponse.Success(w, map[string]bool{"deleted": true})
	case path == "/api/"+s.config.Server.APIVersion+"/users/notifications" && r.Method == http.MethodGet:
		items, err := s.listUserNotifications(r, user.ID, r.URL.Query().Get("unread") == "true")
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notifications_unavailable")
			return
		}
		apiresponse.Success(w, map[string]any{"notifications": items})
	default:
		w.Header().Set("Allow", "GET, POST, DELETE, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) listUserNotifications(r *http.Request, userID int, unread bool) ([]userNotification, error) {
	query := "SELECT id, type, title, message, url, read_at, created_at FROM user_notifications WHERE user_id = ?"
	if unread {
		query += " AND read_at IS NULL"
	}
	query += " ORDER BY created_at DESC, id DESC LIMIT 100"
	query, err := resolveServerSQL(query, s.db.GetType())
	if err != nil {
		return nil, err
	}
	items := make([]userNotification, 0)
	err = s.db.Read(r.Context(), func(q database.ReadQuerier) error {
		rows, err := q.Query(query, userID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var item userNotification
			var readAt sql.NullTime
			if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Message, &item.URL, &readAt, &item.CreatedAt); err != nil {
				return err
			}
			if readAt.Valid {
				item.ReadAt = &readAt.Time
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (s *Server) markUserNotificationRead(r *http.Request, userID int, rawID string) error {
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id < 1 {
		return errors.New("invalid notification id")
	}
	query, err := resolveServerSQL("UPDATE user_notifications SET read_at = CURRENT_TIMESTAMP WHERE user_id = ? AND id = ?", s.db.GetType())
	if err != nil {
		return err
	}
	var changed int64
	err = s.db.WriteForTable(r.Context(), "user_notifications", func(tx *sql.Tx) error {
		result, err := tx.ExecContext(r.Context(), query, userID, id)
		if err != nil {
			return err
		}
		changed, err = result.RowsAffected()
		return err
	})
	if err != nil {
		return err
	}
	if changed == 0 {
		return errors.New("notification not found")
	}
	return nil
}

func (s *Server) markAllUserNotificationsRead(ctx context.Context, userID int) error {
	query, err := resolveServerSQL("UPDATE user_notifications SET read_at = CURRENT_TIMESTAMP WHERE user_id = ? AND read_at IS NULL", s.db.GetType())
	if err != nil {
		return err
	}
	return s.db.WriteForTable(ctx, "user_notifications", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, userID)
		return err
	})
}

func (s *Server) clearUserNotifications(ctx context.Context, userID int) error {
	query, err := resolveServerSQL("DELETE FROM user_notifications WHERE user_id = ?", s.db.GetType())
	if err != nil {
		return err
	}
	return s.db.WriteForTable(ctx, "user_notifications", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, userID)
		return err
	})
}
