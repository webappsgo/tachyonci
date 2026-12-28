package server

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	users "github.com/webappsgo/tachyonci/src/user"
)

func (s *Server) handleUserNotificationSettings(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if r.ParseForm() != nil || !s.validatePrivacyFormCSRF(w, r) {
			return
		}
		preferences := notificationPreferenceDefaults()
		for _, event := range userNotificationEvents {
			if event.Required {
				continue
			}
			preferences.Notifications.WebUI[event.Event] = r.FormValue("webui_"+event.Event) == "on"
			if event.EmailAvailable {
				preferences.Notifications.Email[event.Event] = r.FormValue("email_"+event.Event) == "on"
			}
		}
		if err := s.saveUserNotificationPreferences(r.Context(), user.ID, preferences); err != nil {
			s.handleError(w, r, http.StatusBadRequest, i18n.T(requestPageLanguage(r), "user_notification_settings.save_error"), err)
			return
		}
		http.Redirect(w, r, "/users/settings/notifications?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	preferences, err := s.readUserNotificationPreferences(r.Context(), user.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_notification_settings.load_error"), err)
		return
	}
	rows := make([]userNotificationPreferenceRow, 0, len(userNotificationEvents))
	for _, event := range userNotificationEvents {
		row := event
		if event.Required {
			row.WebUI = true
			row.Email = true
		} else {
			row.WebUI = preferences.Notifications.WebUI[event.Event]
			row.Email = preferences.Notifications.Email[event.Event]
		}
		rows = append(rows, row)
	}
	data := struct {
		PageData
		Rows  []userNotificationPreferenceRow
		Saved bool
	}{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "user_notification_settings.title"), Active: "notifications", User: &UserContext{ID: int64(user.ID), Username: user.Username}}, Rows: rows, Saved: r.URL.Query().Get("saved") == "1"}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_notification_settings.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_notification_settings.render_error"), err)
	}
}

func (s *Server) handleUserNotificationPreferencesAPI(w http.ResponseWriter, r *http.Request, user *users.User) {
	if r.Method == http.MethodGet {
		preferences, err := s.readUserNotificationPreferences(r.Context(), user.ID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notification_preferences_unavailable")
			return
		}
		apiresponse.Success(w, preferences)
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	defer func() { _ = r.Body.Close() }()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	var preferences userNotificationPreferenceDocument
	if decoder.Decode(&preferences) != nil || preferences.Notifications.WebUI == nil && preferences.Notifications.Email == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.notification_preferences_invalid")
		return
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.notification_preferences_invalid")
		return
	}
	if preferences.Notifications.WebPush != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "web push preferences are unavailable")
		return
	}
	if err := s.saveUserNotificationPreferences(r.Context(), user.ID, preferences); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.notification_preferences_invalid")
		return
	}
	updated, err := s.readUserNotificationPreferences(r.Context(), user.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notification_preferences_unavailable")
		return
	}
	apiresponse.Success(w, updated)
}
