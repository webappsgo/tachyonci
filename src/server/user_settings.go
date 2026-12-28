package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	users "github.com/webappsgo/tachyonci/src/user"
)

type userSettingsPageData struct {
	PageData
	Settings accountSettingsFormData
	Error    string
	Saved    bool
}

type accountSettingsFormData struct {
	DisplayName string
	Bio         string
	Location    string
	Website     string
	Timezone    string
}

func (s *Server) handleUserSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		if isUserSettingsAPI(r) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		} else {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		}
		return
	}
	switch r.Method {
	case http.MethodGet:
		settings, err := s.userService.GetAccountSettings(r.Context(), user.ID)
		if err != nil {
			if isUserSettingsAPI(r) {
				apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.settings_unavailable")
			} else {
				s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.settings_unavailable"), err)
			}
			return
		}
		if isUserSettingsAPI(r) {
			apiresponse.Success(w, settings)
			return
		}
		s.renderUserSettings(w, r, user, settings, "")
	case http.MethodPost:
		if isUserSettingsAPI(r) {
			w.Header().Set("Allow", "GET, PATCH")
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil || !validUserSettingsForm(r) || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			settings, _ := s.userService.GetAccountSettings(r.Context(), user.ID)
			s.renderUserSettings(w, r, user, settings, "user_settings_pages.error_expired")
			return
		}
		patch := accountSettingsFormPatch(r)
		_, err := s.userService.UpdateAccountSettings(r.Context(), user.ID, patch)
		if err != nil {
			current, _ := s.userService.GetAccountSettings(r.Context(), user.ID)
			s.renderUserSettings(w, r, user, current, "user_settings_pages.error_invalid")
			return
		}
		s.notifyUserOptionalEvent(r, user.ID, "profile_updated", "user_notification_settings.event_profile_updated", "/users/settings")
		http.Redirect(w, r, "/users/settings?saved=1", http.StatusSeeOther)
	case http.MethodPatch:
		if !isUserSettingsAPI(r) {
			w.Header().Set("Allow", "GET, POST")
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		patch, err := decodeAccountSettingsPatch(w, r)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.user_settings_update_invalid")
			return
		}
		settings, err := s.userService.UpdateAccountSettings(r.Context(), user.ID, patch)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.user_settings_update_rejected")
			return
		}
		s.notifyUserOptionalEvent(r, user.ID, "profile_updated", "user_notification_settings.event_profile_updated", "/users/settings")
		apiresponse.Success(w, settings)
	default:
		w.Header().Set("Allow", "GET, POST, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func accountSettingsFormPatch(r *http.Request) users.AccountSettingsPatch {
	return users.AccountSettingsPatch{
		DisplayName: formStringPointer(r, "display_name"),
		Bio:         formStringPointer(r, "bio"),
		Location:    formStringPointer(r, "location"),
		Website:     formStringPointer(r, "website"),
		Timezone:    formStringPointer(r, "timezone"),
	}
}

func formStringPointer(r *http.Request, key string) *string {
	value := r.FormValue(key)
	return &value
}

func validUserSettingsForm(r *http.Request) bool {
	allowed := map[string]struct{}{
		"csrf_token": {}, "display_name": {}, "bio": {}, "location": {}, "website": {}, "timezone": {},
	}
	for key, values := range r.PostForm {
		if _, ok := allowed[key]; !ok || len(values) != 1 {
			return false
		}
	}
	for _, key := range []string{"display_name", "bio", "location", "website", "timezone"} {
		if len(r.PostForm[key]) != 1 {
			return false
		}
	}
	return true
}

func decodeAccountSettingsPatch(w http.ResponseWriter, r *http.Request) (users.AccountSettingsPatch, error) {
	defer func() { _ = r.Body.Close() }()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	var input struct {
		DisplayName json.RawMessage `json:"display_name"`
		Bio         json.RawMessage `json:"bio"`
		Location    json.RawMessage `json:"location"`
		Website     json.RawMessage `json:"website"`
		Timezone    json.RawMessage `json:"timezone"`
	}
	if err := decoder.Decode(&input); err != nil {
		return users.AccountSettingsPatch{}, err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return users.AccountSettingsPatch{}, errors.New("multiple JSON values")
	}
	values := []json.RawMessage{input.DisplayName, input.Bio, input.Location, input.Website, input.Timezone}
	patchValues := make([]*string, len(values))
	for index, raw := range values {
		if len(raw) == 0 {
			continue
		}
		if string(raw) == "null" {
			value := ""
			patchValues[index] = &value
			continue
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return users.AccountSettingsPatch{}, err
		}
		patchValues[index] = &value
	}
	return users.AccountSettingsPatch{
		DisplayName: patchValues[0], Bio: patchValues[1], Location: patchValues[2],
		Website: patchValues[3], Timezone: patchValues[4],
	}, nil
}

func isUserSettingsAPI(r *http.Request) bool {
	return len(r.URL.Path) >= 5 && r.URL.Path[:5] == "/api/"
}

func (s *Server) renderUserSettings(w http.ResponseWriter, r *http.Request, user *users.User, settings users.AccountSettings, message string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	data := userSettingsPageData{
		PageData: PageData{Active: "settings", User: &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}},
		Settings: accountSettingsFormData{
			DisplayName: accountSettingsFormValue(settings.DisplayName),
			Bio:         accountSettingsFormValue(settings.Bio),
			Location:    accountSettingsFormValue(settings.Location),
			Website:     accountSettingsFormValue(settings.Website),
			Timezone:    accountSettingsFormValue(settings.Timezone),
		},
		Error: message,
		Saved: r.URL.Query().Get("saved") == "1",
	}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "user_settings_pages.account_title")
	data.NoIndex = true
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_settings.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "errors.settings_unavailable"), err)
	}
}

func accountSettingsFormValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
