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

type privacySettingsResource struct {
	Visibility string `json:"visibility"`
	ShowEmail  bool   `json:"show_email"`
}

type appearanceSettingsResource struct {
	Theme        string `json:"theme"`
	FontSize     string `json:"font_size"`
	DateFormat   string `json:"date_format"`
	TimeFormat   string `json:"time_format"`
	ReduceMotion bool   `json:"reduce_motion"`
}

type categorySettingsPageData struct {
	PageData
	Settings users.UserSettings
	Error    string
	Saved    bool
}

func (s *Server) handleUserPrivacySettings(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		if isUserSettingsAPI(r) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		} else {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		}
		return
	}
	settings, err := s.userService.GetSettings(r.Context(), user.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.settings_unavailable")
		return
	}
	resource := privacySettingsResource{Visibility: settings.Visibility, ShowEmail: settings.ShowEmail}
	s.handleSettingsCategory(w, r, user, settings, "privacy", resource)
}

func (s *Server) handleUserAppearanceSettings(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		if isUserSettingsAPI(r) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		} else {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		}
		return
	}
	settings, err := s.userService.GetSettings(r.Context(), user.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.settings_unavailable")
		return
	}
	resource := appearanceSettingsResource{
		Theme: settings.Theme, FontSize: settings.FontSize, DateFormat: settings.DateFormat,
		TimeFormat: settings.TimeFormat, ReduceMotion: settings.ReduceMotion,
	}
	s.handleSettingsCategory(w, r, user, settings, "appearance", resource)
}

func (s *Server) handleSettingsCategory(w http.ResponseWriter, r *http.Request, user *users.User, settings users.UserSettings, category string, resource any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	path := "/users/settings/" + category
	switch r.Method {
	case http.MethodGet:
		if isUserSettingsAPI(r) {
			apiresponse.Success(w, resource)
			return
		}
		s.renderSettingsCategory(w, r, user, settings, category, "")
	case http.MethodPost:
		if isUserSettingsAPI(r) {
			w.Header().Set("Allow", "GET, PATCH")
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil || !validSettingsCategoryForm(r, category) || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.renderSettingsCategory(w, r, user, settings, category, "user_settings_pages.error_expired")
			return
		}
		patch, ok := settingsCategoryFormPatch(r, category)
		if !ok {
			s.renderSettingsCategory(w, r, user, settings, category, "user_settings_pages.error_invalid")
			return
		}
		if _, err := s.userService.UpdateSettings(r.Context(), user.ID, patch); err != nil {
			settings, _ = s.userService.GetSettings(r.Context(), user.ID)
			s.renderSettingsCategory(w, r, user, settings, category, "user_settings_pages.error_invalid")
			return
		}
		http.Redirect(w, r, path+"?saved=1", http.StatusSeeOther)
	case http.MethodPatch:
		if !isUserSettingsAPI(r) {
			w.Header().Set("Allow", "GET, POST")
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		defer func() { _ = r.Body.Close() }()
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
		decoder.DisallowUnknownFields()
		patch, err := decodeSettingsCategoryPatch(decoder, category)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.user_settings_update_invalid")
			return
		}
		updated, err := s.userService.UpdateSettings(r.Context(), user.ID, patch)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.user_settings_update_rejected")
			return
		}
		if category == "privacy" {
			apiresponse.Success(w, privacySettingsResource{Visibility: updated.Visibility, ShowEmail: updated.ShowEmail})
		} else {
			apiresponse.Success(w, appearanceSettingsResource{Theme: updated.Theme, FontSize: updated.FontSize, DateFormat: updated.DateFormat, TimeFormat: updated.TimeFormat, ReduceMotion: updated.ReduceMotion})
		}
	default:
		w.Header().Set("Allow", "GET, POST, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func decodeSettingsCategoryPatch(decoder *json.Decoder, category string) (users.UserSettingsPatch, error) {
	var patch users.UserSettingsPatch
	if category == "privacy" {
		var input struct {
			Visibility *string `json:"visibility"`
			ShowEmail  *bool   `json:"show_email"`
		}
		if err := decoder.Decode(&input); err != nil {
			return patch, err
		}
		if err := decoder.Decode(&struct{}{}); err != io.EOF {
			return patch, errors.New("multiple JSON values")
		}
		patch.Visibility, patch.ShowEmail = input.Visibility, input.ShowEmail
		return patch, nil
	}
	var input struct {
		Theme        *string `json:"theme"`
		FontSize     *string `json:"font_size"`
		DateFormat   *string `json:"date_format"`
		TimeFormat   *string `json:"time_format"`
		ReduceMotion *bool   `json:"reduce_motion"`
	}
	if err := decoder.Decode(&input); err != nil {
		return patch, err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return patch, errors.New("multiple JSON values")
	}
	patch.Theme, patch.FontSize, patch.DateFormat, patch.TimeFormat, patch.ReduceMotion = input.Theme, input.FontSize, input.DateFormat, input.TimeFormat, input.ReduceMotion
	return patch, nil
}

func validSettingsCategoryForm(r *http.Request, category string) bool {
	allowed := map[string]struct{}{"csrf_token": {}}
	fields := []string{"visibility", "show_email"}
	if category == "appearance" {
		fields = []string{"theme", "font_size", "date_format", "time_format", "reduce_motion"}
	}
	for _, field := range fields {
		allowed[field] = struct{}{}
	}
	for key, values := range r.PostForm {
		if _, ok := allowed[key]; !ok || len(values) != 1 {
			return false
		}
	}
	return true
}

func settingsCategoryFormPatch(r *http.Request, category string) (users.UserSettingsPatch, bool) {
	var patch users.UserSettingsPatch
	if category == "privacy" {
		visibility := r.FormValue("visibility")
		if visibility != "public" && visibility != "private" {
			return patch, false
		}
		showEmail := r.FormValue("show_email") == "on"
		if value := r.FormValue("show_email"); value != "" && value != "on" {
			return patch, false
		}
		patch.Visibility, patch.ShowEmail = &visibility, &showEmail
		return patch, true
	}
	theme, fontSize := r.FormValue("theme"), r.FormValue("font_size")
	dateFormat, timeFormat := r.FormValue("date_format"), r.FormValue("time_format")
	reduceMotion := r.FormValue("reduce_motion") == "on"
	if theme == "" || fontSize == "" || dateFormat == "" || timeFormat == "" {
		return patch, false
	}
	if value := r.FormValue("reduce_motion"); value != "" && value != "on" {
		return patch, false
	}
	patch.Theme, patch.FontSize, patch.DateFormat, patch.TimeFormat, patch.ReduceMotion = &theme, &fontSize, &dateFormat, &timeFormat, &reduceMotion
	return patch, true
}

func (s *Server) renderSettingsCategory(w http.ResponseWriter, r *http.Request, user *users.User, settings users.UserSettings, category, message string) {
	titleKey := "user_settings_pages.privacy_title"
	if category == "appearance" {
		titleKey = "user_settings_pages.appearance_title"
	}
	data := categorySettingsPageData{
		PageData: PageData{Active: "settings", User: &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}},
		Settings: settings, Error: message, Saved: r.URL.Query().Get("saved") == "1",
	}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, titleKey)
	data.NoIndex = true
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	page := "page/privacy_settings.tmpl"
	if category == "appearance" {
		page = "page/appearance_settings.tmpl"
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", page, data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "errors.settings_unavailable"), err)
	}
}
