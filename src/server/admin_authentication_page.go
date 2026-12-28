package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
)

type authenticationPageData struct {
	PageData
	Settings authenticationSettingsView
	Error    string
	Notice   string
}

func (s *Server) handleAdminAuthenticationSettingsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	adminAccount := &admin.Account{ID: int(account.ID), Username: account.Username}
	data := authenticationPageData{
		PageData: PageData{Title: "Authentication", Active: "auth", User: account},
		Settings: s.authenticationSettingsView(),
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			data.Error = "The submitted settings could not be read."
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = "The form expired. Reload the page and try again."
		} else {
			patch, err := authenticationPatchFromForm(r)
			if err != nil {
				data.Error = err.Error()
			} else if patch.Security.MFA.Enabled != nil && *patch.Security.MFA.Enabled {
				if err := s.requireOwnAllowedMFAFactor(r, adminAccount, patch); err != nil {
					if err == errOwnMFARequired {
						data.Error = "Enroll an allowed second factor before requiring MFA."
					} else {
						data.Error = "Administrator factor status is unavailable."
					}
				}
			}
			if data.Error == "" {
				if _, err := s.applyAuthenticationSettings(r, patch, adminAccount); err != nil {
					data.Error = "Authentication settings contain an invalid value."
				} else {
					http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/security/auth?saved=1", http.StatusSeeOther)
					return
				}
			}
		}
		data.Settings = s.authenticationSettingsView()
	} else if r.URL.Query().Get("saved") == "1" {
		data.Notice = "Authentication settings were saved."
	}
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	s.populatePageData(&data.PageData, r)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/authentication.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Authentication page could not be rendered", err)
	}
}

func authenticationPatchFromForm(r *http.Request) (authenticationSettingsPatch, error) {
	parseInt := func(name string) (*int, error) {
		value, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name)))
		if err != nil {
			return nil, fmt.Errorf("%s must be a whole number", name)
		}
		return &value, nil
	}
	minLength, err := parseInt("security.password.min_length")
	if err != nil {
		return authenticationSettingsPatch{}, err
	}
	maxAgeDays, err := parseInt("security.password.max_age_days")
	if err != nil {
		return authenticationSettingsPatch{}, err
	}
	historyCount, err := parseInt("security.password.history_count")
	if err != nil {
		return authenticationSettingsPatch{}, err
	}
	adminIdle := strings.TrimSpace(r.FormValue("session.admin.idle_timeout"))
	userIdle := strings.TrimSpace(r.FormValue("session.user.idle_timeout"))
	methods := append([]string(nil), r.Form["security.mfa.methods"]...)
	return authenticationSettingsPatch{
		Session: &authenticationSessionPatch{
			Admin:            &authenticationSessionRolePatch{IdleTimeout: &adminIdle},
			User:             &authenticationSessionRolePatch{IdleTimeout: &userIdle},
			ExtendOnActivity: stringBoolPointer(r.FormValue("session.extend_on_activity")),
		},
		Security: &authenticationSecurityPatch{
			Password: &authenticationPasswordPatch{
				MinLength: minLength, RequireUppercase: stringBoolPointer(r.FormValue("security.password.require_uppercase")),
				RequireLowercase: stringBoolPointer(r.FormValue("security.password.require_lowercase")),
				RequireNumber:    stringBoolPointer(r.FormValue("security.password.require_number")),
				RequireSpecial:   stringBoolPointer(r.FormValue("security.password.require_special")),
				MaxAgeDays:       maxAgeDays, HistoryCount: historyCount,
			},
			MFA: &authenticationMFAPatch{Enabled: stringBoolPointer(r.FormValue("security.mfa.enabled")), Methods: methods},
		},
	}, nil
}

func stringBoolPointer(value string) *bool {
	parsed := value == "1" || strings.EqualFold(value, "true") || strings.EqualFold(value, "on")
	return &parsed
}
