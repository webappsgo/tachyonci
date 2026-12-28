package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

type adminServerSettings struct {
	Port      string `json:"port"`
	Mode      string `json:"mode"`
	FQDN      string `json:"fqdn"`
	Address   string `json:"address"`
	Daemonize bool   `json:"daemonize"`
	PID       bool   `json:"pid"`
}

type adminServerSettingsPageData struct {
	PageData
	Config          SettingsView
	Settings        adminServerSettings
	Saved           bool
	RestartRequired bool
	Error           string
}

type adminServerSettingsPatch struct {
	Port      *string `json:"port"`
	Mode      *string `json:"mode"`
	FQDN      *string `json:"fqdn"`
	Address   *string `json:"address"`
	Daemonize *bool   `json:"daemonize"`
	PID       *bool   `json:"pid"`
}

func (s *Server) currentAdminServerSettings() (adminServerSettings, error) {
	settings, err := config.ReadAdminServerSettings(s.config.Server)
	return adminServerSettings{Port: settings.Port, Mode: settings.Mode, FQDN: settings.FQDN,
		Address: settings.Address, Daemonize: settings.Daemonize, PID: settings.PID}, err
}

func (s *Server) handleAdminServerSettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if admin.FromContext(r.Context()) == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		settings, err := s.currentAdminServerSettings()
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.settings_unavailable")
			return
		}
		apiresponse.Success(w, map[string]any{"settings": map[string]any{"server": settings}})
	case http.MethodPatch:
		patch, err := decodeAdminServerSettingsPatch(w, r)
		if err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "VALIDATION_FAILED", "invalid server settings")
			return
		}
		previous, err := s.currentAdminServerSettings()
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.settings_unavailable")
			return
		}
		settings := previous
		values := make(map[string]any, 6)
		if patch.Port != nil {
			settings.Port = strings.TrimSpace(*patch.Port)
			values["server.port"] = settings.Port
		}
		if patch.Mode != nil {
			settings.Mode = strings.TrimSpace(*patch.Mode)
			values["server.mode"] = settings.Mode
		}
		if patch.FQDN != nil {
			settings.FQDN = strings.TrimSpace(*patch.FQDN)
			values["server.fqdn"] = settings.FQDN
		}
		if patch.Address != nil {
			settings.Address = strings.TrimSpace(*patch.Address)
			values["server.address"] = settings.Address
		}
		if patch.Daemonize != nil {
			settings.Daemonize = *patch.Daemonize
			values["server.daemonize"] = settings.Daemonize
		}
		if patch.PID != nil {
			settings.PID = *patch.PID
			values["server.pid"] = settings.PID
		}
		if err := config.SaveAdminServerSettings(values); err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "server settings contain an invalid value")
			return
		}
		restartRequired := previous.Port != settings.Port || previous.Address != settings.Address || previous.Mode != settings.Mode || previous.Daemonize != settings.Daemonize || previous.PID != settings.PID
		if patch.FQDN != nil {
			s.config.Server.Domain = settings.FQDN
		}
		if account := admin.FromContext(r.Context()); account != nil && s.auditService != nil {
			_ = s.auditService.Log(r.Context(), &audit.AuditEvent{UserID: int64(account.ID), Username: account.Username, ActorType: "admin", ActorID: account.Username, Action: "admin.server_settings_updated", Category: "admin", Severity: "warning", Resource: "server.settings", Success: true})
		}
		apiresponse.Success(w, map[string]any{"settings": map[string]any{"server": settings}, "restart_required": restartRequired})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
	}
}

func decodeAdminServerSettingsPatch(w http.ResponseWriter, r *http.Request) (adminServerSettingsPatch, error) {
	var body struct {
		Server *adminServerSettingsPatch `json:"server"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		return adminServerSettingsPatch{}, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return adminServerSettingsPatch{}, fmt.Errorf("multiple JSON values")
	}
	if body.Server == nil || body.Server.Port == nil && body.Server.Mode == nil && body.Server.FQDN == nil && body.Server.Address == nil && body.Server.Daemonize == nil && body.Server.PID == nil {
		return adminServerSettingsPatch{}, fmt.Errorf("server settings are required")
	}
	return *body.Server, nil
}

func (s *Server) handleAdminSettings(w http.ResponseWriter, r *http.Request) {
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	lang := requestPageLanguage(r)
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid settings form", http.StatusBadRequest)
			return
		}
		if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		values := map[string]any{
			"server.port":      strings.TrimSpace(r.FormValue("server.port")),
			"server.mode":      strings.TrimSpace(r.FormValue("server.mode")),
			"server.fqdn":      strings.TrimSpace(r.FormValue("server.fqdn")),
			"server.address":   strings.TrimSpace(r.FormValue("server.address")),
			"server.daemonize": formCheckboxEnabled(r, "server.daemonize"),
			"server.pid":       formCheckboxEnabled(r, "server.pid"),
		}
		if err := config.SaveAdminServerSettings(values); err != nil {
			http.Error(w, i18n.T(lang, "admin_settings_page.invalid"), http.StatusUnprocessableEntity)
			return
		}
		if fqdn, ok := values["server.fqdn"].(string); ok {
			s.config.Server.Domain = fqdn
		}
		restartRequired := true
		settings, err := s.currentAdminServerSettings()
		if err != nil {
			http.Error(w, i18n.T(lang, "errors.settings_unavailable"), http.StatusInternalServerError)
			return
		}
		if settings.Port == values["server.port"] && settings.Mode == values["server.mode"] && settings.Address == values["server.address"] && settings.Daemonize == values["server.daemonize"] && settings.PID == values["server.pid"] {
			restartRequired = false
		}
		restartValue := "0"
		if restartRequired {
			restartValue = "1"
		}
		http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/settings?saved=1&restart_required="+restartValue, http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	settings, err := s.currentAdminServerSettings()
	if err != nil {
		slog.Error("could not read server settings for admin page", "error", err)
		http.Error(w, i18n.T(lang, "errors.settings_unavailable"), http.StatusInternalServerError)
		return
	}
	data := adminServerSettingsPageData{
		PageData: PageData{Title: "Settings", Active: "settings", User: account},
		Config:   sanitizeConfigForDisplay(s.config), Settings: settings,
		Saved: r.URL.Query().Get("saved") == "1", RestartRequired: r.URL.Query().Get("restart_required") == "1",
	}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "admin_settings_page.title")
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/settings.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "errors.settings_unavailable"), err)
	}
}
