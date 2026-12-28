package server

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

type adminLogSettingsPageData struct {
	PageData
	Settings config.LoggingConfig
	Notice   string
	Error    string
	Sample   string
}

func (s *Server) handleAdminLogsSettingsPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	lang := requestPageLanguage(r)
	data := adminLogSettingsPageData{
		PageData: PageData{Title: i18n.T(lang, "admin_log_settings_page.title"), Active: "logs", User: account},
		Settings: s.currentLoggingConfig(),
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = i18n.T(lang, "admin_log_settings_page.form_error")
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = i18n.T(lang, "admin_log_settings_page.csrf_error")
		} else {
			if r.FormValue("action") == "test_format" {
				request := logFormatTestRequest{Kind: r.FormValue("sample_kind"), Type: r.FormValue("sample_type"), Custom: r.FormValue("access_custom")}
				if validLogFormat(request.Kind, request.Type) && (request.Type != "custom" || validCustomLogFormat(request.Custom)) {
					data.Sample = strings.TrimSuffix(renderLogFormatSample(request, time.Now().UTC()), "\n")
				} else {
					data.Error = i18n.T(lang, "admin_log_settings_page.validation_error")
				}
			} else if r.FormValue("action") != "save" {
				data.Error = i18n.T(lang, "admin_log_settings_page.validation_error")
			} else if patch, err := loggingPageFormPatch(r); err != nil {
				data.Error = i18n.T(lang, "admin_log_settings_page.validation_error")
			} else {
				next := data.Settings
				changed := make([]string, 0, 24)
				if err := applyLogPatch(&next, patch, &changed); err != nil {
					data.Error = i18n.T(lang, "admin_log_settings_page.validation_error")
				} else if err := config.SaveLogSettings(next, changed); err != nil {
					data.Error = i18n.T(lang, "admin_log_settings_page.validation_error")
				} else {
					s.loggingConfig.Store(&next)
					if s.requestLogger != nil {
						s.requestLogger.updateLoggingConfig(next)
					}
					sort.Strings(changed)
					if s.auditService != nil {
						_ = s.auditService.Log(r.Context(), &audit.AuditEvent{
							Timestamp: time.Now().UTC(), UserID: account.ID, Username: account.Username,
							ActorType: "admin", ActorID: account.Username, Action: "config.updated",
							Category: "configuration", Severity: "info", Resource: "log",
							Details: "changed_keys=" + strings.Join(changed, ","), IPAddress: loginClientAddress(r),
							UserAgent: r.UserAgent(), Success: true,
						})
					}
					http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/logs/settings?saved=1", http.StatusSeeOther)
					return
				}
				data.Settings = next
			}
		}
	}
	if r.URL.Query().Get("saved") == "1" {
		data.Notice = i18n.T(lang, "admin_log_settings_page.saved")
	}
	data.Lang = lang
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	data.NoIndex = true
	s.populatePageData(&data.PageData, r)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/log_settings.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Log settings page could not be rendered", err)
	}
}

func loggingPageFormPatch(r *http.Request) (map[string]json.RawMessage, error) {
	form := map[string]any{
		"access":   map[string]any{"type": r.FormValue("access_type"), "custom": r.FormValue("access_custom")},
		"custom":   r.FormValue("default_custom"),
		"server":   map[string]any{"type": r.FormValue("server_type")},
		"error":    map[string]any{"type": r.FormValue("error_type")},
		"audit":    map[string]any{"type": r.FormValue("audit_type")},
		"security": map[string]any{"type": r.FormValue("security_type")},
		"debug":    map[string]any{"type": r.FormValue("debug_type")},
		"compress": formBoolean(r, "compress"),
		"syslog": map[string]any{
			"enabled": formBoolean(r, "syslog_enabled"), "forward_debug": formBoolean(r, "syslog_forward_debug"),
			"address": r.FormValue("syslog_address"), "transport": r.FormValue("syslog_transport"),
			"app_name": r.FormValue("syslog_app_name"), "facility": r.FormValue("syslog_facility"),
			"tls_verify_peer": formBoolean(r, "syslog_tls_verify_peer"), "tls_ca_file": r.FormValue("syslog_tls_ca_file"),
			"tls_client_cert_file": r.FormValue("syslog_tls_client_cert_file"), "tls_client_key_file": r.FormValue("syslog_tls_client_key_file"),
		},
	}
	encoded, err := json.Marshal(map[string]any{"log": form})
	if err != nil {
		return nil, err
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &body); err != nil {
		return nil, err
	}
	var patch map[string]json.RawMessage
	if err := json.Unmarshal(body["log"], &patch); err != nil {
		return nil, err
	}
	return patch, nil
}

func formBoolean(r *http.Request, key string) bool {
	for _, value := range r.Form[key] {
		if value == "1" || value == "true" || value == "on" {
			return true
		}
	}
	return false
}
