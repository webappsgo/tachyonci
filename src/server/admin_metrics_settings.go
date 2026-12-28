package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

type metricsSettingsResponse struct {
	Enabled bool `json:"enabled"`
	Root    struct {
		Enabled bool `json:"enabled"`
	} `json:"root"`
	IncludeSystem  bool `json:"include_system"`
	IncludeRuntime bool `json:"include_runtime"`
	Auth           struct {
		AllowUnauthenticated bool              `json:"allow_unauthenticated"`
		Tokens               map[string]string `json:"tokens"`
	} `json:"auth"`
	PrometheusURL string `json:"prometheus_url"`
}

type metricsSettingsPatch struct {
	Enabled        *bool           `json:"enabled"`
	Root           json.RawMessage `json:"root"`
	IncludeSystem  *bool           `json:"include_system"`
	IncludeRuntime *bool           `json:"include_runtime"`
	Auth           json.RawMessage `json:"auth"`
}

type metricsRootPatch struct {
	Enabled *bool `json:"enabled"`
}

type metricsAuthPatch struct {
	AllowUnauthenticated *bool           `json:"allow_unauthenticated"`
	Tokens               json.RawMessage `json:"tokens"`
}

func (s *Server) handleAdminMetricsSettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if admin.FromContext(r.Context()) == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		apiresponse.Success(w, s.metricsSettingsValue(r))
	case http.MethodPatch:
		patch, err := decodeMetricsSettingsPatch(w, r)
		if err != nil {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "errors.metrics_settings_invalid")
			return
		}
		settings := s.currentMetricsConfig()
		applyMetricsSettingsPatch(&settings, patch)
		tokens := cloneMetricsTokens(settings.Tokens)
		if err := applyMetricsTokenPatch(patch.Auth, tokens); err != nil {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "errors.metrics_settings_invalid")
			return
		}
		if err := s.saveMetricsSettings(settings, tokens); err != nil {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "errors.settings_unavailable")
			return
		}
		s.auditMetricsSettings(r, []string{"enabled", "root.enabled", "include_system", "include_runtime", "auth.allow_unauthenticated", "auth.tokens.prometheus", "auth.tokens.grafana", "auth.tokens.loki"})
		apiresponse.Success(w, s.metricsSettingsValue(r))
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
	}
}

func decodeMetricsSettingsPatch(w http.ResponseWriter, r *http.Request) (metricsSettingsPatch, error) {
	var patch metricsSettingsPatch
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&patch); err != nil {
		return patch, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return patch, errors.New("multiple JSON values")
	}
	if len(bytes.TrimSpace(patch.Root)) != 0 {
		if bytes.Equal(bytes.TrimSpace(patch.Root), []byte("null")) {
			return patch, errors.New("root cannot be null")
		}
		var root metricsRootPatch
		if err := decodeMetricsObject(patch.Root, &root); err != nil {
			return patch, err
		}
	}
	if len(bytes.TrimSpace(patch.Auth)) != 0 {
		if bytes.Equal(bytes.TrimSpace(patch.Auth), []byte("null")) {
			return patch, errors.New("auth cannot be null")
		}
		var auth metricsAuthPatch
		if err := decodeMetricsObject(patch.Auth, &auth); err != nil {
			return patch, err
		}
		if len(bytes.TrimSpace(auth.Tokens)) != 0 {
			if bytes.Equal(bytes.TrimSpace(auth.Tokens), []byte("null")) {
				return patch, errors.New("tokens cannot be null")
			}
			var tokens map[string]json.RawMessage
			if err := json.Unmarshal(auth.Tokens, &tokens); err != nil || tokens == nil {
				return patch, errors.New("tokens must be an object")
			}
			for service, raw := range tokens {
				if service != "prometheus" && service != "grafana" && service != "loki" {
					return patch, errors.New("unknown metrics service token")
				}
				if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
					return patch, errors.New("service tokens cannot be null")
				}
				var token string
				if err := json.Unmarshal(raw, &token); err != nil {
					return patch, errors.New("service tokens must be strings")
				}
				if token = strings.TrimSpace(token); token != "" && !validMetricsToken(token) {
					return patch, errors.New("service token format is invalid")
				}
			}
		}
	}
	return patch, nil
}

func decodeMetricsObject(raw json.RawMessage, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("object contains trailing data")
	}
	return nil
}

func applyMetricsSettingsPatch(settings *config.MetricsConfig, patch metricsSettingsPatch) {
	if patch.Enabled != nil {
		settings.Enabled = *patch.Enabled
	}
	if patch.IncludeSystem != nil {
		settings.IncludeSystem = *patch.IncludeSystem
	}
	if patch.IncludeRuntime != nil {
		settings.IncludeRuntime = *patch.IncludeRuntime
	}
	if len(bytes.TrimSpace(patch.Root)) != 0 {
		var root metricsRootPatch
		_ = json.Unmarshal(patch.Root, &root)
		if root.Enabled != nil {
			settings.RootEnabled = *root.Enabled
		}
	}
	if len(bytes.TrimSpace(patch.Auth)) != 0 {
		var auth metricsAuthPatch
		_ = json.Unmarshal(patch.Auth, &auth)
		if auth.AllowUnauthenticated != nil {
			settings.AllowUnauthenticated = *auth.AllowUnauthenticated
		}
	}
}

func applyMetricsTokenPatch(raw json.RawMessage, tokens map[string]string) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var auth metricsAuthPatch
	if err := json.Unmarshal(raw, &auth); err != nil {
		return err
	}
	if len(bytes.TrimSpace(auth.Tokens)) == 0 {
		return nil
	}
	var requested map[string]string
	if err := json.Unmarshal(auth.Tokens, &requested); err != nil {
		return err
	}
	for service, token := range requested {
		token = strings.TrimSpace(token)
		if token != "" && !validMetricsToken(token) {
			return errors.New("metrics token format is invalid")
		}
		tokens[service] = token
	}
	return nil
}

func validMetricsToken(token string) bool {
	if len(token) != 36 || !strings.HasPrefix(token, "mtr_") {
		return false
	}
	for _, character := range token[4:] {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", character) {
			return false
		}
	}
	return true
}

func cloneMetricsTokens(source map[string]string) map[string]string {
	clone := make(map[string]string, 3)
	for _, service := range []string{"prometheus", "grafana", "loki"} {
		clone[service] = source[service]
	}
	return clone
}

func (s *Server) auditMetricsSettings(r *http.Request, fields []string) {
	account := admin.FromContext(r.Context())
	if s.auditService == nil || account == nil || len(fields) == 0 {
		return
	}
	_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "config.updated", "server_metrics", 0, "fields="+strings.Join(fields, ","), true, nil)
}

func (s *Server) currentMetricsConfig() config.MetricsConfig {
	s.metricsConfigMu.RLock()
	defer s.metricsConfigMu.RUnlock()
	return s.config.Server.Metrics
}

func (s *Server) saveMetricsSettings(settings config.MetricsConfig, tokens map[string]string) error {
	settings.Tokens = tokens
	if err := config.SetMetricsAdminSettings(config.MetricsAdminSettings{
		Enabled: settings.Enabled, RootEnabled: settings.RootEnabled, IncludeSystem: settings.IncludeSystem,
		IncludeRuntime: settings.IncludeRuntime, AllowUnauthenticated: settings.AllowUnauthenticated,
	}); err != nil {
		return err
	}
	savedTokens, err := config.SaveMetricsTokens(tokens, s.config.EncryptionKey)
	if err != nil {
		return err
	}
	settings.Tokens = savedTokens
	s.metricsConfigMu.Lock()
	s.config.Server.Metrics = settings
	s.metricsConfigMu.Unlock()
	return nil
}

func (s *Server) metricsSettingsValue(r *http.Request) metricsSettingsResponse {
	settings := s.currentMetricsConfig()
	response := metricsSettingsResponse{
		Enabled: settings.Enabled, IncludeSystem: settings.IncludeSystem, IncludeRuntime: settings.IncludeRuntime,
	}
	response.Root.Enabled = settings.RootEnabled
	response.Auth.AllowUnauthenticated = settings.AllowUnauthenticated
	response.Auth.Tokens = map[string]string{"prometheus": "xxxxx", "grafana": "xxxxx", "loki": "xxxxx"}
	path := "/server/metrics/prometheus"
	if settings.RootEnabled {
		path = "/metrics/prometheus"
	}
	response.PrometheusURL = s.BuildURL(r, path)
	return response
}

func (s *Server) handleAdminMetricsSettingsPagePost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.T(requestPageLanguage(r), "admin_metrics_errors.invalid_form_submission"), http.StatusBadRequest)
		return
	}
	if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		http.Error(w, i18n.T(requestPageLanguage(r), "admin_metrics_errors.invalid_form_submission"), http.StatusForbidden)
		return
	}
	allowed := map[string]bool{
		"csrf_token": true, "enabled": true, "root_enabled": true,
		"include_system": true, "include_runtime": true, "allow_unauthenticated": true,
		"prometheus_token": true, "grafana_token": true, "loki_token": true,
	}
	for key, values := range r.PostForm {
		if !allowed[key] || len(values) != 1 {
			http.Error(w, i18n.T(requestPageLanguage(r), "admin_metrics_errors.invalid_settings"), http.StatusBadRequest)
			return
		}
	}
	for _, key := range []string{"enabled", "root_enabled", "include_system", "include_runtime", "allow_unauthenticated"} {
		if value := r.FormValue(key); value != "" && value != "on" {
			http.Error(w, i18n.T(requestPageLanguage(r), "admin_metrics_errors.invalid_setting"), http.StatusBadRequest)
			return
		}
	}
	settings := s.currentMetricsConfig()
	settings.Enabled = r.FormValue("enabled") == "on"
	settings.RootEnabled = r.FormValue("root_enabled") == "on"
	settings.IncludeSystem = r.FormValue("include_system") == "on"
	settings.IncludeRuntime = r.FormValue("include_runtime") == "on"
	settings.AllowUnauthenticated = r.FormValue("allow_unauthenticated") == "on"
	tokens := cloneMetricsTokens(settings.Tokens)
	tokens["prometheus"] = r.FormValue("prometheus_token")
	tokens["grafana"] = r.FormValue("grafana_token")
	tokens["loki"] = r.FormValue("loki_token")
	for service, token := range tokens {
		if token != "" && !validMetricsToken(strings.TrimSpace(token)) {
			http.Error(w, i18n.T(requestPageLanguage(r), "admin_metrics_errors.invalid_token"), http.StatusBadRequest)
			return
		}
		if token != "" {
			tokens[service] = strings.TrimSpace(token)
		}
	}
	if err := s.saveMetricsSettings(settings, tokens); err != nil {
		http.Error(w, i18n.T(requestPageLanguage(r), "admin_metrics_errors.save_failed"), http.StatusInternalServerError)
		return
	}
	s.auditMetricsSettings(r, []string{"enabled", "root.enabled", "include_system", "include_runtime", "auth.allow_unauthenticated", "auth.tokens.prometheus", "auth.tokens.grafana", "auth.tokens.loki"})
	http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/metrics?saved=1", http.StatusSeeOther)
}

func (s *Server) adminMetricsPageSettings(r *http.Request) metricsSettingsResponse {
	return s.metricsSettingsValue(r)
}

var _ = io.EOF
