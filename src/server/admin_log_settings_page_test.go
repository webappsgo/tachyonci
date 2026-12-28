package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestAdminLogSettingsAPIReadsUpdatesAndValidatesWithoutLeakingTLSPaths(t *testing.T) {
	configDir := serverTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: production\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	initial := config.LoggingConfig{
		Access: config.LogKindConfig{Format: "apache", Custom: "{method} {path}"},
		Server: config.LogKindConfig{Format: "text"}, Error: config.LogKindConfig{Format: "text"},
		Audit: config.LogKindConfig{Format: "json"}, Security: config.LogKindConfig{Format: "fail2ban"},
		Debug:  config.LogKindConfig{Format: "text"},
		Syslog: config.SyslogConfig{Address: "logs.example.test:514", Transport: "udp", TLSCAFile: "ca.pem"},
	}
	srv := &Server{config: &config.Config{Server: config.ServerSettings{APIVersion: "v1", AdminPath: "administration", Logs: initial}}}
	request := func(method, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/server/administration/logs/settings", strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		srv.handleAdminLogsAPI(response, req)
		return response
	}

	read := request(http.MethodGet, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"tls_ca_file":"ca.pem"`) || strings.Contains(read.Body.String(), configDir) || !strings.Contains(read.Body.String(), `"allowed_types"`) {
		t.Fatalf("GET log settings = %d %s", read.Code, read.Body.String())
	}
	for _, body := range []string{
		`{"log":{"unknown":{"type":"json"}}}`,
		`{"log":{"access":{"type":"not-a-format"}}}`,
		`{"log":{"syslog":{"enabled":true,"address":"logs.example.test:notaport"}}}`,
	} {
		invalid := request(http.MethodPatch, body)
		if invalid.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid log settings %s = %d %s", body, invalid.Code, invalid.Body.String())
		}
		if srv.currentLoggingConfig().Access.Format != "apache" || srv.currentLoggingConfig().Syslog.Enabled {
			t.Fatalf("invalid log settings changed effective config: %+v", srv.currentLoggingConfig())
		}
	}
	updated := request(http.MethodPatch, `{"log":{"access":{"type":"json"},"syslog":{"enabled":true,"address":"logs.example.test:514"}}}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"type":"json"`) || !strings.Contains(updated.Body.String(), `"address":"logs.example.test:514"`) {
		t.Fatalf("PATCH log settings = %d %s", updated.Code, updated.Body.String())
	}
	if settings := srv.currentLoggingConfig(); settings.Access.Format != "json" || !settings.Syslog.Enabled || settings.Syslog.Address != "logs.example.test:514" {
		t.Fatalf("updated logging settings = %+v", settings)
	}
	persisted, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil || !strings.Contains(string(persisted), "type: json") || !strings.Contains(string(persisted), "logs.example.test:514") {
		t.Fatalf("persisted log settings = %s, err=%v", persisted, err)
	}
}

func TestLoggingPageFormPatchMapsCompleteSettings(t *testing.T) {
	request := httptest.NewRequest("POST", "/server/administration/logs/settings", strings.NewReader(""))
	request.Form = map[string][]string{
		"access_type": {"custom"}, "access_custom": {"{method} {path} {status}"}, "default_custom": {"{time}"},
		"server_type": {"json"}, "error_type": {"text"}, "audit_type": {"json"}, "security_type": {"cef"}, "debug_type": {"json"},
		"compress": {"false", "true"}, "syslog_enabled": {"true"}, "syslog_forward_debug": {"false"},
		"syslog_address": {"logs.example.com"}, "syslog_transport": {"tls"}, "syslog_app_name": {"tachyonci"},
		"syslog_facility": {"local0"}, "syslog_tls_verify_peer": {"true"}, "syslog_tls_ca_file": {"collector-ca.pem"},
		"syslog_tls_client_cert_file": {"client.pem"}, "syslog_tls_client_key_file": {"client-key.pem"},
	}
	patch, err := loggingPageFormPatch(request)
	if err != nil {
		t.Fatalf("loggingPageFormPatch() error = %v", err)
	}
	settings := config.LoggingConfig{}
	changed := []string{}
	if err := applyLogPatch(&settings, patch, &changed); err != nil {
		t.Fatalf("applyLogPatch() error = %v", err)
	}
	if settings.Access.Format != "custom" || settings.Access.Custom != "{method} {path} {status}" || settings.Defaults.Custom != "{time}" || !settings.Compress {
		t.Fatalf("local log settings were not mapped: %+v", settings)
	}
	if !settings.Syslog.Enabled || settings.Syslog.ForwardDebug || settings.Syslog.Address != "logs.example.com" || settings.Syslog.Transport != "tls" || !settings.Syslog.TLSVerifyPeer {
		t.Fatalf("syslog settings were not mapped: %+v", settings.Syslog)
	}
	if len(changed) != 19 {
		t.Fatalf("changed settings count = %d, want 19: %v", len(changed), changed)
	}
	if _, err := json.Marshal(patch); err != nil {
		t.Fatalf("form patch is not valid JSON: %v", err)
	}
}

func TestAdminLogSettingsPageRequiresCSRFAndPreviewsWithoutSaving(t *testing.T) {
	server := newRouterIntegrationServer(t)
	account := &UserContext{ID: 1, Username: "operator", IsAdmin: true}
	invalid := httptest.NewRequest(http.MethodPost, "/server/administration/logs/settings", strings.NewReader("action=test_format&sample_kind=security&sample_type=fail2ban"))
	invalid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidResponse := httptest.NewRecorder()
	server.handleAdminLogsSettingsPage(invalidResponse, invalid, account)
	if invalidResponse.Code != http.StatusOK || !strings.Contains(invalidResponse.Body.String(), "expired") {
		t.Fatalf("invalid CSRF response = %d: %s", invalidResponse.Code, invalidResponse.Body.String())
	}

	csrfRequest := httptest.NewRequest(http.MethodGet, "/server/administration/logs/settings", nil)
	token := server.GetCSRFToken(csrfRequest)
	form := url.Values{"csrf_token": {token}, "action": {"test_format"}, "sample_kind": {"security"}, "sample_type": {"fail2ban"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/logs/settings", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	response := httptest.NewRecorder()
	server.handleAdminLogsSettingsPage(response, request, account)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Failed login attempt from 192.0.2.1") {
		t.Fatalf("format preview response = %d: %s", response.Code, response.Body.String())
	}
}

func TestAdminLogSettingsPageSavesSettingsAndRejectsInvalidForms(t *testing.T) {
	server := newRouterIntegrationServer(t)
	account := &UserContext{ID: 1, Username: "operator", IsAdmin: true}
	getToken := func() string {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/server/administration/logs/settings", nil)
		return server.GetCSRFToken(request)
	}
	post := func(values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/server/administration/logs/settings", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		token := getToken()
		values.Set("csrf_token", token)
		request.Body = io.NopCloser(strings.NewReader(values.Encode()))
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
		response := httptest.NewRecorder()
		server.handleAdminLogsSettingsPage(response, request, account)
		return response
	}

	page := httptest.NewRecorder()
	server.handleAdminLogsSettingsPage(page, httptest.NewRequest(http.MethodGet, "/server/administration/logs/settings?saved=1", nil), account)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Log settings saved and applied.") {
		t.Fatalf("saved logging settings page = %d %s", page.Code, page.Body.String())
	}
	for _, values := range []url.Values{
		{"action": {"invalid"}},
		{"action": {"test_format"}, "sample_kind": {"access"}, "sample_type": {"custom"}, "access_custom": {"{unsupported}"}},
		{"action": {"save"}, "access_type": {"unsupported"}},
	} {
		response := post(values)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "invalid") {
			t.Errorf("invalid logging form %v = %d %s", values, response.Code, response.Body.String())
		}
	}

	values := url.Values{
		"action": {"save"}, "access_type": {"json"}, "server_type": {"text"},
		"error_type": {"text"}, "audit_type": {"json"}, "security_type": {"fail2ban"}, "debug_type": {"text"},
		"syslog_transport": {"udp"}, "syslog_facility": {"local0"},
	}
	saved := post(values)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != "/server/administration/logs/settings?saved=1" {
		t.Fatalf("save logging settings = %d location=%q body=%s", saved.Code, saved.Header().Get("Location"), saved.Body.String())
	}
	if current := server.currentLoggingConfig(); current.Access.Format != "json" || current.Security.Format != "fail2ban" {
		t.Fatalf("saved logging settings not applied: %+v", current)
	}
}

func TestLogSettingsPageTemplateContainsCSRFAndReadOnlyFormatPreview(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	data := adminLogSettingsPageData{
		PageData: PageData{AdminPath: "administration", Lang: "en", Dir: "ltr", Theme: "dark", CSRFToken: "csrf-value"},
		Settings: config.LoggingConfig{Access: config.LogKindConfig{Format: "apache", Custom: "{method} {path}"}, Server: config.LogKindConfig{Format: "text"}, Error: config.LogKindConfig{Format: "text"}, Audit: config.LogKindConfig{Format: "json"}, Security: config.LogKindConfig{Format: "fail2ban"}, Debug: config.LogKindConfig{Format: "text"}, Syslog: config.SyslogConfig{Transport: "udp", TLSVerifyPeer: true}},
		Sample:   "sample only",
	}
	if err := renderer.Render(response, "layout/admin.tmpl", "admin/log_settings.tmpl", data); err != nil {
		t.Fatalf("render log settings page: %v", err)
	}
	body := response.Body.String()
	for _, want := range []string{`name="csrf_token" value="csrf-value"`, `name="action" value="save"`, `name="action" value="test_format"`, `name="syslog_address"`, `sample only`} {
		if !strings.Contains(body, want) {
			t.Errorf("log settings page is missing %q", want)
		}
	}
}
