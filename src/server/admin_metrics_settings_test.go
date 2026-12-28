package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

func TestDecodeMetricsSettingsPatchRejectsUnknownAndInvalidTokens(t *testing.T) {
	for _, body := range []string{
		`{"unknown":true}`,
		`{"root":{"unknown":true}}`,
		`{"auth":{"tokens":{"other":"mtr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}`,
		`{"auth":{"tokens":{"prometheus":"invalid"}}}`,
		`{"auth":{"tokens":{"loki":null}}}`,
	} {
		t.Run(body, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(body))
			if _, err := decodeMetricsSettingsPatch(httptest.NewRecorder(), req); err == nil {
				t.Fatal("invalid metrics settings were accepted")
			}
		})
	}
}

func TestAdminMetricsSettingsErrorUsesRequestedLocale(t *testing.T) {
	srv := &Server{csrfManager: NewCSRFManager()}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/metrics?lang=fr", strings.NewReader(""))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	srv.handleAdminMetricsSettingsPagePost(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("metrics settings POST status = %d, want %d", response.Code, http.StatusForbidden)
	}
	if !strings.Contains(response.Body.String(), "L’envoi du formulaire est invalide.") {
		t.Fatalf("metrics settings error is not localized: %s", response.Body.String())
	}
}

func TestAdminMetricsPageUsesRequestedLanguage(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/metrics?lang=fr", nil)
	request.Header.Set("Accept", "text/html")
	request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "operator", Role: "admin"}))
	response := httptest.NewRecorder()
	srv.handleAdminMetrics(response, request)
	for _, expected := range []string{`<html lang="fr"`, "Métriques", "Paramètres des métriques", "Inclure les métriques système", "Durée moyenne des requêtes"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("French metrics page missing %q (status %d): %s", expected, response.Code, response.Body.String())
		}
	}
}

func TestAdminMetricsSettingsPagePostPersistsAndEncryptsTokens(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	srv := &Server{
		config: &config.Config{
			EncryptionKey: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
			Server:        config.ServerSettings{AdminPath: "administration", Metrics: config.MetricsConfig{Enabled: true}},
		},
		csrfManager: NewCSRFManager(),
	}
	const session = "metrics-settings-session"
	csrf, err := srv.csrfManager.GenerateToken("admin:" + session)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {csrf}, "enabled": {"on"},
		"root_enabled": {"on"}, "include_system": {"on"}, "include_runtime": {"on"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/metrics", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	recorder := httptest.NewRecorder()
	srv.handleAdminMetricsSettingsPagePost(recorder, request)
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("POST status = %d: %s", recorder.Code, recorder.Body.String())
	}
	if !srv.currentMetricsConfig().Enabled || !srv.currentMetricsConfig().RootEnabled {
		t.Fatal("metrics settings were not applied to the running server")
	}
	secrets, err := os.ReadFile(filepath.Join(paths.ConfigDir(), "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secrets), "mtr_") || !strings.Contains(string(secrets), "enc:v1:") {
		t.Fatalf("metrics tokens were not stored encrypted: %s", secrets)
	}
	tokens, err := config.LoadOrCreateMetricsTokens(srv.config.EncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	for service, token := range tokens {
		if !validMetricsToken(token) {
			t.Errorf("%s token has invalid format", service)
		}
	}
	settingsFile, err := os.ReadFile(filepath.Join(paths.ConfigDropInDir(), "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(settingsFile), "include_runtime: true") {
		t.Fatalf("settings were not persisted: %s", settingsFile)
	}
}

func TestAdminMetricsSettingsAPIGetMasksTokens(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{
		AdminPath: "administration",
		Metrics: config.MetricsConfig{Enabled: true, RootEnabled: true, Tokens: map[string]string{
			"prometheus": "mtr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"grafana":    "mtr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"loki":       "mtr_cccccccccccccccccccccccccccccccc",
		}},
	}}}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/metrics", nil)
	req = req.WithContext(admin.WithContext(req.Context(), &admin.Account{ID: 1, Username: "operator"}))
	recorder := httptest.NewRecorder()
	srv.handleAdminMetricsSettingsAPI(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET status = %d: %s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, token := range []string{"mtr_aaaaaaaa", "mtr_bbbbbbbb", "mtr_cccccccc"} {
		if strings.Contains(body, token) {
			t.Fatalf("response exposed token prefix %q: %s", token, body)
		}
	}
	if strings.Count(body, "xxxxx") != 3 {
		t.Fatalf("response did not mask all service tokens: %s", body)
	}
}

func TestAdminMetricsSettingsAPIPatchesValidatedSettings(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	srv := &Server{config: &config.Config{
		EncryptionKey: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
		Server:        config.ServerSettings{AdminPath: "administration"},
	}}
	unauthorized := httptest.NewRecorder()
	unauthorizedRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/metrics", strings.NewReader(`{"enabled":true}`))
	srv.handleAdminMetricsSettingsAPI(unauthorized, unauthorizedRequest)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated PATCH status = %d, body=%s", unauthorized.Code, unauthorized.Body.String())
	}

	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/metrics", strings.NewReader(`{"enabled":true,"root":{"enabled":true},"include_system":true,"include_runtime":true,"auth":{"allow_unauthenticated":true,"tokens":{"prometheus":"mtr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}`))
	request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "operator"}))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	srv.handleAdminMetricsSettingsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated PATCH status = %d, body=%s", response.Code, response.Body.String())
	}
	settings := srv.currentMetricsConfig()
	if !settings.Enabled || !settings.RootEnabled || !settings.IncludeSystem || !settings.IncludeRuntime || !settings.AllowUnauthenticated {
		t.Fatalf("PATCH settings were not applied: %+v", settings)
	}
	if settings.Tokens["prometheus"] != "mtr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || strings.Contains(response.Body.String(), settings.Tokens["prometheus"]) {
		t.Fatalf("PATCH token state/response is unsafe: token=%q body=%s", settings.Tokens["prometheus"], response.Body.String())
	}
	for _, body := range []string{
		`{"unknown":true}`,
		`{"auth":{"tokens":{"prometheus":"invalid"}}}`,
		`{"enabled":true} {}`,
	} {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/metrics", strings.NewReader(body))
		request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "operator"}))
		response := httptest.NewRecorder()
		srv.handleAdminMetricsSettingsAPI(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("invalid PATCH %s status = %d, body=%s", body, response.Code, response.Body.String())
		}
	}

	for _, method := range []string{http.MethodPut, http.MethodPost} {
		request := httptest.NewRequest(method, "/api/v1/server/administration/metrics", nil)
		request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "operator"}))
		response := httptest.NewRecorder()
		srv.handleAdminMetricsSettingsAPI(response, request)
		if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, PATCH" {
			t.Errorf("%s response = %d Allow=%q body=%s", method, response.Code, response.Header().Get("Allow"), response.Body.String())
		}
	}
}
