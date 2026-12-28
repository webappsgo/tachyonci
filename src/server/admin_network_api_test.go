package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestAdminNetworkAPIValidatesAndReportsRestart(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "network-api-admin", "correct-horse-battery")
	request := func(body, language string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if language != "" {
			req.Header.Set("Accept-Language", language)
		}
		req = req.WithContext(admin.WithContext(req.Context(), account))
		response := httptest.NewRecorder()
		srv.handleAdminNetworkAPI(response, req)
		return response
	}
	if response := request(`{"address":"","port":8080,"trusted_proxies":[]}`, ""); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid listen address status = %d: %s", response.Code, response.Body.String())
	}
	if response := request(`{"address":"","port":8080,"trusted_proxies":[]}`, "fr"); response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "Les paramètres réseau ont été refusés.") {
		t.Fatalf("localized invalid network settings = %d: %s", response.Code, response.Body.String())
	}
	if response := request(`{"address":"127.0.0.1","port":8080,"trusted_proxies":["127.0.0.1"]}`, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"restart_required":true`) {
		t.Fatalf("network settings update = %d: %s", response.Code, response.Body.String())
	}
}

func TestAdminNetworkPageRendersAndRejectsInvalidForm(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "network-page-admin", "correct-horse-battery")
	pageAccount := &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}
	getRequest := httptest.NewRequest(http.MethodGet, "/server/administration/network?saved=1", nil)
	getRequest = getRequest.WithContext(admin.WithContext(context.Background(), account))
	getResponse := httptest.NewRecorder()
	srv.handleAdminNetworkPage(getResponse, getRequest, pageAccount)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "Network settings saved") || !strings.Contains(getResponse.Body.String(), `name="trusted_proxies"`) {
		t.Fatalf("GET network page status=%d body=%q", getResponse.Code, getResponse.Body.String())
	}
	csrf := getResponse.Result().Cookies()
	if len(csrf) == 0 {
		t.Fatal("GET network page did not issue a CSRF cookie")
	}
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "invalid port", body: url.Values{"csrf_token": {csrf[0].Value}, "address": {"127.0.0.1"}, "port": {"not-a-port"}}.Encode()},
		{name: "invalid address", body: url.Values{"csrf_token": {csrf[0].Value}, "address": {""}, "port": {strconv.Itoa(srv.config.Server.Port)}}.Encode()},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/server/administration/network", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.AddCookie(csrf[0])
			request = request.WithContext(admin.WithContext(request.Context(), account))
			response := httptest.NewRecorder()
			srv.handleAdminNetworkPage(response, request, pageAccount)
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "network settings") && !strings.Contains(response.Body.String(), "listener port") {
				t.Fatalf("POST network settings status=%d body=%q", response.Code, response.Body.String())
			}
		})
	}
	badCSRF := httptest.NewRequest(http.MethodPost, "/server/administration/network", strings.NewReader("csrf_token=invalid&address=127.0.0.1&port=8080"))
	badCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badCSRF = badCSRF.WithContext(admin.WithContext(badCSRF.Context(), account))
	badCSRFResponse := httptest.NewRecorder()
	srv.handleAdminNetworkPage(badCSRFResponse, badCSRF, pageAccount)
	if badCSRFResponse.Code != http.StatusForbidden {
		t.Fatalf("POST invalid CSRF status=%d body=%q", badCSRFResponse.Code, badCSRFResponse.Body.String())
	}
}

func TestAdminNetworkAPIGetRequiresOperatorAndReportsCurrentState(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	unauthorized := httptest.NewRecorder()
	srv.handleAdminNetworkAPI(unauthorized, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized network GET status=%d", unauthorized.Code)
	}
	account := createAdminProfileTestAccount(t, srv, "network-get-admin", "correct-horse-battery")
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network", nil)
	request = request.WithContext(admin.WithContext(request.Context(), account))
	response := httptest.NewRecorder()
	srv.handleAdminNetworkAPI(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Body.String(), `"listeners"`) {
		t.Fatalf("authorized network GET status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
	method := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/network", nil)
	method = method.WithContext(admin.WithContext(method.Context(), account))
	methodResponse := httptest.NewRecorder()
	srv.handleAdminNetworkAPI(methodResponse, method)
	if methodResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported network API method status=%d", methodResponse.Code)
	}
}

func TestAdminGeoIPAPIImplementsSixFieldPolicyContract(t *testing.T) {
	configDir := serverTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := newRouterIntegrationServer(t)
	srv.config.Server.GeoIP = config.GeoIPConfig{
		DenyCountries: []string{"RU"}, UnknownBehavior: "allow", TorBehavior: "allow",
		ContentRestrictions: map[string][]string{"TOR": {"project:7"}},
		Presets:             map[string][]string{"trusted": {"US", "CA"}},
	}
	if normalized, err := config.NormalizeGeoIPConfig(srv.config.Server.GeoIP); err != nil || strings.Join(normalized.DenyCountries, ",") != "RU" {
		t.Fatalf("normalize initial GeoIP policy = %+v, %v", normalized, err)
	}
	account := &admin.Account{ID: 9, Username: "geoip-admin", Role: "admin"}
	request := func(method, body string, authenticated bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/server/administration/network/geoip", strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if authenticated {
			req = req.WithContext(admin.WithContext(req.Context(), account))
		}
		response := httptest.NewRecorder()
		srv.handleAdminGeoIPAPI(response, req)
		return response
	}

	if unauthorized := request(http.MethodGet, "", false); unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GeoIP GET = %d %s", unauthorized.Code, unauthorized.Body.String())
	}
	read := request(http.MethodGet, "", true)
	for _, key := range []string{`"deny_countries"`, `"allow_countries"`, `"unknown_behavior"`, `"tor_behavior"`, `"content_restrictions"`, `"presets"`, `"databases"`} {
		if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), key) {
			t.Fatalf("GeoIP GET is missing %s: %d %s", key, read.Code, read.Body.String())
		}
	}
	if strings.Contains(read.Body.String(), `"action"`) || read.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GeoIP GET contains obsolete or cacheable data: headers=%v body=%s", read.Header(), read.Body.String())
	}
	for _, test := range []struct {
		body string
		code int
	}{
		{`{"action":"deny"}`, http.StatusBadRequest},
		{`{"unknown_behavior":"deny"}`, http.StatusUnprocessableEntity},
		{`{"unknown_behavior":" "}`, http.StatusUnprocessableEntity},
		{`{"unknown_behavior":null}`, http.StatusUnprocessableEntity},
		{`{"tor_behavior":1}`, http.StatusUnprocessableEntity},
		{`{"deny_countries":null}`, http.StatusUnprocessableEntity},
		{`{"content_restrictions":null}`, http.StatusUnprocessableEntity},
		{`{"content_restrictions":{"US":["project:https://example.test"]}}`, http.StatusUnprocessableEntity},
		{`{"presets":{"bad name":["US"]}}`, http.StatusUnprocessableEntity},
		{`{"deny_countries":["USA"]}`, http.StatusUnprocessableEntity},
		{`{"deny_countries":["US"]} {}`, http.StatusBadRequest},
	} {
		response := request(http.MethodPatch, test.body, true)
		if response.Code != test.code {
			t.Errorf("PATCH %s = %d %s, want %d", test.body, response.Code, response.Body.String(), test.code)
		}
	}
	updated := request(http.MethodPatch, `{"allow_countries":["us","CA"],"unknown_behavior":"block","tor_behavior":"block","content_restrictions":{"US":["project:42"],"UNKNOWN":["build:7"]},"presets":{"north_america":["US","CA"]}}`, true)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"saved":true`) {
		t.Fatalf("GeoIP PATCH = %d %s", updated.Code, updated.Body.String())
	}
	settings := srv.config.Server.GeoIP
	if strings.Join(settings.DenyCountries, ",") != "RU" || strings.Join(settings.AllowCountries, ",") != "US,CA" || settings.UnknownBehavior != "block" || settings.TorBehavior != "block" || strings.Join(settings.ContentRestrictions["US"], ",") != "project:42" || strings.Join(settings.Presets["north_america"], ",") != "US,CA" {
		t.Fatalf("partial GeoIP PATCH did not preserve and update policy: %+v", settings)
	}
	if _, err := json.Marshal(settings); err != nil {
		t.Fatalf("saved GeoIP settings cannot be serialized: %v", err)
	}
	method := request(http.MethodDelete, "", true)
	if method.Code != http.StatusMethodNotAllowed || method.Header().Get("Allow") != "GET, PATCH, POST" {
		t.Fatalf("unsupported GeoIP API method = %d Allow=%q", method.Code, method.Header().Get("Allow"))
	}
}
