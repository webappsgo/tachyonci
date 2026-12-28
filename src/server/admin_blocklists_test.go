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
	"github.com/webappsgo/tachyonci/src/blocklist"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestAdminBlocklistRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]struct{}{
		"GET /api/v1/server/administration/network/blocklists":                 {},
		"PATCH /api/v1/server/administration/network/blocklists":               {},
		"POST /api/v1/server/administration/network/blocklists/sources":        {},
		"PATCH /api/v1/server/administration/network/blocklists/sources/{id}":  {},
		"DELETE /api/v1/server/administration/network/blocklists/sources/{id}": {},
		"POST /api/v1/server/administration/network/blocklists/update":         {},
		"POST /api/v1/server/administration/network/blocklists/update/{id}":    {},
		"GET /api/v1/server/administration/network/blocklists/stats":           {},
		"GET /api/v1/server/administration/network/blocklists/check/{ip}":      {},
	}
	for _, route := range srv.routeRegistry.MountedRoutes() {
		key := route.Method + " " + route.Path
		if _, ok := want[key]; !ok {
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "operator" || route.Listed || route.OperationID == "" {
			t.Errorf("route %q metadata = (kind=%q, auth=%q, listed=%t, operationID=%q)", key, route.Kind, route.Auth, route.Listed, route.OperationID)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("administrator blocklist API routes missing from RouteRegistry: %v", want)
	}
}

func TestAdminBlocklistsAPISourceLifecycleAndChecks(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	source := blocklist.Source{ID: "fixture", Type: "ip", URL: "https://feeds.example.test/fixture.txt", Enabled: true}
	manager := newBlocklistManagerWithSource(t, source, "203.0.113.8\n")
	srv := &Server{
		config: &config.Config{Server: config.ServerSettings{
			APIVersion: "v1", AdminPath: "administration",
			Blocklists: config.BlocklistsConfig{Enabled: true, AutoUpdate: false, Action: "reject", LogBlocked: true, ExtraSources: []blocklist.Source{source}},
		}},
		blocklistManager: manager,
	}
	base := "/api/v1/server/administration/network/blocklists"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		srv.handleAdminBlocklistsAPI(response, request)
		return response
	}

	for _, path := range []string{base, base + "/stats"} {
		if response := call(http.MethodGet, path, ""); response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("GET %s status/cache = %d/%q body=%s", path, response.Code, response.Header().Get("Cache-Control"), response.Body.String())
		}
	}
	if response := call(http.MethodGet, base+"/check/203.0.113.8", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"blocked":true`) || !strings.Contains(response.Body.String(), `"matched_range":"203.0.113.8/32"`) {
		t.Fatalf("blocked IP check status/body = %d/%s", response.Code, response.Body.String())
	}
	if response := call(http.MethodGet, base+"/check/not-an-ip", ""); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid IP check status = %d, want 400", response.Code)
	}
	if response := call(http.MethodPatch, base+"/sources/"+blocklist.BuiltinID, `{"enabled":false}`); response.Code != http.StatusForbidden {
		t.Fatalf("built-in mutation status = %d, want 403", response.Code)
	}
	if response := call(http.MethodPatch, base+"/sources/missing", `{}`); response.Code != http.StatusNotFound {
		t.Fatalf("unknown source mutation status = %d, want 404", response.Code)
	}
	if response := call(http.MethodPatch, base, "not-json"); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid settings update status = %d, want 400", response.Code)
	}
	if response := call(http.MethodPatch, base, `{"enabled":true,"auto_update":false,"action":"drop","reject_message":"Blocked","log_blocked":false}`); response.Code != http.StatusOK || srv.config.Server.Blocklists.Action != "drop" {
		t.Fatalf("settings update status/config = %d/%+v body=%s", response.Code, srv.config.Server.Blocklists, response.Body.String())
	}
	if response := call(http.MethodPatch, base+"/sources/fixture", `{"enabled":false}`); response.Code != http.StatusOK || srv.config.Server.Blocklists.ExtraSources[0].Enabled {
		t.Fatalf("source update status/config = %d/%+v body=%s", response.Code, srv.config.Server.Blocklists.ExtraSources, response.Body.String())
	}
	created := call(http.MethodPost, base+"/sources", `{"id":"second","type":"domain","url":"https://feeds.example.test/domains.txt"}`)
	if created.Code != http.StatusCreated || len(srv.config.Server.Blocklists.ExtraSources) != 2 || !strings.Contains(created.Body.String(), `"id":"second"`) || !strings.Contains(created.Body.String(), `"format":"auto"`) || !srv.config.Server.Blocklists.ExtraSources[1].Enabled {
		t.Fatalf("source create status/config = %d/%+v body=%s", created.Code, srv.config.Server.Blocklists.ExtraSources, created.Body.String())
	}
	if response := call(http.MethodPatch, base+"/sources/second", `{"format":"hosts"}`); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid type/format patch status = %d body=%s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPatch, base+"/sources/fixture", `{"format":"cidr"}`); response.Code != http.StatusUnprocessableEntity || srv.config.Server.Blocklists.ExtraSources[0].Format != "" {
		t.Fatalf("partial format patch status/config = %d/%+v body=%s", response.Code, srv.config.Server.Blocklists.ExtraSources, response.Body.String())
	}
	if response := call(http.MethodPost, base+"/update/missing", ""); response.Code != http.StatusNotFound {
		t.Fatalf("unknown source update status = %d, want 404", response.Code)
	}
	if response := call(http.MethodDelete, base+"/sources/second", ""); response.Code != http.StatusNoContent || len(srv.config.Server.Blocklists.ExtraSources) != 1 {
		t.Fatalf("source delete status/config = %d/%+v", response.Code, srv.config.Server.Blocklists.ExtraSources)
	}
	if response := call(http.MethodPut, base, ""); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("unsupported method status/allow = %d/%q", response.Code, response.Header().Get("Allow"))
	}
	if response := call(http.MethodGet, base+"/check/198.51.100.3", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"blocked":false`) {
		t.Fatalf("allowed IP check status/body = %d/%s", response.Code, response.Body.String())
	}
}

func TestAdminBlocklistsAPIReturnsUnavailableWithoutManager(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{APIVersion: "v1", AdminPath: "administration"}}}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/network/blocklists/sources", strings.NewReader(`{"id":"feed","type":"ip","url":"https://feeds.example.test/list.txt"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	srv.handleAdminBlocklistsAPI(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("create without blocklist storage status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
}

func TestAdminBlocklistsPageValidatesCSRFAndPersistsSettings(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	source := blocklist.Source{ID: "blocked_clients", Type: "ip", URL: "https://feeds.example.test/blocked.txt", Enabled: true}
	srv.config.Server.Blocklists = config.BlocklistsConfig{
		Enabled: true, Action: "reject", LogBlocked: true, ExtraSources: []blocklist.Source{source},
	}
	srv.blocklistManager = newBlocklistManagerWithSource(t, source, "203.0.113.8\n")
	account := &UserContext{ID: 1, Username: "operator", IsAdmin: true}
	path := "/server/administration/network/blocklists"

	get := httptest.NewRecorder()
	srv.handleAdminBlocklists(get, httptest.NewRequest(http.MethodGet, path, nil), account)
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "blocked_clients") || !strings.Contains(get.Body.String(), source.URL) {
		t.Fatalf("GET blocklists page = %d %s", get.Code, get.Body.String())
	}

	post := func(form url.Values, withCSRF bool) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "blocklists-session"})
		if withCSRF {
			token, err := srv.csrfManager.GenerateToken(sessionID(request))
			if err != nil {
				t.Fatalf("generate CSRF token: %v", err)
			}
			form.Set("csrf_token", token)
			request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "blocklists-session"})
		}
		response := httptest.NewRecorder()
		srv.handleAdminBlocklists(response, request, account)
		return response
	}

	withoutCSRF := post(url.Values{"action": {"save_settings"}, "action_mode": {"drop"}}, false)
	if withoutCSRF.Code != http.StatusBadRequest || !strings.Contains(withoutCSRF.Body.String(), "form expired") || srv.config.Server.Blocklists.Action != "reject" {
		t.Fatalf("save without CSRF = %d config=%+v body=%s", withoutCSRF.Code, srv.config.Server.Blocklists, withoutCSRF.Body.String())
	}

	invalidIP := post(url.Values{"action": {"check"}, "ip": {"not-an-ip"}}, true)
	if invalidIP.Code != http.StatusBadRequest || !strings.Contains(invalidIP.Body.String(), "valid IP") {
		t.Fatalf("invalid IP check = %d %s", invalidIP.Code, invalidIP.Body.String())
	}

	validIP := post(url.Values{"action": {"check"}, "ip": {"203.0.113.8"}}, true)
	if validIP.Code != http.StatusOK || !strings.Contains(validIP.Body.String(), "203.0.113.8") {
		t.Fatalf("valid IP check = %d %s", validIP.Code, validIP.Body.String())
	}

	unsafeSource := post(url.Values{
		"action": {"add_source"}, "id": {"unsafe"}, "type": {"ip"}, "format": {"auto"},
		"url": {"file:///etc/passwd"}, "enabled": {"1"},
	}, true)
	if unsafeSource.Code != http.StatusBadRequest || len(srv.config.Server.Blocklists.ExtraSources) != 1 || strings.Contains(unsafeSource.Body.String(), "source_added") {
		t.Fatalf("unsafe source submission = %d sources=%+v body=%s", unsafeSource.Code, srv.config.Server.Blocklists.ExtraSources, unsafeSource.Body.String())
	}

	saved := post(url.Values{
		"action": {"save_settings"}, "enabled": {"on"}, "auto_update": {"on"},
		"log_blocked": {"on"}, "action_mode": {"drop"}, "reject_message": {"Blocked by policy"},
	}, true)
	if saved.Code != http.StatusOK || srv.config.Server.Blocklists.Action != "drop" || !srv.config.Server.Blocklists.AutoUpdate || srv.config.Server.Blocklists.RejectMessage != "Blocked by policy" {
		t.Fatalf("save settings = %d config=%+v body=%s", saved.Code, srv.config.Server.Blocklists, saved.Body.String())
	}
	serverYAML, err := os.ReadFile(filepath.Join(os.Getenv("CONFIG_DIR"), "server.yml"))
	if err != nil || !strings.Contains(string(serverYAML), "Blocked by policy") {
		t.Fatalf("persisted blocklist settings = %q, %v", serverYAML, err)
	}
}

func TestAdminBlocklistsPageRejectsBuiltinAndUnavailableSources(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.blocklistManager = nil
	srv.config.Server.Blocklists = config.BlocklistsConfig{Action: "reject"}
	account := &UserContext{ID: 1, Username: "operator", IsAdmin: true}
	path := "/server/administration/network/blocklists"
	post := func(form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "blocklists-session"})
		token, err := srv.csrfManager.GenerateToken(sessionID(request))
		if err != nil {
			t.Fatalf("generate CSRF token: %v", err)
		}
		form.Set("csrf_token", token)
		request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "blocklists-session"})
		response := httptest.NewRecorder()
		srv.handleAdminBlocklists(response, request, account)
		return response
	}

	builtin := post(url.Values{"action": {"remove_source"}, "id": {blocklist.BuiltinID}})
	if builtin.Code != http.StatusBadRequest || !strings.Contains(builtin.Body.String(), "built-in") {
		t.Fatalf("remove built-in source = %d %s", builtin.Code, builtin.Body.String())
	}

	addUnavailable := post(url.Values{
		"action": {"add_source"}, "id": {"extra"}, "type": {"ip"}, "format": {"auto"},
		"url": {"https://feeds.example.test/extra.txt"}, "enabled": {"1"},
	})
	if addUnavailable.Code != http.StatusBadRequest || !strings.Contains(addUnavailable.Body.String(), "unavailable") || len(srv.config.Server.Blocklists.ExtraSources) != 0 {
		t.Fatalf("add without blocklist manager = %d sources=%+v body=%s", addUnavailable.Code, srv.config.Server.Blocklists.ExtraSources, addUnavailable.Body.String())
	}
}

func TestAdminBlocklistsPageSourceLifecycle(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	source := blocklist.Source{ID: "fixture", Type: "ip", URL: "https://feeds.example.test/fixture.txt", Enabled: true}
	srv.config.Server.Blocklists = config.BlocklistsConfig{Action: "reject", ExtraSources: []blocklist.Source{source}}
	srv.blocklistManager = newBlocklistManagerWithSource(t, source, "203.0.113.8\n")
	account := &UserContext{ID: 1, Username: "operator", IsAdmin: true}
	path := "/server/administration/network/blocklists"
	post := func(target string, values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "blocklists-lifecycle"})
		token, err := srv.csrfManager.GenerateToken(sessionID(request))
		if err != nil {
			t.Fatalf("generate CSRF token: %v", err)
		}
		values.Set("csrf_token", token)
		request = httptest.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "blocklists-lifecycle"})
		response := httptest.NewRecorder()
		srv.handleAdminBlocklists(response, request, account)
		return response
	}

	updated := post(path+"/sources/fixture", url.Values{
		"enabled": {"on"}, "url": {" https://feeds.example.test/changed.txt "}, "format": {"plain"},
	})
	if updated.Code != http.StatusOK || srv.config.Server.Blocklists.ExtraSources[0].URL != "https://feeds.example.test/changed.txt" || srv.config.Server.Blocklists.ExtraSources[0].Format != "plain" {
		t.Fatalf("source update status/config = %d/%+v body=%s", updated.Code, srv.config.Server.Blocklists.ExtraSources, updated.Body.String())
	}
	if missing := post(path+"/sources/missing/remove", url.Values{"confirm": {"missing"}}); missing.Code != http.StatusBadRequest || !strings.Contains(missing.Body.String(), "source") {
		t.Fatalf("missing source removal = %d %s", missing.Code, missing.Body.String())
	}
	if unconfirmed := post(path+"/sources/fixture/remove", url.Values{"confirm": {"other"}}); unconfirmed.Code != http.StatusBadRequest || len(srv.config.Server.Blocklists.ExtraSources) != 1 {
		t.Fatalf("unconfirmed source removal = %d sources=%+v", unconfirmed.Code, srv.config.Server.Blocklists.ExtraSources)
	}
	removed := post(path+"/sources/fixture/remove", url.Values{"confirm": {"fixture"}})
	if removed.Code != http.StatusOK || len(srv.config.Server.Blocklists.ExtraSources) != 0 {
		t.Fatalf("confirmed source removal = %d sources=%+v body=%s", removed.Code, srv.config.Server.Blocklists.ExtraSources, removed.Body.String())
	}
	if checked := httptest.NewRecorder(); func() bool {
		srv.handleAdminBlocklists(checked, httptest.NewRequest(http.MethodGet, path+"?ip=not-an-ip", nil), account)
		return checked.Code == http.StatusOK && strings.Contains(checked.Body.String(), "valid IP")
	}() == false {
		t.Fatalf("GET invalid IP check = %d %s", checked.Code, checked.Body.String())
	}
}
