package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/identity"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/scheduler"
	"github.com/webappsgo/tachyonci/src/swagger"
	users "github.com/webappsgo/tachyonci/src/user"
)

func newRouterIntegrationServer(t *testing.T) *Server {
	return newRouterIntegrationServerWithOptions(t, true, "open")
}

func TestRestoreMaintenanceAllowsHealthTextRoutes(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.maintenance.Store(true)
	for _, test := range []struct {
		path string
		want []string
	}{
		{"/api/v1/server/healthz.txt", []string{"project.name:", "status: maintenance", "features.cache.fallback:"}},
	} {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", "text/plain")
			srv.server.Handler.ServeHTTP(response, request)
			if response.Code != http.StatusServiceUnavailable || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
				t.Fatalf("maintenance health text = %d/%q: %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
			for _, fragment := range test.want {
				if !strings.Contains(response.Body.String(), fragment) {
					t.Errorf("maintenance health text omitted %q: %s", fragment, response.Body.String())
				}
			}
		})
	}
}

func TestUnspecifiedGenericWebSocketRouteIsNotAdvertised(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	recorder := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/ws", nil))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("generic /ws route = %d, want 404", recorder.Code)
	}
}

func TestServerRootAndAnnouncementActionUsePageRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	registered := make(map[string]Route, 2)
	for _, route := range srv.routeRegistry.Routes() {
		key := route.Method + " " + route.Path
		if key == "GET /server" || key == "POST /server/announcements/dismiss" {
			registered[key] = route
		}
	}
	for _, key := range []string{"GET /server", "POST /server/announcements/dismiss"} {
		route, ok := registered[key]
		if !ok || route.Kind != string(RouteClassPage) || route.Auth != "none" || route.Internal {
			t.Errorf("server page route %q metadata = %+v, registered=%t", key, route, ok)
		}
	}
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server", nil))
	if response.Code != http.StatusMovedPermanently || response.Header().Get("Location") != "/server/about" {
		t.Fatalf("GET /server = %d/%q, want permanent redirect to /server/about", response.Code, response.Header().Get("Location"))
	}
	response = httptest.NewRecorder()
	post := httptest.NewRequest(http.MethodPost, "/server", nil)
	post.Header.Set("Authorization", "Bearer test-token")
	srv.server.Handler.ServeHTTP(response, post)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /server = %d/%q, want 405 with GET, HEAD", response.Code, response.Header().Get("Allow"))
	}
}

func TestContactAPIUsesConditionalRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	readOperations := func() map[string]json.RawMessage {
		t.Helper()
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/swagger", nil))
		if response.Code != http.StatusOK {
			t.Fatalf("GET /api/swagger = %d, want 200", response.Code)
		}
		var document struct {
			Paths map[string]map[string]json.RawMessage `json:"paths"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
			t.Fatalf("decode runtime OpenAPI document: %v", err)
		}
		return document.Paths["/api/v1/server/contact"]
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		var found bool
		for _, route := range srv.routeRegistry.Routes() {
			if route.Method != method || route.Path != "/api/v1/server/contact" {
				continue
			}
			found = true
			if route.Kind != string(RouteClassAPI) || route.Auth != "none" || !route.Listed || route.MountedWhen != "page.contact.enabled" {
				t.Errorf("contact %s route metadata = %+v", method, route)
			}
		}
		if !found {
			t.Errorf("contact %s route is absent from RouteRegistry", method)
		}
	}
	if !slices.ContainsFunc(srv.routeRegistry.OpenAPIRoutes(), func(route Route) bool { return route.Path == "/api/v1/server/contact" }) {
		t.Fatal("enabled contact routes are absent from runtime OpenAPI")
	}
	for _, method := range []string{"get", "post"} {
		if _, ok := readOperations()[method]; !ok {
			t.Errorf("enabled contact %s operation is absent from served OpenAPI", method)
		}
	}
	srv.config.Server.ContactPage.Enabled = false
	if slices.ContainsFunc(srv.routeRegistry.OpenAPIRoutes(), func(route Route) bool { return route.Path == "/api/v1/server/contact" }) {
		t.Fatal("disabled contact routes remain in runtime OpenAPI")
	}
	if operations := readOperations(); len(operations) != 0 {
		t.Errorf("disabled contact operations remain in served OpenAPI: %v", operations)
	}
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/contact", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled contact route status = %d, want 404", response.Code)
	}
}

func TestExternalIdentityRouteConditionsFollowLiveProviders(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	if srv.routeConditionEnabled("auth.oidc.enabled") || srv.routeConditionEnabled("auth.external.enabled") {
		t.Fatal("external identity routes were enabled without a configured provider")
	}
	const backchannelPath = "/server/auth/oidc/{provider}/backchannel-logout"
	var backchannel Route
	for _, route := range srv.routeRegistry.Routes() {
		if route.Method == http.MethodPost && route.Path == backchannelPath {
			backchannel = route
			break
		}
	}
	if backchannel.Path != backchannelPath || backchannel.Kind != string(RouteClassPage) || backchannel.MountedWhen != "auth.oidc.backchannel.enabled" || !backchannel.Listed {
		t.Fatalf("back-channel route metadata = %+v", backchannel)
	}
	if slices.ContainsFunc(srv.routeRegistry.OpenAPIRoutes(), func(route Route) bool { return route.Path == backchannelPath }) {
		t.Fatal("disabled back-channel route was visible in OpenAPI")
	}
	provider := identity.Provider{
		Type: identity.ProviderOIDC, Name: "work", DisplayName: "Work", Enabled: true,
		OIDC: &identity.OIDCConfig{
			Issuer: "https://idp.example.test", ClientID: "tachyonci", ClientSecret: "provider-secret",
			BackchannelLogout: true,
		},
	}
	if err := srv.identityProviders.Create(provider); err != nil {
		t.Fatalf("create OIDC provider: %v", err)
	}
	if !srv.routeConditionEnabled("auth.oidc.enabled") || !srv.routeConditionEnabled("auth.external.enabled") || !srv.routeConditionEnabled("auth.oidc.backchannel.enabled") {
		t.Fatal("enabled OIDC provider did not enable its live route conditions")
	}
	if !slices.ContainsFunc(srv.routeRegistry.OpenAPIRoutes(), func(route Route) bool { return route.Path == backchannelPath }) {
		t.Fatal("enabled back-channel route was absent from OpenAPI")
	}
	if slices.ContainsFunc(srv.routeRegistry.MCPRoutes(), func(route Route) bool { return route.Path == backchannelPath }) {
		t.Fatal("back-channel route was visible in MCP")
	}
	provider.Enabled = false
	if err := srv.identityProviders.Update(provider); err != nil {
		t.Fatalf("disable OIDC provider: %v", err)
	}
	if srv.routeConditionEnabled("auth.oidc.enabled") || srv.routeConditionEnabled("auth.external.enabled") || srv.routeConditionEnabled("auth.oidc.backchannel.enabled") {
		t.Fatal("disabled OIDC provider left its live route conditions enabled")
	}
	if slices.ContainsFunc(srv.routeRegistry.OpenAPIRoutes(), func(route Route) bool { return route.Path == backchannelPath }) {
		t.Fatal("disabled back-channel route remained visible in OpenAPI")
	}
}

func TestLLMSTextAliasesUsePageRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	registered := make(map[string]Route, 2)
	for _, route := range srv.routeRegistry.Routes() {
		if route.Method == http.MethodGet && (route.Path == "/llms.txt" || route.Path == "/.well-known/llms.txt") {
			registered[route.Path] = route
		}
	}
	for _, path := range []string{"/llms.txt", "/.well-known/llms.txt"} {
		route, ok := registered[path]
		if !ok || route.Kind != string(RouteClassPage) || route.Auth != "none" || route.Internal {
			t.Errorf("llms route %q metadata = %+v, registered=%t", path, route, ok)
		}
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(response.Body.String(), "## API") {
			t.Errorf("GET %s = %d/%q %q", path, response.Code, response.Header().Get("Content-Type"), response.Body.String())
		}
		for _, listed := range srv.routeRegistry.LLMSRoutes() {
			entry := "- " + listed.Method + " " + listed.Path + " - " + listed.Summary
			if !strings.Contains(response.Body.String(), entry) {
				t.Errorf("GET %s omitted listed route entry %q", path, entry)
			}
		}
	}
}

func TestConventionalPublicDocumentsUsePageRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := []string{
		"/robots.txt", "/sitemap.xml", "/feed.xml", "/rss.xml",
		"/.well-known/security.txt", "/.well-known/pgp-key.asc", "/.well-known/",
		"/.well-known/change-password", "/readyz", "/livez",
	}
	registered := make(map[string]Route, len(want))
	for _, route := range srv.routeRegistry.Routes() {
		if route.Method == http.MethodGet {
			registered[route.Path] = route
		}
	}
	for _, path := range want {
		route, ok := registered[path]
		if !ok || route.Kind != string(RouteClassPage) || route.Auth != "none" || route.Internal || route.Summary == "" {
			t.Errorf("public document route %q metadata = %+v, registered=%t", path, route, ok)
		}
	}
}

func TestStaticAssetRoutesUsePageRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := []string{
		"/static/", "/static/css/runtime.css", "/assets/{filename}",
		"/branding-cache/{filename}", "/locales/", "/favicon.ico", "/manifest.json", "/sw.js",
		"/uploads/avatars/{filename}",
	}
	registered := make(map[string]Route, len(want))
	for _, route := range srv.routeRegistry.Routes() {
		if route.Method == http.MethodGet {
			registered[route.Path] = route
		}
	}
	for _, path := range want {
		route, ok := registered[path]
		if !ok || route.Kind != string(RouteClassPage) || route.Auth != "none" || route.Internal || route.Summary == "" {
			t.Errorf("static asset route %q metadata = %+v, registered=%t", path, route, ok)
		}
	}
}

func TestHealthAPIAliasesUseAPIRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := []string{
		"/api/v1/server/healthz", "/api/v1/server/healthz.txt", "/api/healthz",
	}
	registered := make(map[string]Route, len(want))
	for _, route := range srv.routeRegistry.Routes() {
		if route.Method == http.MethodGet {
			registered[route.Path] = route
		}
	}
	for _, path := range want {
		route, ok := registered[path]
		if !ok || route.Kind != string(RouteClassAPI) || route.Auth != "none" || !route.Listed || route.Internal {
			t.Errorf("health API route %q metadata = %+v, registered=%t", path, route, ok)
		}
	}
}

func TestPublicUserProfileUsesConditionalRouteRegistry(t *testing.T) {
	for _, usersEnabled := range []bool{false, true} {
		srv := newRouterIntegrationServerWithUsers(t, usersEnabled)
		found := false
		for _, route := range srv.routeRegistry.Routes() {
			if route.Method != http.MethodGet || route.Path != "/api/v1/users/{username}" {
				continue
			}
			found = true
			if route.Kind != string(RouteClassAPI) || route.Auth != "none" || !route.Listed || route.MountedWhen != "users.enabled" {
				t.Errorf("public user profile route metadata = %+v", route)
			}
		}
		if !found {
			t.Fatal("public user profile route is absent from RouteRegistry")
		}
		mounted := false
		for _, route := range srv.routeRegistry.MountedRoutes() {
			mounted = mounted || route.Method == http.MethodGet && route.Path == "/api/v1/users/{username}"
		}
		if mounted != usersEnabled {
			t.Errorf("public user profile route mounted = %t, want %t", mounted, usersEnabled)
		}
	}
}

func TestAdminTrackingTestUsesRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	for _, route := range srv.routeRegistry.Routes() {
		if route.Method == http.MethodPost && route.Path == "/server/administration/tracking/test" {
			if route.Kind != string(RouteClassPage) || route.Auth != "operator" || route.Handler == nil {
				t.Fatalf("tracking test route metadata = %+v", route)
			}
			return
		}
	}
	t.Fatal("admin tracking test route is absent from RouteRegistry")
}

func TestBlockedIPWebRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]struct{}{
		"GET /server/administration/security/firewall":                    {},
		"GET /server/administration/security/blocked-ips":                 {},
		"GET /server/administration/security/blocked-ips/export":          {},
		"POST /server/administration/security/blocked-ips":                {},
		"POST /server/administration/security/blocked-ips/bulk":           {},
		"POST /server/administration/security/blocked-ips/expired/delete": {},
		"POST /server/administration/security/blocked-ips/{ip}/delete":    {},
		"POST /server/administration/security/blocked-ips/{ip}/extend":    {},
		"POST /server/administration/security/blocked-ips/{ip}/permanent": {},
	}
	for _, route := range srv.routeRegistry.Routes() {
		key := route.Method + " " + route.Path
		if _, ok := want[key]; !ok {
			continue
		}
		if route.Kind != string(RouteClassPage) || route.Auth != "operator" || route.Handler == nil {
			t.Errorf("blocked IP page route metadata = %+v", route)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatalf("blocked IP web routes are absent from RouteRegistry: %v", want)
	}
	for _, route := range srv.routeRegistry.Routes() {
		if route.Path == "/server/administration/security/firewall" && route.Method == http.MethodPost {
			t.Fatal("firewall overview unexpectedly registers a POST action")
		}
	}
}

func TestHomepageRouteUsesRouteRegistryAndRestrictsMethods(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	found := false
	for _, route := range srv.routeRegistry.Routes() {
		if route.Method == http.MethodGet && route.Path == "/" && route.Kind == string(RouteClassPage) && route.Auth == "none" {
			found = true
		}
	}
	if !found {
		t.Fatal("GET / is absent from RouteRegistry as a public PAGE route")
	}
	if patterns := registeredPatterns(srv.router); !containsString(patterns, "GET /") {
		t.Fatalf("GET / is absent from mounted route patterns: %v", patterns)
	}
	response := httptest.NewRecorder()
	srv.router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/", nil))
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST / status/Allow = %d/%q, want 405/GET, HEAD", response.Code, response.Header().Get("Allow"))
	}
}

func TestAdminProfileAPIRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]struct{}{
		"GET /api/v1/server/administration/{admin_username}/profile":       {},
		"PATCH /api/v1/server/administration/{admin_username}/profile":     {},
		"GET /api/v1/server/administration/{admin_username}/preferences":   {},
		"PATCH /api/v1/server/administration/{admin_username}/preferences": {},
	}
	for _, route := range srv.routeRegistry.MountedRoutes() {
		delete(want, route.Method+" "+route.Path)
	}
	if len(want) != 0 {
		t.Fatalf("administrator profile API routes are absent from RouteRegistry: %v", want)
	}
	patterns := registeredPatterns(srv.router)
	for _, route := range srv.routeRegistry.MountedRoutes() {
		patterns = append(patterns, route.Method+" "+route.Path)
	}
	if !registeredRouteMatches(patterns, http.MethodGet, "/api/v1/server/administration/{admin_username}/profile", "administration") {
		t.Fatal("registeredRouteMatches does not recognize the mounted administrator profile route")
	}
}

func TestUserAvatarAPIsUseConditionalRouteRegistry(t *testing.T) {
	wantMethods := []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete}
	for _, usersEnabled := range []bool{false, true} {
		srv := newRouterIntegrationServerWithUsers(t, usersEnabled)
		registered := make(map[string]Route, len(wantMethods))
		for _, route := range srv.routeRegistry.Routes() {
			if route.Path == "/api/v1/users/avatar" {
				registered[route.Method] = route
			}
		}
		for _, method := range wantMethods {
			route, ok := registered[method]
			if !ok || route.Kind != string(RouteClassAPI) || route.Auth != "owner" || !route.Listed || route.MountedWhen != "users.enabled" {
				t.Errorf("user avatar %s route metadata = %+v, registered=%t", method, route, ok)
			}
			mounted := false
			for _, candidate := range srv.routeRegistry.MountedRoutes() {
				mounted = mounted || candidate.Method == method && candidate.Path == "/api/v1/users/avatar"
			}
			if mounted != usersEnabled {
				t.Errorf("user avatar %s route mounted = %t, want %t", method, mounted, usersEnabled)
			}
		}
	}
}

func TestUserAPIRoutesRemainInDisabledOpenAPISuperset(t *testing.T) {
	want := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/users"},
		{http.MethodPatch, "/api/v1/users"},
		{http.MethodGet, "/api/v1/users/settings"},
		{http.MethodPatch, "/api/v1/users/settings"},
		{http.MethodPost, "/api/v1/users/security/2fa/disable"},
		{http.MethodDelete, "/api/v1/users/security/passkeys/{passkey_id}"},
		{http.MethodGet, "/api/v1/users/notifications/ws"},
	}
	srv := newRouterIntegrationServerWithUsers(t, false)
	registered := make(map[string]Route)
	for _, route := range srv.routeRegistry.Routes() {
		registered[route.Method+" "+route.Path] = route
	}
	mounted := make(map[string]bool)
	for _, route := range srv.routeRegistry.MountedRoutes() {
		mounted[route.Method+" "+route.Path] = true
	}
	for _, expected := range want {
		key := expected.method + " " + expected.path
		route, ok := registered[key]
		if !ok {
			t.Errorf("disabled user API route %s is absent from the registry superset", key)
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "owner" || !route.Listed || route.MountedWhen != "users.enabled" {
			t.Errorf("disabled user API route %s metadata = %+v", key, route)
		}
		if mounted[key] {
			t.Errorf("disabled user API route %s is mounted", key)
		}
	}
}

func TestRegularUserRoleRoutesRemainInDisabledOpenAPISuperset(t *testing.T) {
	srv := newRouterIntegrationServerWithUsers(t, false)
	want := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/server/administration/roles"},
		{http.MethodPost, "/api/v1/server/administration/roles"},
		{http.MethodGet, "/api/v1/server/administration/roles/{id}"},
		{http.MethodPatch, "/api/v1/server/administration/roles/{id}"},
		{http.MethodDelete, "/api/v1/server/administration/roles/{id}"},
	}
	registered := make(map[string]Route)
	for _, route := range srv.routeRegistry.Routes() {
		registered[route.Method+" "+route.Path] = route
	}
	for _, expected := range want {
		key := expected.method + " " + expected.path
		route, ok := registered[key]
		if !ok {
			t.Errorf("disabled regular-user role route %s is absent from the registry superset", key)
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "operator" || route.Listed || route.MountedWhen != "users.enabled" {
			t.Errorf("disabled regular-user role route %s metadata = %+v", key, route)
		}
		for _, mounted := range srv.routeRegistry.MountedRoutes() {
			if mounted.Method == expected.method && mounted.Path == expected.path {
				t.Errorf("disabled regular-user role route %s is mounted", key)
			}
		}
	}
}

func TestModerationUserRoutesRemainInDisabledOpenAPISuperset(t *testing.T) {
	srv := newRouterIntegrationServerWithUsers(t, false)
	want := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/server/administration/moderation/users"},
		{http.MethodGet, "/api/v1/server/administration/moderation/users/{id}"},
		{http.MethodDelete, "/api/v1/server/administration/moderation/users/{id}"},
		{http.MethodPost, "/api/v1/server/administration/moderation/users/{id}/disable"},
		{http.MethodPost, "/api/v1/server/administration/moderation/users/{id}/enable"},
		{http.MethodPost, "/api/v1/server/administration/moderation/users/{id}/sessions/revoke"},
		{http.MethodPut, "/api/v1/server/administration/moderation/users/{id}/role"},
		{http.MethodPost, "/api/v1/server/administration/moderation/users/{id}/password-reset"},
		{http.MethodPost, "/api/v1/server/administration/moderation/users/{id}/2fa/disable"},
	}
	registered := make(map[string]Route)
	for _, route := range srv.routeRegistry.Routes() {
		registered[route.Method+" "+route.Path] = route
	}
	for _, expected := range want {
		key := expected.method + " " + expected.path
		route, ok := registered[key]
		if !ok {
			t.Errorf("disabled moderation route %s is absent from the registry superset", key)
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "operator" || route.Listed || route.MountedWhen != "users.enabled" {
			t.Errorf("disabled moderation route %s metadata = %+v", key, route)
		}
		for _, mounted := range srv.routeRegistry.MountedRoutes() {
			if mounted.Method == expected.method && mounted.Path == expected.path {
				t.Errorf("disabled moderation route %s is mounted", key)
			}
		}
	}
}

func TestAdminUserCollectionRoutesAreConditionalAndDetailsUseModeration(t *testing.T) {
	srv := newRouterIntegrationServerWithUsers(t, false)
	want := []string{
		"GET /api/v1/server/administration/users",
		"POST /api/v1/server/administration/users",
	}
	registered := make(map[string]Route)
	for _, route := range srv.routeRegistry.Routes() {
		registered[route.Method+" "+route.Path] = route
		if strings.HasPrefix(route.Path, "/api/v1/server/administration/users/") && route.Path != "/api/v1/server/administration/users/invites" && !strings.HasPrefix(route.Path, "/api/v1/server/administration/users/invites/") {
			t.Errorf("non-canonical regular-user detail route remains registered: %s %s", route.Method, route.Path)
		}
	}
	for _, key := range want {
		route, ok := registered[key]
		if !ok || route.Kind != string(RouteClassAPI) || route.Auth != "operator" || route.Listed || route.MountedWhen != "users.enabled" {
			t.Errorf("disabled user collection route %s metadata = %+v, registered=%t", key, route, ok)
		}
	}
}

func TestOperationalMetricsUseInternalRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := []string{
		"/server/metrics", "/server/metrics/{service}",
		"/api/v1/server/metrics", "/api/v1/server/metrics/{service}",
		"/api/metrics", "/api/metrics/{service}", "/metrics", "/metrics/{service}",
		"/server/metrics/prometheus", "/server/metrics/grafana", "/server/metrics/loki",
		"/metrics/prometheus", "/metrics/grafana", "/metrics/loki",
	}
	registered := make(map[string]Route, len(want))
	for _, route := range srv.routeRegistry.Routes() {
		if route.Method == http.MethodGet {
			registered[route.Path] = route
		}
	}
	for _, path := range want {
		route, ok := registered[path]
		if !ok || route.Kind != string(RouteClassInternal) || !route.Internal || route.Listed || route.Auth != "service" {
			t.Errorf("metrics route %q metadata = %+v, registered=%t", path, route, ok)
		}
		for _, visible := range append(srv.routeRegistry.OpenAPIRoutes(), srv.routeRegistry.MCPRoutes()...) {
			if visible.Path == path {
				t.Errorf("internal metrics route %q is visible through discovery", path)
			}
		}
	}
}

func TestPublicSecurityAPIsUseAPIRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := []string{
		"/api/v1/server/security", "/api/v1/server/security/policy", "/api/v1/server/security/thanks",
	}
	registered := make(map[string]Route, len(want))
	for _, route := range srv.routeRegistry.Routes() {
		if route.Method == http.MethodGet {
			registered[route.Path] = route
		}
	}
	for _, path := range want {
		route, ok := registered[path]
		if !ok || route.Kind != string(RouteClassAPI) || route.Auth != "none" || route.Internal || !route.Listed {
			t.Errorf("public security API %q metadata = %+v, registered=%t", path, route, ok)
		}
	}
}

func TestOpenAPIJSONAliasesUseAPIRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := []string{"/api/v1/server/swagger", "/api/swagger"}
	registered := make(map[string]Route, len(want))
	for _, route := range srv.routeRegistry.Routes() {
		if route.Method == http.MethodGet {
			registered[route.Path] = route
		}
	}
	for _, path := range want {
		route, ok := registered[path]
		if !ok || route.Kind != string(RouteClassAPI) || route.Auth != "none" || route.Internal || !route.Listed {
			t.Errorf("OpenAPI API route %q metadata = %+v, registered=%t", path, route, ok)
		}
	}
}

func TestGraphQLAndInteractiveDocsUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]string{
		"GET /api/v1/server/graphql":  string(RouteClassAPI),
		"POST /api/v1/server/graphql": string(RouteClassAPI),
		"GET /api/graphql":            string(RouteClassAPI),
		"POST /api/graphql":           string(RouteClassAPI),
		"GET /server/docs/swagger":    string(RouteClassPage),
		"GET /server/docs/swagger/":   string(RouteClassPage),
		"GET /server/docs/graphql":    string(RouteClassPage),
	}
	for _, route := range srv.routeRegistry.Routes() {
		key := route.Method + " " + route.Path
		if kind, ok := want[key]; ok {
			if route.Kind != kind || route.Auth != "none" || route.Internal {
				t.Errorf("interactive documentation route %q metadata = %+v", key, route)
			}
			delete(want, key)
		}
	}
	for key := range want {
		t.Errorf("interactive documentation route %q is absent from RouteRegistry", key)
	}
}

func TestPreferenceAndHelpAPIsUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]bool{
		"GET /api/v1/server/preferences":             true,
		"POST /api/v1/server/preferences":            true,
		"GET /api/v1/server/preferences/sync":        true,
		"GET /api/v1/server/preferences/sync/import": true,
		"GET /api/v1/server/help":                    true,
		"GET /api/v1/server/help/mcp":                true,
	}
	for _, route := range srv.routeRegistry.Routes() {
		key := route.Method + " " + route.Path
		if _, ok := want[key]; !ok {
			continue
		}
		if route.Auth != "none" || route.Kind != string(RouteClassAPI) || !route.Listed || route.Internal {
			t.Errorf("preference/help API route %q metadata = %+v", key, route)
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("preference/help API route %q is absent from RouteRegistry", key)
	}
}

func TestDiscoveryAndMCPTransportsUseAPIRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]string{
		"GET /api/v1":                         "none",
		"GET /api/autodiscover":               "none",
		"GET /api/v1/cli/binaries/{filename}": "none",
		"POST /api/v1/server/mcp":             "token",
		"POST /api/mcp":                       "token",
		"POST /mcp":                           "token",
	}
	for _, route := range srv.routeRegistry.Routes() {
		key := route.Method + " " + route.Path
		auth, ok := want[key]
		if !ok {
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != auth || !route.Listed || route.Internal {
			t.Errorf("discovery/MCP route %q metadata = %+v", key, route)
		}
		if route.Path == "/api/v1/cli/binaries/{filename}" && route.Binary != "application/octet-stream" {
			t.Errorf("CLI binary route Binary = %q, want application/octet-stream", route.Binary)
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("discovery/MCP route %q is absent from RouteRegistry", key)
	}
}

func TestCCPAActionMountTracksPrivacySetting(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	found := false
	for _, route := range srv.routeRegistry.Routes() {
		if route.Method == http.MethodPost && route.Path == "/server/ccpa" {
			found = true
			if route.MountedWhen != "privacy.data.sold" || route.Kind != string(RouteClassPage) || route.Auth != "none" {
				t.Fatalf("CCPA action metadata = %+v", route)
			}
		}
	}
	if !found {
		t.Fatal("CCPA action is absent from RouteRegistry")
	}
	rootMounted := func() bool {
		for _, route := range srv.routeRegistry.MountedRoutes() {
			if route.Path == "/server/ccpa" {
				return true
			}
		}
		return false
	}
	if rootMounted() {
		t.Fatal("CCPA action is mounted while privacy.data.sold is false")
	}
	srv.config.Privacy.DataSold = true
	if !rootMounted() {
		t.Fatal("CCPA action is not mounted after privacy.data.sold becomes true")
	}
	srv.config.Privacy.DataSold = false
	if rootMounted() {
		t.Fatal("CCPA action remains mounted after privacy.data.sold becomes false")
	}
}

func TestAdminLogAPIRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]string{
		"GET /api/v1/server/administration/logs":                   "List server log files",
		"DELETE /api/v1/server/administration/logs/{type}":         "Clear a server log",
		"GET /api/v1/server/administration/logs/settings":          "Read log format and syslog settings",
		"PATCH /api/v1/server/administration/logs/settings":        "Update log format and syslog settings",
		"GET /api/v1/server/administration/logs/{type}/export":     "Export filtered server log entries",
		"GET /api/v1/server/administration/logs/security/fail2ban": "Generate Fail2ban filter and jail files for manual installation",
		"POST /api/v1/server/administration/logs/test-format":      "Render a sample server log entry in a selected format",
	}
	for _, route := range srv.routeRegistry.Routes() {
		key := route.Method + " " + route.Path
		summary, ok := want[key]
		if !ok {
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "operator" || route.Listed || route.Internal || route.Summary != summary {
			t.Errorf("admin log route %q metadata = %+v", key, route)
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("admin log route %q is absent from RouteRegistry", key)
	}
	for _, pattern := range []string{
		"GET /api/v1/server/administration/logs",
		"DELETE /api/v1/server/administration/logs/{type}",
		"GET /api/v1/server/administration/logs/settings",
		"PATCH /api/v1/server/administration/logs/settings",
		"GET /api/v1/server/administration/logs/{type}/export",
		"GET /api/v1/server/administration/logs/security/fail2ban",
		"POST /api/v1/server/administration/logs/test-format",
	} {
		if !slices.Contains(registeredPatterns(srv.router), pattern) {
			t.Errorf("registered mux is missing route pattern %q", pattern)
		}
	}
}

func TestAdminDatabaseAPIRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]string{
		"PUT /api/v1/server/administration/settings/database":       "Replace database connection settings for the next start",
		"POST /api/v1/server/administration/settings/database/test": "Test submitted database connection settings",
	}
	for _, route := range srv.routeRegistry.Routes() {
		key := route.Method + " " + route.Path
		summary, ok := want[key]
		if !ok {
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "operator" || route.Listed || route.Internal || route.Summary != summary {
			t.Errorf("admin database route %q metadata = %+v", key, route)
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("admin database route %q is absent from RouteRegistry", key)
	}
	for _, pattern := range []string{
		"PUT /api/v1/server/administration/settings/database",
		"POST /api/v1/server/administration/settings/database/test",
	} {
		if !slices.Contains(registeredPatterns(srv.router), pattern) {
			t.Errorf("registered mux is missing route pattern %q", pattern)
		}
	}
}

func TestAdminConfigurationAPIRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	patterns := registeredPatterns(srv.router)
	want := map[string]string{
		"GET /api/v1/server/administration/branding":                      "Read server branding settings",
		"PATCH /api/v1/server/administration/branding":                    "Update server branding settings",
		"GET /api/v1/server/administration/network":                       "Read network settings",
		"PATCH /api/v1/server/administration/network":                     "Update network settings",
		"GET /api/v1/server/administration/network/geoip":                 "Read GeoIP policy settings",
		"PATCH /api/v1/server/administration/network/geoip":               "Update GeoIP policy settings",
		"POST /api/v1/server/administration/network/geoip/update":         "Refresh the GeoIP database",
		"GET /api/v1/server/administration/web/robots":                    "Read robots.txt settings",
		"PATCH /api/v1/server/administration/web/robots":                  "Update robots.txt settings",
		"GET /api/v1/server/administration/web/robots/preview":            "Preview robots.txt output",
		"GET /api/v1/server/administration/web/security":                  "Read security.txt settings",
		"PATCH /api/v1/server/administration/web/security":                "Update security.txt settings",
		"GET /api/v1/server/administration/web/security/preview":          "Preview security.txt output",
		"GET /api/v1/server/administration/url/settings":                  "Read URL detection settings",
		"PATCH /api/v1/server/administration/url/settings":                "Update URL detection settings",
		"GET /api/v1/server/administration/web":                           "Read web settings",
		"PATCH /api/v1/server/administration/web":                         "Update web settings",
		"GET /api/v1/server/administration/web/well-known":                "Read well-known entry settings",
		"GET /api/v1/server/administration/web/well-known/preview/{name}": "Preview a well-known entry",
		"GET /api/v1/server/administration/announcements":                 "Read announcement settings",
		"PATCH /api/v1/server/administration/announcements":               "Update announcement settings",
		"GET /api/v1/server/administration/footer":                        "Read footer settings",
		"PATCH /api/v1/server/administration/footer":                      "Update footer settings",
	}
	for _, route := range srv.routeRegistry.Routes() {
		key := route.Method + " " + route.Path
		summary, ok := want[key]
		if !ok {
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "operator" || route.Listed || route.Internal || route.Summary != summary {
			t.Errorf("admin configuration route %q metadata = %+v", key, route)
		}
		if !slices.Contains(patterns, key) {
			t.Errorf("registered mux is missing route pattern %q", key)
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("admin configuration route %q is absent from RouteRegistry", key)
	}
}

func TestAdminMetricsPrivacySSLAndEmailRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]string{
		"GET /api/v1/server/administration/metrics":                         "Read metrics settings",
		"PATCH /api/v1/server/administration/metrics":                       "Update metrics settings",
		"GET /api/v1/server/administration/ssl":                             "Read SSL settings",
		"PATCH /api/v1/server/administration/ssl":                           "Update SSL settings",
		"POST /api/v1/server/administration/ssl/renew":                      "Force renewal of an app-managed certificate",
		"GET /api/v1/server/administration/ssl/dns-credentials":             "Read DNS-01 credential status",
		"PATCH /api/v1/server/administration/ssl/dns-credentials":           "Update DNS-01 credentials",
		"GET /api/v1/server/administration/privacy":                         "Read privacy settings",
		"PATCH /api/v1/server/administration/privacy":                       "Update privacy settings",
		"GET /api/v1/server/administration/email":                           "Read email settings",
		"PATCH /api/v1/server/administration/email":                         "Update email settings",
		"POST /api/v1/server/administration/email/test":                     "Send a test email",
		"GET /api/v1/server/administration/email/templates":                 "List email templates",
		"GET /api/v1/server/administration/email/templates/{name}":          "Read an email template",
		"PUT /api/v1/server/administration/email/templates/{name}":          "Update an email template",
		"POST /api/v1/server/administration/email/templates/{name}/reset":   "Reset an email template",
		"POST /api/v1/server/administration/email/templates/{name}/preview": "Preview an email template",
		"POST /api/v1/server/administration/email/templates/{name}/test":    "Send a rendered email template test",
	}
	patterns := registeredPatterns(srv.router)
	for _, route := range srv.routeRegistry.Routes() {
		key := route.Method + " " + route.Path
		summary, ok := want[key]
		if !ok {
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "operator" || route.Listed || route.Internal || route.Summary != summary {
			t.Errorf("admin configuration route %q metadata = %+v", key, route)
		}
		if !slices.Contains(patterns, key) {
			t.Errorf("registered mux is missing route pattern %q", key)
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("admin configuration route %q is absent from RouteRegistry", key)
	}
}

func TestSetupAPIRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	adminSetup := "/api/v1/server/administration/setup"
	want := map[string]string{
		"GET " + adminSetup:                              "Read setup wizard progress",
		"POST " + adminSetup + "/verify":                 "Verify the setup token",
		"POST " + adminSetup + "/account":                "Create the initial administrator account",
		"POST " + adminSetup + "/recovery":               "Recover the primary administrator account",
		"POST " + adminSetup + "/token":                  "Create the initial administrator token",
		"POST " + adminSetup + "/config":                 "Save initial server configuration",
		"POST " + adminSetup + "/security":               "Save initial security settings",
		"POST " + adminSetup + "/totp/setup":             "Start setup two-factor enrollment",
		"POST " + adminSetup + "/totp/verify":            "Verify setup two-factor enrollment",
		"POST " + adminSetup + "/totp/recovery-keys/ack": "Acknowledge setup recovery keys",
		"POST " + adminSetup + "/services":               "Configure initial server services",
		"POST " + adminSetup + "/complete":               "Complete the setup wizard",
	}
	patterns := registeredPatterns(srv.router)
	for _, route := range srv.routeRegistry.Routes() {
		key := route.Method + " " + route.Path
		summary, ok := want[key]
		if !ok {
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "setup" || route.Listed || route.Internal || route.Summary != summary {
			t.Errorf("setup route %q metadata = %+v", key, route)
		}
		if !slices.Contains(patterns, key) {
			t.Errorf("registered mux is missing route pattern %q", key)
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("setup route %q is absent from RouteRegistry", key)
	}
	for _, routes := range [][]Route{srv.routeRegistry.OpenAPIRoutes(), srv.routeRegistry.MCPRoutes()} {
		for _, route := range routes {
			if strings.HasPrefix(route.Path, adminSetup) {
				t.Errorf("setup route %q is visible in OpenAPI or MCP", route.Path)
			}
		}
	}
}

func TestAuthenticationActionRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]struct {
		kind   string
		listed bool
	}{
		"POST /server/auth/passkey/challenge":        {kind: string(RouteClassPage)},
		"POST /server/auth/passkey/verify":           {kind: string(RouteClassPage)},
		"POST /api/v1/server/auth/passkey/challenge": {kind: string(RouteClassAPI), listed: true},
		"POST /api/v1/server/auth/passkey/verify":    {kind: string(RouteClassAPI), listed: true},
		"POST /api/v1/server/auth/2fa":               {kind: string(RouteClassAPI), listed: true},
		"POST /api/v1/server/auth/recovery/use":      {kind: string(RouteClassAPI), listed: true},
	}
	patterns := registeredPatterns(srv.router)
	for _, route := range srv.routeRegistry.Routes() {
		key := route.Method + " " + route.Path
		wantRoute, ok := want[key]
		if !ok {
			continue
		}
		if route.Kind != wantRoute.kind || route.Auth != "none" || route.Listed != wantRoute.listed || route.Internal || route.Summary == "" {
			t.Errorf("authentication action route %q metadata = %+v", key, route)
		}
		if !slices.Contains(patterns, key) {
			t.Errorf("registered mux is missing route pattern %q", key)
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("authentication action route %q is absent from RouteRegistry", key)
	}
	for _, route := range srv.routeRegistry.MCPRoutes() {
		if strings.Contains(route.Path, "/server/auth/") {
			t.Errorf("credential route %q is visible as an MCP tool", route.Path)
		}
	}
}

func TestAgentBinaryRoutesUseScopedRouteRegistryPaths(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]string{
		"GET /api/v1/server/administration/agents/agent/binaries/{project_name}-agent-{os}-{arch}": "GET /api/v1/server/administration/agents/agent/binaries/{filename}",
		"GET /api/v1/users/agents/agent/binaries/{project_name}-agent-{os}-{arch}":                 "GET /api/v1/users/agents/agent/binaries/{filename}",
	}
	patterns := registeredPatterns(srv.router)
	for _, route := range srv.routeRegistry.Routes() {
		key := route.Method + " " + route.Path
		pattern, ok := want[key]
		if !ok {
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "token" || !route.Listed || route.Internal || route.Binary != "application/octet-stream" {
			t.Errorf("agent binary route %q metadata = %+v", key, route)
		}
		if !slices.Contains(patterns, pattern) {
			t.Errorf("registered mux is missing scoped binary pattern %q", pattern)
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("agent binary route %q is absent from RouteRegistry", key)
	}
}

func TestJenkinsCompatibilityDiscoveryRequiresAuthenticatedUser(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	registered := make(map[string]Route, 2)
	for _, route := range srv.routeRegistry.Routes() {
		if route.Path == "/api/json" {
			registered[route.Method] = route
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		route, ok := registered[method]
		if !ok || route.Kind != string(RouteClassAPI) || route.Auth != "owner" || route.Listed || route.Internal {
			t.Errorf("Jenkins discovery %s route = %+v, exists=%t", method, route, ok)
		}
	}
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/json", nil))
	if response.Code != http.StatusUnauthorized {
		t.Errorf("anonymous Jenkins discovery = %d, want 401", response.Code)
	}
	owner, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "jenkins-owner", Email: "jenkins-owner@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.authManager.GenerateToken(owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		request := httptest.NewRequest(method, "/api/json", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"useSecurity": true`) {
			t.Errorf("authenticated Jenkins discovery %s = %d %q", method, response.Code, response.Body.String())
		}
	}
	request := httptest.NewRequest(http.MethodDelete, "/api/json", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("unsupported Jenkins discovery method = %d Allow=%q", response.Code, response.Header().Get("Allow"))
	}
}

func newRouterIntegrationServerWithUsers(t *testing.T, usersEnabled bool) *Server {
	registrationMode := "open"
	return newRouterIntegrationServerWithOptions(t, usersEnabled, registrationMode)
}

func newRouterIntegrationServerWithOptions(t *testing.T, usersEnabled bool, registrationMode string) *Server {
	return newRouterIntegrationServerWithOptionsAndDSN(t, usersEnabled, registrationMode, "")
}

func newRouterIntegrationServerWithOptionsAndDSN(t *testing.T, usersEnabled bool, registrationMode, dsn string) *Server {
	t.Helper()
	previousLogOutput := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(previousLogOutput) })

	base := filepath.Join(os.TempDir(), paths.ProjectOrg)
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(base, paths.InternalName+"-router-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	for key, value := range map[string]string{
		"CONFIG_DIR":   filepath.Join(root, "config"),
		"DATA_DIR":     filepath.Join(root, "data"),
		"CACHE_DIR":    filepath.Join(root, "cache"),
		"LOG_DIR":      filepath.Join(root, "logs"),
		"BACKUP_DIR":   filepath.Join(root, "backups"),
		"DATABASE_DIR": filepath.Join(root, "database"),
	} {
		t.Setenv(key, value)
	}
	if dsn == "" {
		dsn = filepath.Join(root, "database", "tachyonci.db")
	}

	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type:        "sqlite",
		DSN:         dsn,
		MaxConns:    1,
		MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cfg := &config.Config{
		Server: config.ServerSettings{
			Host: "127.0.0.1", Port: 0, Mode: "test", Domain: "tachyonci.test", PublicOrigin: "http://tachyonci.test",
			ApplicationName: "TachyonCI test", Tagline: "Test service",
			AdminPath: "administration", APIVersion: "v1",
			RateLimit: config.RateLimitConfig{
				Read:        config.RateLimitClassConfig{Requests: 1_000_000, Window: time.Minute},
				Write:       config.RateLimitClassConfig{Requests: 1_000_000, Window: time.Minute},
				Health:      config.RateLimitClassConfig{Requests: 1_000_000, Window: time.Minute},
				GlobalBurst: 1_000_000,
			},
			UsersEnabled: usersEnabled, RegistrationMode: registrationMode,
			ContactPage: config.ContactPageConfig{Enabled: true},
			Contact:     config.ContactConfig{Security: config.ContactRoleConfig{Email: "security@tachyonci.test"}},
			Metrics:     config.MetricsConfig{Enabled: true, RootEnabled: true, Tokens: map[string]string{"prometheus": "prom-token", "grafana": "grafana-token", "loki": "loki-token"}},
			ReadTimeout: time.Second, WriteTimeout: time.Second, IdleTimeout: time.Second,
			Security: config.SecurityContactConfig{Expires: "2030-01-01T00:00:00Z"},
		},
		Database:      config.DatabaseConfig{Type: "sqlite", DSN: dsn, MaxConns: 1, MaxIdleConn: 1},
		EncryptionKey: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
	}
	srv, err := New(cfg, db)
	if err != nil {
		t.Fatalf("initialize test server: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("shutdown test server: %v", err)
		}
	})
	return srv
}

func TestConfiguredBaseURLMountsPagesAndAPIAndPrefixesRenderedLinks(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.BaseURL = "/mount"
	srv.refreshURLResolver()
	handler := srv.HTTPHandler()

	page := httptest.NewRecorder()
	pageRequest := httptest.NewRequest(http.MethodGet, "/mount/server/about", nil)
	pageRequest.Header.Set("Accept", "text/html")
	handler.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK {
		t.Fatalf("prefixed page status = %d", page.Code)
	}
	for _, required := range []string{`href="/mount/"`, `href="/mount/server/help"`, `href="/mount/static/`} {
		if !strings.Contains(page.Body.String(), required) {
			t.Errorf("prefixed page is missing %q", required)
		}
	}

	api := httptest.NewRecorder()
	handler.ServeHTTP(api, httptest.NewRequest(http.MethodGet, "/mount/api/v1/server/healthz", nil))
	if api.Code != http.StatusOK {
		t.Fatalf("prefixed health API status = %d: %s", api.Code, api.Body.String())
	}

	unprefixed := httptest.NewRecorder()
	handler.ServeHTTP(unprefixed, httptest.NewRequest(http.MethodGet, "/server/about", nil))
	if unprefixed.Code != http.StatusNotFound {
		t.Fatalf("unprefixed page status = %d, want 404", unprefixed.Code)
	}
}

func TestRemovedClusterGateAllowsRejoinAndBlocksApplicationPages(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	if err := writeClusterRemovalMarker(); err != nil {
		t.Fatalf("write cluster removal marker: %v", err)
	}
	srv.clusterRemoved.Store(clusterRemovalPending())
	if !srv.clusterRemoved.Load() {
		t.Fatal("cluster removal marker did not activate the request gate")
	}
	handler := srv.HTTPHandler()
	blocked := httptest.NewRecorder()
	handler.ServeHTTP(blocked, httptest.NewRequest(http.MethodGet, "/server/about", nil))
	if blocked.Code != http.StatusServiceUnavailable {
		t.Fatalf("application page status = %d, want 503", blocked.Code)
	}
	for _, request := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/server/auth/login", nil),
		httptest.NewRequest(http.MethodGet, "/server/administration/nodes/add", nil),
		httptest.NewRequest(http.MethodPost, "/server/administration/nodes/add/join", nil),
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code == http.StatusServiceUnavailable {
			t.Errorf("rejoin or health request %s was blocked: %s", request.URL.Path, response.Body.String())
		}
	}
	for _, request := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil),
		httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", nil),
		httptest.NewRequest(http.MethodGet, "/server/about", nil),
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusServiceUnavailable {
			t.Errorf("non-rejoin request %s status = %d, want 503", request.URL.Path, response.Code)
		}
	}
	if err := clearClusterRemovalMarker(); err != nil {
		t.Fatalf("clear cluster removal marker: %v", err)
	}
	srv.clusterRemoved.Store(clusterRemovalPending())
	if srv.clusterRemoved.Load() {
		t.Fatal("cluster removal gate stayed active after marker removal")
	}
}

func TestRouterPublicAndProtectedPageFlows(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	for _, tc := range []struct {
		path       string
		method     string
		status     int
		bodyHas    string
		bodyEmpty  bool
		redirectTo string
	}{
		{path: "/", method: http.MethodGet, status: http.StatusOK, bodyHas: "TachyonCI test"},
		{path: "/server", method: http.MethodGet, status: http.StatusMovedPermanently, redirectTo: "/server/about"},
		{path: "/server/about", method: http.MethodGet, status: http.StatusOK, bodyHas: "About"},
		{path: "/server/privacy", method: http.MethodGet, status: http.StatusOK, bodyHas: "Privacy"},
		{path: "/server/terms", method: http.MethodGet, status: http.StatusOK, bodyHas: "Terms"},
		{path: "/server/dpo", method: http.MethodGet, status: http.StatusOK, bodyHas: "Data Protection"},
		{path: "/server/contact", method: http.MethodGet, status: http.StatusOK, bodyHas: "Report"},
		{path: "/server/help", method: http.MethodGet, status: http.StatusOK, bodyHas: "Help"},
		{path: "/server/help/mcp", method: http.MethodGet, status: http.StatusOK, bodyHas: "MCP"},
		{path: "/server/preferences", method: http.MethodGet, status: http.StatusOK, bodyHas: "Preferences"},
		{path: "/server/auth/login", method: http.MethodGet, status: http.StatusOK, bodyHas: "Sign in"},
		{path: "/server/administration/setup", method: http.MethodGet, status: http.StatusOK, bodyHas: "First-run setup"},
		{path: "/server/healthz", method: http.MethodGet, status: http.StatusOK, bodyHas: "status"},
		{path: "/readyz", method: http.MethodGet, status: http.StatusServiceUnavailable},
		{path: "/livez", method: http.MethodGet, status: http.StatusOK},
		{path: "/.well-known/security.txt", method: http.MethodGet, status: http.StatusOK, bodyHas: "Policy:"},
		{path: "/server/security", method: http.MethodGet, status: http.StatusOK, bodyHas: "Security"},
		{path: "/server/security/policy", method: http.MethodGet, status: http.StatusOK, bodyHas: "Safe harbor"},
		{path: "/server/security/thanks", method: http.MethodGet, status: http.StatusOK, bodyHas: "Security acknowledgments"},
		{path: "/api/v1/server/security", method: http.MethodGet, status: http.StatusOK, bodyHas: "contact_form"},
		{path: "/api/v1/server/security/policy", method: http.MethodGet, status: http.StatusOK, bodyHas: "## Scope"},
		{path: "/api/v1/server/security/thanks", method: http.MethodGet, status: http.StatusOK, bodyHas: "entries"},
		{path: "/manifest.json", method: http.MethodGet, status: http.StatusOK, bodyHas: "start_url"},
		{path: "/sw.js", method: http.MethodGet, status: http.StatusOK, bodyHas: "addEventListener('fetch'"},
		{path: "/static/css/common.css", method: http.MethodGet, status: http.StatusOK, bodyHas: "@layer reset"},
		{path: "/api/autodiscover", method: http.MethodGet, status: http.StatusOK, bodyHas: "current_version"},
		{path: "/api/autodiscover", method: http.MethodHead, status: http.StatusOK, bodyEmpty: true},
		{path: "/api/v1", method: http.MethodHead, status: http.StatusOK, bodyEmpty: true},
		{path: "/api/v1/server/swagger", method: http.MethodGet, status: http.StatusOK, bodyHas: "swagger"},
		{path: "/api/v1/server/swagger.yaml", method: http.MethodGet, status: http.StatusNotFound},
		{path: "/webhook", method: http.MethodPost, status: http.StatusNotFound},
		{path: "/api/v1/", method: http.MethodGet, status: http.StatusMovedPermanently, redirectTo: "/api/v1"},
		{path: "/api/v1/", method: http.MethodHead, status: http.StatusMovedPermanently, bodyEmpty: true, redirectTo: "/api/v1"},
		{path: "/api/v1/", method: http.MethodPost, status: http.StatusPermanentRedirect, redirectTo: "/api/v1"},
		{path: "/server/administration", method: http.MethodGet, status: http.StatusOK, bodyHas: "Verify the one-time setup token"},
		{path: "/server/administration/settings", method: http.MethodGet, status: http.StatusSeeOther, redirectTo: "/server/auth/login"},
		{path: "/server/administration/email/templates", method: http.MethodGet, status: http.StatusSeeOther, redirectTo: "/server/auth/login"},
		{path: "/missing", method: http.MethodGet, status: http.StatusNotFound},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			request := httptest.NewRequest(tc.method, tc.path, nil)
			response := httptest.NewRecorder()
			srv.server.Handler.ServeHTTP(response, request)
			if response.Code != tc.status {
				t.Fatalf("response status = %d, want %d; body=%q", response.Code, tc.status, response.Body.String())
			}
			if response.Header().Get("X-Build") != buildStamp() {
				t.Errorf("X-Build = %q, want %q", response.Header().Get("X-Build"), buildStamp())
			}
			if tc.redirectTo != "" && response.Header().Get("Location") != tc.redirectTo {
				t.Errorf("redirect = %q, want %q", response.Header().Get("Location"), tc.redirectTo)
			}
			if tc.bodyHas != "" && !contains(response.Body.String(), tc.bodyHas) {
				body := response.Body.String()
				if len(body) > 256 {
					body = body[:256]
				}
				t.Errorf("response body does not contain %q: %q", tc.bodyHas, body)
			}
			if tc.bodyEmpty && response.Body.Len() != 0 {
				t.Errorf("response body should be empty for %s %s: %q", tc.method, tc.path, response.Body.String())
			}
		})
	}
	adminPages := []string{
		"/server/administration/settings", "/server/administration/metrics", "/server/administration/nodes",
		"/server/administration/info", "/server/administration/pages/help", "/server/administration/users",
		"/server/administration/scheduler", "/server/administration/logs", "/server/administration/logs/audit",
		"/server/administration/email/templates",
	}
	for _, section := range adminSectionDefinitions {
		adminPages = append(adminPages, "/server/administration"+section.Path)
	}
	for _, path := range adminPages {
		t.Run("guest cannot access "+path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			response := httptest.NewRecorder()
			srv.server.Handler.ServeHTTP(response, request)
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
				t.Fatalf("GET %s without an administrator returned (%d, %q), want a login redirect", path, response.Code, response.Header().Get("Location"))
			}
		})
	}
	for _, path := range []string{
		"/api/v1/server/administration/scheduler", "/api/v1/server/administration/users",
		"/api/v1/server/administration/logs", "/api/v1/server/administration/logs/access",
		"/metrics", "/metrics/prometheus", "/metrics/grafana", "/metrics/loki",
		"/api/v1/server/metrics", "/api/v1/server/metrics/prometheus",
		"/api/v1/security/statistics", "/api/v1/security/config", "/api/v1/audit/status",
		"/api/v1/audit/config", "/api/v1/compliance/config", "/api/v1/compliance/modes", "/api/v1/compliance/preset",
		"/api/v1/server/administration/nodes",
	} {
		t.Run("unauthenticated API denied "+path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			response := httptest.NewRecorder()
			srv.server.Handler.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("GET %s status = %d, want unauthorized", path, response.Code)
			}
		})
	}

	t.Run("unauthenticated node-token generation is denied", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/tokens", nil)
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v1/server/administration/nodes/tokens status = %d, want unauthorized", response.Code)
		}
	})

	register := func(username, email string) string {
		body := `{"username":"` + username + `","email":"` + email + `","password":"correct-horse-battery"}`
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		if response.Code != http.StatusCreated {
			t.Fatalf("register %s status = %d, body=%s", username, response.Code, response.Body.String())
		}
		var session struct {
			Data struct {
				Token string `json:"token"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &session); err != nil {
			t.Fatalf("decode registration response: %v", err)
		}
		if session.Data.Token == "" {
			t.Fatalf("register %s returned no API session token", username)
		}
		return session.Data.Token
	}
	requestWithToken := func(method, path, body, token string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		return response
	}

	if err := srv.userService.SetDefaultRole("admin"); err != nil {
		t.Fatal(err)
	}
	ownerToken := register("project-owner", "owner@example.test")
	otherToken := register("project-reader", "reader@example.test")
	if response := requestWithToken(http.MethodGet, "/api/v1/users", "", ownerToken); response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/users status = %d, body=%s", response.Code, response.Body.String())
	}
	if response := requestWithToken(http.MethodGet, "/api/v1/users/me", "", ownerToken); response.Code != http.StatusNotFound {
		t.Fatalf("unlisted GET /api/v1/users/me status = %d, want 404", response.Code)
	}
	projectBody := `{"name":"sample-project","repository_url":"https://example.test/team/sample-project.git","auto_detect":true}`
	created := requestWithToken(http.MethodPost, "/api/v1/projects", projectBody, ownerToken)
	if created.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/projects status = %d, body=%s", created.Code, created.Body.String())
	}
	var project struct {
		OK   bool `json:"ok"`
		Data struct {
			ID int `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &project); err != nil || !project.OK || project.Data.ID < 1 {
		t.Fatalf("created project response = %s, error = %v", created.Body.String(), err)
	}
	projectPath := "/api/v1/projects/" + strconv.Itoa(project.Data.ID)
	if response := requestWithToken(http.MethodGet, projectPath, "", ownerToken); response.Code != http.StatusOK {
		t.Fatalf("owner GET %s status = %d, body=%s", projectPath, response.Code, response.Body.String())
	}
	unknownPipeline := requestWithToken(http.MethodGet, projectPath+"/pipelines/unregistered", "", ownerToken)
	if unknownPipeline.Code != http.StatusNotFound {
		t.Fatalf("GET unknown pipeline status = %d, want 404; body=%s", unknownPipeline.Code, unknownPipeline.Body.String())
	}
	unsupportedArtifactMethod := requestWithToken(http.MethodPost, "/api/v1/builds/1/artifacts", "{}", ownerToken)
	if unsupportedArtifactMethod.Code != http.StatusMethodNotAllowed || !strings.HasPrefix(unsupportedArtifactMethod.Header().Get("Content-Type"), "application/json") || !strings.Contains(unsupportedArtifactMethod.Body.String(), `"ok":false`) {
		t.Fatalf("POST build artifacts response = %d %q %s, want JSON method-not-allowed envelope", unsupportedArtifactMethod.Code, unsupportedArtifactMethod.Header().Get("Content-Type"), unsupportedArtifactMethod.Body.String())
	}
	if response := requestWithToken(http.MethodGet, projectPath, "", otherToken); response.Code != http.StatusNotFound {
		t.Fatalf("non-owner GET %s status = %d, want not found; body=%s", projectPath, response.Code, response.Body.String())
	}
	if response := requestWithToken(http.MethodGet, "/api/v1/projects", "", ownerToken); response.Code != http.StatusOK {
		t.Fatalf("owner GET /api/v1/projects status = %d, body=%s", response.Code, response.Body.String())
	}
}

func TestUserFeatureDisabledPagesAreNotMounted(t *testing.T) {
	srv := newRouterIntegrationServerWithUsers(t, false)
	srv.config.Server.ContactPage.Enabled = false
	for _, path := range []string{
		"/server/auth/register",
		"/server/auth/activate/example-token",
		"/server/auth/verify/example-code",
		"/server/auth/invite/user/example-code",
		"/users",
		"/users/tokens",
		"/users/infrastructure",
		"/users/budgets",
		"/users/agents",
		"/projects",
		"/server/contact",
		"/healthz",
	} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			response := httptest.NewRecorder()
			srv.server.Handler.ServeHTTP(response, request)
			if response.Code != http.StatusNotFound {
				t.Fatalf("GET %s returned %d, want 404; body=%q", path, response.Code, response.Body.String())
			}
			if _, registered := registeredServerPage(path, srv.config); registered {
				t.Errorf("disabled page %s remains in the global page registry", path)
			}
		})
	}
	setupToken := srv.TakeSetupTokenForConsole()
	account, err := srv.adminService.CreatePrimary(context.Background(), setupToken, admin.CreateRequest{
		Username: "steward", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create administrator for disabled user-page checks: %v", err)
	}
	adminSession, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatalf("generate administrator session: %v", err)
	}
	for _, path := range []string{
		"/server/administration/users",
		"/server/administration/moderation/users",
		"/server/administration/users/invites",
	} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: adminSession})
			response := httptest.NewRecorder()
			srv.server.Handler.ServeHTTP(response, request)
			if response.Code != http.StatusNotFound {
				t.Fatalf("GET %s returned %d, want 404; body=%q", path, response.Code, response.Body.String())
			}
			if _, registered := registeredServerPage(path, srv.config); registered {
				t.Errorf("disabled admin page %s remains in the global page registry", path)
			}
		})
	}
}

func TestRegistrationClosedPageIsNotMounted(t *testing.T) {
	srv := newRouterIntegrationServerWithOptions(t, true, "private")
	request := httptest.NewRequest(http.MethodGet, "/server/auth/register", nil)
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("GET closed registration page returned %d, want 404; body=%q", response.Code, response.Body.String())
	}
	if _, registered := registeredServerPage("/server/auth/register", srv.config); registered {
		t.Fatal("closed registration page remains in the global page registry")
	}
}

func TestSetupBrowserPostUsesCSRFProtectedWebRoute(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	setupToken := srv.TakeSetupTokenForConsole()
	verify := httptest.NewRequest(http.MethodPost, "/server/administration/setup", strings.NewReader("setup_token="+setupToken))
	verify.Header.Set("Accept", "text/html")
	verify.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	verified := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(verified, verify)
	if verified.Code != http.StatusOK || !strings.Contains(verified.Body.String(), `action="/server/administration/setup/account"`) {
		t.Fatalf("initial setup token POST returned %d, account form present=%t", verified.Code, strings.Contains(verified.Body.String(), `action="/server/administration/setup/account"`))
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/setup/account", strings.NewReader("setup_token="+setupToken))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("setup form POST without CSRF token returned %d, want %d", response.Code, http.StatusForbidden)
	}
}

func TestVersionedProviderWebhookRouteUsesSignatureValidation(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	registered := false
	for _, route := range srv.routeRegistry.Routes() {
		if route.Method == http.MethodPost && route.Path == "/api/v1/webhooks/{provider}" {
			registered = route.Kind == string(RouteClassAPI) && route.Auth == "none" && route.Listed && !route.Internal
			break
		}
	}
	if !registered {
		t.Fatal("provider webhook route is missing or has invalid API registry metadata")
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", strings.NewReader(`{"zen":"test"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-GitHub-Event", "ping")
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || response.Body.Len() != 0 {
		t.Fatalf("versioned webhook response = %d %q, want empty 401", response.Code, response.Body.String())
	}
}

func TestRouterUserAPITokenLifecycleAndScopes(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	register := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(`{"username":"token-user","email":"token@example.test","password":"correct-horse-battery"}`))
	register.Header.Set("Content-Type", "application/json")
	registered := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(registered, register)
	if registered.Code != http.StatusCreated {
		t.Fatalf("register status = %d body %s", registered.Code, registered.Body.String())
	}
	var session struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(registered.Body.Bytes(), &session); err != nil || session.Data.Token == "" {
		t.Fatalf("registration response = %s err=%v", registered.Body.String(), err)
	}
	request := func(method, path, body, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(w, r)
		return w
	}
	created := request(http.MethodPost, "/api/v1/users/tokens", `{"name":"readonly","scope":"read"}`, session.Data.Token)
	if created.Code != http.StatusCreated {
		t.Fatalf("create token = %d %s", created.Code, created.Body.String())
	}
	var result struct {
		Data struct {
			ID     int64  `json:"id"`
			Token  string `json:"token"`
			Prefix string `json:"token_prefix"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &result); err != nil || result.Data.ID < 1 || !strings.HasPrefix(result.Data.Token, "usr_") || result.Data.Prefix == "" {
		t.Fatalf("created token response = %s err=%v", created.Body.String(), err)
	}
	if list := request(http.MethodGet, "/api/v1/users/tokens", "", session.Data.Token); list.Code != http.StatusOK || strings.Contains(list.Body.String(), result.Data.Token) {
		t.Fatalf("token list = %d %s", list.Code, list.Body.String())
	}
	if detail := request(http.MethodGet, "/api/v1/users/tokens/"+strconv.FormatInt(result.Data.ID, 10), "", session.Data.Token); detail.Code != http.StatusOK || strings.Contains(detail.Body.String(), result.Data.Token) {
		t.Fatalf("token detail = %d %s", detail.Code, detail.Body.String())
	}
	if denied := request(http.MethodPost, "/api/v1/projects", `{"name":"blocked","repository_url":"https://example.test/blocked.git"}`, result.Data.Token); denied.Code != http.StatusForbidden {
		t.Fatalf("read token write status = %d body=%s", denied.Code, denied.Body.String())
	}
	writeToken := request(http.MethodPost, "/api/v1/users/tokens", `{"name":"writer","scope":"read-write"}`, session.Data.Token)
	var writer struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if writeToken.Code != http.StatusCreated || json.Unmarshal(writeToken.Body.Bytes(), &writer) != nil || writer.Data.Token == "" {
		t.Fatalf("create read-write token = %d %s", writeToken.Code, writeToken.Body.String())
	}
	if escalated := request(http.MethodPost, "/api/v1/users/tokens", `{"name":"escalated","scope":"global"}`, writer.Data.Token); escalated.Code != http.StatusForbidden {
		t.Fatalf("read-write token scope escalation status = %d body=%s", escalated.Code, escalated.Body.String())
	}
	if revoked := request(http.MethodDelete, "/api/v1/users/tokens/"+strconv.FormatInt(result.Data.ID, 10), "", session.Data.Token); revoked.Code != http.StatusNoContent {
		t.Fatalf("revoke token = %d %s", revoked.Code, revoked.Body.String())
	}
	if denied := request(http.MethodGet, "/api/v1/users/tokens", "", result.Data.Token); denied.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token authentication = %d %s", denied.Code, denied.Body.String())
	}
}

func TestRegisteredServerPagesRenderConformingHTML(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.Email.Enabled = true
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), &audit.Config{Enabled: true})
	jobs, err := scheduler.NewWithDatabase(srv.db, scheduler.Options{NodeID: "page-conformance-test"})
	if err != nil {
		t.Fatalf("initialize scheduler page: %v", err)
	}
	srv.SetScheduler(jobs)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := jobs.Close(ctx); err != nil {
			t.Errorf("close scheduler: %v", err)
		}
	})
	setupToken := srv.TakeSetupTokenForConsole()
	account, err := srv.adminService.CreatePrimary(context.Background(), setupToken, admin.CreateRequest{
		Username: "steward", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create test administrator: %v", err)
	}
	adminSession, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatalf("generate administrator session: %v", err)
	}
	pageUser, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{Username: "page-owner", Email: "page-owner@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatalf("create page test user: %v", err)
	}
	userSession, err := srv.authManager.GenerateToken(pageUser)
	if err != nil {
		t.Fatalf("generate page test user session: %v", err)
	}

	pages := []string{
		"/server/about", "/server/privacy", "/server/terms", "/server/dpo", "/server/contact",
		"/server/auth/password/forgot", "/server/auth/username/forgot",
		"/server/auth/login", "/users", "/users/tokens", "/users/agents",
		"/users/infrastructure", "/users/budgets", "/users/settings", "/users/settings/privacy", "/users/settings/appearance", "/users/settings/email", "/users/security",
		"/users/security/sessions", "/users/security/passkeys", "/users/security/recovery", "/server/administration", "/server/administration/settings",
		"/server/administration/metrics", "/server/administration/info", "/server/administration/pages/help",
		"/server/administration/email/templates",
		"/server/administration/users", "/server/administration/scheduler", "/server/administration/agents",
		"/server/administration/steward/profile/security",
		"/server/administration/logs", "/server/administration/logs/audit",
	}
	for _, page := range serverPageRegistry {
		if pageRegistryEnabled(page, srv.config) {
			switch page.Path {
			case "/server/auth/password/change-required", "/server/auth/password/reset/{token}", "/server/auth/2fa", "/server/security/report/{tracking_id}":
				continue
			}
			pages = append(pages, page.Path)
		}
	}
	for _, section := range adminSectionDefinitions {
		pages = append(pages, "/server/administration"+section.Path)
	}
	for _, page := range pages {
		t.Run(page, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, page, nil)
			request.Header.Set("Accept", "text/html")
			if strings.HasPrefix(page, "/server/administration") {
				request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: adminSession})
			}
			if strings.HasPrefix(page, "/users/") || page == "/users" {
				request.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: userSession})
			}
			response := httptest.NewRecorder()
			srv.server.Handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, body=%q", page, response.Code, response.Body.String())
			}
			if !strings.HasPrefix(response.Header().Get("Content-Type"), "text/html") {
				t.Errorf("GET %s Content-Type = %q, want HTML", page, response.Header().Get("Content-Type"))
			}
			body := response.Body.String()
			if got := strings.Count(body, "<main"); got != 1 {
				t.Errorf("GET %s has %d main landmarks, want one", page, got)
			}
			if got := strings.Count(body, "<h1"); got != 1 {
				t.Errorf("GET %s has %d h1 headings, want one", page, got)
			}
			if !strings.Contains(body, `<main id="main-content"`) {
				t.Errorf("GET %s has no main-content landmark", page)
			}
			if !regexp.MustCompile(`<h1[^>]*class="[^"]*page-title`).MatchString(body) {
				t.Errorf("GET %s h1 is missing the shared page-title class", page)
			}
			if regexp.MustCompile(`(?i)\sstyle\s*=|\son[a-z]+\s*=`).MatchString(body) {
				t.Errorf("GET %s contains inline styles or event handlers", page)
			}
			if regexp.MustCompile(`(?is)<style\b`).MatchString(body) {
				t.Errorf("GET %s contains a style element", page)
			}
			for _, script := range regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`).FindAllStringSubmatch(body, -1) {
				if strings.TrimSpace(script[2]) != "" && !regexp.MustCompile(`(?i)type\s*=\s*["']application/ld\+json["']`).MatchString(script[1]) {
					t.Errorf("GET %s contains an inline executable script: attrs=%q body=%q", page, script[1], script[2])
				}
			}
			if got := strings.Count(body, `id="main-content"`); got != 1 {
				t.Errorf("GET %s has %d main-content skip-link targets, want one", page, got)
			}
			navigationTarget := `id="navigation"`
			if strings.Contains(body, `href="#admin-nav"`) {
				navigationTarget = `id="admin-nav"`
			}
			if got := strings.Count(body, navigationTarget); got != 1 {
				t.Errorf("GET %s has %d navigation skip-link targets %s, want one", page, got, navigationTarget)
			}
			breadcrumbLinks := regexp.MustCompile(`(?is)<nav\b[^>]*class="[^"]*breadcrumb[^"]*"[^>]*>(.*?)</nav>`).FindAllStringSubmatch(body, -1)
			wantBreadcrumb := ""
			if strings.HasPrefix(page, "/users/settings/") {
				wantBreadcrumb = "/users/settings"
			} else if strings.HasPrefix(page, "/server/preferences/") {
				wantBreadcrumb = "/server/preferences"
			} else if strings.HasPrefix(page, "/server/help/") {
				wantBreadcrumb = "/server/help"
			} else if strings.HasPrefix(page, "/users/security/") {
				wantBreadcrumb = "/users/security"
			}
			if wantBreadcrumb == "" && len(breadcrumbLinks) != 0 || wantBreadcrumb != "" && len(breadcrumbLinks) != 1 {
				t.Errorf("GET %s has %d breadcrumbs, want %d", page, len(breadcrumbLinks), map[bool]int{true: 1, false: 0}[wantBreadcrumb != ""])
			} else if wantBreadcrumb != "" && !strings.Contains(breadcrumbLinks[0][1], `href="`+wantBreadcrumb+`"`) {
				t.Errorf("GET %s breadcrumb does not link to hub %s", page, wantBreadcrumb)
			}
			if page == "/server/help" {
				assertHubRegistryLinks(t, body, "/server/help", "more-help", srv.config)
			}
			if page == "/server/preferences" {
				assertHubRegistryLinks(t, body, "/server/preferences", "more-preferences", srv.config)
			}
			tablePattern := regexp.MustCompile(`(?is)<table\b.*?</table>`)
			for _, table := range tablePattern.FindAllStringIndex(body, -1) {
				previousWrapper := strings.LastIndex(body[:table[0]], "<div")
				wrapperMarkup := ""
				if previousWrapper >= 0 {
					wrapperMarkup = body[previousWrapper:table[0]]
				}
				tableMarkup := body[table[0]:table[1]]
				if !strings.Contains(wrapperMarkup, "table-wrapper") || !regexp.MustCompile(`(?is)<thead\b`).MatchString(tableMarkup) {
					t.Errorf("GET %s has a table without the shared wrapper or a thead", page)
					break
				}
			}
			for _, imageTag := range regexp.MustCompile(`(?is)<img\b[^>]*>`).FindAllString(body, -1) {
				if !regexp.MustCompile(`(?i)\balt\s*=`).MatchString(imageTag) {
					t.Errorf("GET %s has an image without alt text: %s", page, imageTag)
				}
			}
			for _, control := range regexp.MustCompile(`(?is)<(?:input|select|textarea)\b[^>]*>`).FindAllString(body, -1) {
				if regexp.MustCompile(`(?i)\btype\s*=\s*"hidden"`).MatchString(control) || regexp.MustCompile(`(?i)\btype\s*=\s*"(?:submit|button|reset)"`).MatchString(control) {
					continue
				}
				idMatch := regexp.MustCompile(`(?i)\bid\s*=\s*"([^"]+)"`).FindStringSubmatch(control)
				if regexp.MustCompile(`(?i)\baria-(?:label|labelledby)\s*=`).MatchString(control) {
					continue
				}
				associated := len(idMatch) >= 2 && strings.Contains(body, `for="`+idMatch[1]+`"`)
				if !associated {
					wrapped := regexp.MustCompile(`(?is)<label\b[^>]*>.*?` + regexp.QuoteMeta(control) + `.*?</label>`)
					associated = wrapped.MatchString(body)
				}
				if !associated {
					t.Errorf("GET %s has a form control without an associated label: %s", page, control)
				}
			}
			for _, form := range regexp.MustCompile(`(?is)<form\b.*?</form>`).FindAllString(body, -1) {
				if regexp.MustCompile(`(?i)\bmethod\s*=\s*"post"`).MatchString(form) && !regexp.MustCompile(`(?i)name\s*=\s*"csrf_token"`).MatchString(form) {
					t.Errorf("GET %s has a POST form without a CSRF token", page)
				}
			}
			skip := strings.Index(body, "Skip to main content")
			header := strings.Index(body, "<header")
			if skip < 0 || header >= 0 && skip > header {
				t.Errorf("GET %s does not put its main-content skip link before the header", page)
			}
		})
	}
	emailCSRF, err := srv.csrfManager.GenerateToken("admin:" + adminSession)
	if err != nil {
		t.Fatalf("generate SMTP settings CSRF token: %v", err)
	}
	emailForm := url.Values{
		"csrf_token": {emailCSRF}, "action": {"save"}, "host": {"smtp.example.test"}, "port": {"587"},
		"username": {"mailer"}, "password": {"mail-secret-for-test"}, "tls": {"starttls"},
		"from_name": {"TachyonCI"}, "from_email": {"mailer@example.test"},
	}
	emailRequest := httptest.NewRequest(http.MethodPost, "/server/administration/email", strings.NewReader(emailForm.Encode()))
	emailRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	emailRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: adminSession})
	emailRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: emailCSRF})
	emailResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(emailResponse, emailRequest)
	if emailResponse.Code != http.StatusSeeOther || emailResponse.Header().Get("Location") != "/server/administration/email?saved=1" {
		t.Fatalf("no-JavaScript SMTP settings form = %d, location %q, body=%s", emailResponse.Code, emailResponse.Header().Get("Location"), emailResponse.Body.String())
	}
	emailPageRequest := httptest.NewRequest(http.MethodGet, emailResponse.Header().Get("Location"), nil)
	emailPageRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: adminSession})
	emailPage := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(emailPage, emailPageRequest)
	if emailPage.Code != http.StatusOK || !strings.Contains(emailPage.Body.String(), "SMTP settings saved.") || strings.Contains(emailPage.Body.String(), "mail-secret-for-test") {
		t.Fatalf("SMTP settings post/redirect/get = %d: %s", emailPage.Code, emailPage.Body.String())
	}
	templatePost := func(action, saved string) *httptest.ResponseRecorder {
		t.Helper()
		token, err := srv.csrfManager.GenerateToken("admin:" + adminSession)
		if err != nil {
			t.Fatalf("generate email template CSRF token: %v", err)
		}
		form := url.Values{"csrf_token": {token}, "subject": {"Welcome"}, "body": {"Welcome to TachyonCI at {recipient_email}."}}
		path := "/server/administration/email/templates/welcome"
		if saved == "reset" {
			path += "/reset"
			form.Set("confirm", "welcome")
		}
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: adminSession})
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		return response
	}
	for _, tc := range []struct{ action, saved, notice string }{{"save", "1", "Email template saved."}, {"reset", "reset", "Default email template restored."}} {
		response := templatePost(tc.action, tc.saved)
		location := "/server/administration/email/templates?name=welcome&saved=" + tc.saved
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != location {
			t.Fatalf("email template %s = %d, location %q, body=%s", tc.action, response.Code, response.Header().Get("Location"), response.Body.String())
		}
		request := httptest.NewRequest(http.MethodGet, location, nil)
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: adminSession})
		page := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(page, request)
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), tc.notice) {
			t.Fatalf("email template %s redirect page = %d: %s", tc.action, page.Code, page.Body.String())
		}
	}
	settingsCSRF, err := srv.csrfManager.GenerateToken("user:" + userSession)
	if err != nil {
		t.Fatalf("generate user settings CSRF token: %v", err)
	}
	settingsForm := url.Values{
		"csrf_token": {settingsCSRF}, "display_name": {"Page test"}, "bio": {""},
		"location": {""}, "website": {""}, "timezone": {""},
	}
	settingsRequest := httptest.NewRequest(http.MethodPost, "/users/settings", strings.NewReader(settingsForm.Encode()))
	settingsRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	settingsRequest.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: userSession})
	settingsRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: settingsCSRF})
	settingsResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(settingsResponse, settingsRequest)
	if settingsResponse.Code != http.StatusSeeOther || settingsResponse.Header().Get("Location") != "/users/settings?saved=1" {
		t.Fatalf("no-JavaScript settings form = %d, location %q, body=%s", settingsResponse.Code, settingsResponse.Header().Get("Location"), settingsResponse.Body.String())
	}
	securityPageRequest := httptest.NewRequest(http.MethodGet, "/users/security/2fa", nil)
	securityPageRequest.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: userSession})
	securityPage := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(securityPage, securityPageRequest)
	if securityPage.Code != http.StatusOK || !strings.Contains(securityPage.Body.String(), "Two-factor authentication") {
		t.Fatalf("two-factor settings page = %d: %s", securityPage.Code, securityPage.Body.String())
	}
	passwordCSRF, err := srv.csrfManager.GenerateToken("user:" + userSession)
	if err != nil {
		t.Fatalf("generate password form CSRF token: %v", err)
	}
	passwordForm := url.Values{"csrf_token": {passwordCSRF}, "current_password": {"correct-horse-battery"}, "new_password": {"correct-horse-staple"}}
	passwordRequest := httptest.NewRequest(http.MethodPost, "/users/security", strings.NewReader(passwordForm.Encode()))
	passwordRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	passwordRequest.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: userSession})
	passwordRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: passwordCSRF})
	passwordResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(passwordResponse, passwordRequest)
	if passwordResponse.Code != http.StatusSeeOther || passwordResponse.Header().Get("Location") != "/users/security?password=updated" {
		t.Fatalf("no-JavaScript password form = %d, location %q, body=%s", passwordResponse.Code, passwordResponse.Header().Get("Location"), passwordResponse.Body.String())
	}

	currentSession, err := srv.authManager.GenerateToken(pageUser)
	if err != nil {
		t.Fatalf("create current browser session for sessions page: %v", err)
	}
	otherSession, err := srv.authManager.GenerateToken(pageUser)
	if err != nil {
		t.Fatalf("create other browser session: %v", err)
	}
	otherClaims, err := srv.authManager.ValidateToken(otherSession)
	if err != nil {
		t.Fatalf("read other browser session claims: %v", err)
	}
	sessionPageRequest := httptest.NewRequest(http.MethodGet, "/users/security/sessions", nil)
	sessionPageRequest.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: currentSession})
	sessionPage := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(sessionPage, sessionPageRequest)
	if sessionPage.Code != http.StatusOK || !strings.Contains(sessionPage.Body.String(), "This session") || !strings.Contains(sessionPage.Body.String(), "Other session") {
		t.Fatalf("browser session list page = %d: %s", sessionPage.Code, sessionPage.Body.String())
	}
	sessionCSRF, err := srv.csrfManager.GenerateToken("user:" + currentSession)
	if err != nil {
		t.Fatalf("generate session revoke CSRF token: %v", err)
	}
	sessionForm := url.Values{"csrf_token": {sessionCSRF}}
	sessionRequest := httptest.NewRequest(http.MethodPost, "/users/security/sessions/"+otherClaims.ID+"/revoke", strings.NewReader(sessionForm.Encode()))
	sessionRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sessionRequest.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: currentSession})
	sessionRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: sessionCSRF})
	sessionResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(sessionResponse, sessionRequest)
	if sessionResponse.Code != http.StatusSeeOther || sessionResponse.Header().Get("Location") != "/users/security/sessions?revoked=1" {
		t.Fatalf("no-JavaScript session revoke form = %d, location %q, body=%s", sessionResponse.Code, sessionResponse.Header().Get("Location"), sessionResponse.Body.String())
	}
	if _, err := srv.authManager.ValidateToken(otherSession); err == nil {
		t.Fatal("revoked browser session remained valid")
	}
	if _, err := srv.authManager.ValidateToken(currentSession); err != nil {
		t.Fatalf("revoking a different session ended the current session: %v", err)
	}
	currentClaims, err := srv.authManager.ValidateToken(currentSession)
	if err != nil {
		t.Fatalf("read current browser session claims: %v", err)
	}
	currentCSRF, err := srv.csrfManager.GenerateToken("user:" + currentSession)
	if err != nil {
		t.Fatalf("generate current session revoke CSRF token: %v", err)
	}
	selfForm := url.Values{"csrf_token": {currentCSRF}, "unexpected": {"value"}}
	selfRequest := httptest.NewRequest(http.MethodPost, "/users/security/sessions/"+currentClaims.ID+"/revoke", strings.NewReader(selfForm.Encode()))
	selfRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	selfRequest.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: currentSession})
	selfRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: currentCSRF})
	selfResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(selfResponse, selfRequest)
	if selfResponse.Code != http.StatusForbidden {
		t.Fatalf("session revoke with extra field = %d, want 403", selfResponse.Code)
	}
	selfForm.Del("unexpected")
	selfRequest = httptest.NewRequest(http.MethodPost, "/users/security/sessions/"+currentClaims.ID+"/revoke", strings.NewReader(selfForm.Encode()))
	selfRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	selfRequest.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: currentSession})
	selfRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: currentCSRF})
	selfResponse = httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(selfResponse, selfRequest)
	if selfResponse.Code != http.StatusSeeOther || selfResponse.Header().Get("Location") != "/server/auth/login" || selfResponse.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("current session revoke = %d, location %q, Clear-Site-Data %q", selfResponse.Code, selfResponse.Header().Get("Location"), selfResponse.Header().Get("Clear-Site-Data"))
	}
	if _, err := srv.authManager.ValidateToken(currentSession); err == nil {
		t.Fatal("revoked current browser session remained valid")
	}
	recoveryCSRF, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatalf("generate recovery form CSRF token: %v", err)
	}
	recoveryForm := url.Values{"csrf_token": {recoveryCSRF}, "email": {"unknown-recovery@example.test"}}
	recoveryRequest := httptest.NewRequest(http.MethodPost, "/server/auth/password/forgot", strings.NewReader(recoveryForm.Encode()))
	recoveryRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recoveryRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: recoveryCSRF})
	recoveryResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(recoveryResponse, recoveryRequest)
	if recoveryResponse.Code != http.StatusOK || !strings.Contains(recoveryResponse.Body.String(), "If an account matches that email address") {
		t.Fatalf("no-JavaScript password recovery form = %d: %s", recoveryResponse.Code, recoveryResponse.Body.String())
	}
	usernameCSRF, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatalf("generate username recovery CSRF token: %v", err)
	}
	usernameForm := url.Values{"csrf_token": {usernameCSRF}, "email": {"unknown-username@example.test"}}
	usernameRequest := httptest.NewRequest(http.MethodPost, "/server/auth/username/forgot", strings.NewReader(usernameForm.Encode()))
	usernameRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	usernameRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: usernameCSRF})
	usernameResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(usernameResponse, usernameRequest)
	if usernameResponse.Code != http.StatusOK || !strings.Contains(usernameResponse.Body.String(), "If an account matches that email address") {
		t.Fatalf("no-JavaScript username recovery form = %d: %s", usernameResponse.Code, usernameResponse.Body.String())
	}
	resetCSRF, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatalf("generate password reset CSRF token: %v", err)
	}
	resetForm := url.Values{"csrf_token": {resetCSRF}, "new_password": {"strong-password-value"}}
	resetRequest := httptest.NewRequest(http.MethodPost, "/server/auth/password/reset/invalid-reset-token", strings.NewReader(resetForm.Encode()))
	resetRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resetRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: resetCSRF})
	resetResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(resetResponse, resetRequest)
	if resetResponse.Code != http.StatusBadRequest || !strings.Contains(resetResponse.Body.String(), "invalid or expired") {
		t.Fatalf("invalid password reset form = %d: %s", resetResponse.Code, resetResponse.Body.String())
	}
	verifyRequest := httptest.NewRequest(http.MethodGet, "/server/auth/verify/invalid-verification-token", nil)
	verifyResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(verifyResponse, verifyRequest)
	if verifyResponse.Code != http.StatusNotFound || !strings.Contains(verifyResponse.Body.String(), "invalid or expired") {
		t.Fatalf("invalid email verification link = %d: %s", verifyResponse.Code, verifyResponse.Body.String())
	}
}

func assertHubRegistryLinks(t *testing.T, body, prefix, sectionID string, cfg *config.Config) {
	t.Helper()
	sectionPattern := regexp.MustCompile(`(?is)<section\b[^>]*aria-labelledby="` + regexp.QuoteMeta(sectionID) + `"[^>]*>.*?</section>`)
	section := sectionPattern.FindString(body)
	if section == "" {
		t.Fatalf("hub %s does not render its registered links section %q", prefix, sectionID)
	}
	for _, page := range registeredHubPages(prefix, cfg, "en") {
		if count := strings.Count(section, `href="`+page.Path+`"`); count != 1 {
			t.Errorf("hub %s lists registered page %s %d times, want once", prefix, page.Path, count)
		}
	}
}

func TestEveryContractAPIRouteAcceptsItsDocumentedMethod(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.URLDomains = []string{"tachyonci.test"}
	srv.config.Server.PublicOrigin = ""
	srv.refreshURLResolver()
	if err := os.MkdirAll(paths.LogDir(), 0o700); err != nil {
		t.Fatalf("initialize log directory route fixture: %v", err)
	}
	ctx := context.Background()
	jobs, err := scheduler.NewWithDatabase(srv.db, scheduler.Options{NodeID: "contract-route-test"})
	if err != nil {
		t.Fatalf("initialize scheduler route fixture: %v", err)
	}
	srv.SetScheduler(jobs)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := jobs.Close(ctx); err != nil {
			t.Errorf("close scheduler route fixture: %v", err)
		}
	})
	setupToken := srv.TakeSetupTokenForConsole()
	operator, err := srv.adminService.CreatePrimary(ctx, setupToken, admin.CreateRequest{
		Username: "route-operator", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	adminToken, err := srv.adminService.CreateLoginAPIToken(ctx, operator.ID)
	if err != nil {
		t.Fatal(err)
	}
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "route-owner", Email: "routes@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	userToken, err := srv.userService.CreateLoginAPIToken(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	root := repositoryRootForDrift(t)
	routes, err := swagger.ReadContractRoutes(filepath.Join(root, "AI.md"), filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	parameter := regexp.MustCompile(`\{([^}]+)\}`)
	for _, route := range swagger.OpenAPIRoutes(routes) {
		path := parameter.ReplaceAllStringFunc(route.Path, func(value string) string {
			name := strings.Trim(value, "{}")
			switch name {
			case "api_version":
				return "v1"
			case "admin_path":
				return "administration"
			case "username", "owner":
				return "route-owner"
			case "type":
				return "access"
			case "project_id", "build_id", "pipeline_id", "connection_id", "notification_id", "report_id", "artifact_id", "node_id", "user_id":
				return "999999"
			default:
				return "sample"
			}
		})
		request := httptest.NewRequest(route.Method, path, nil)
		if route.RequestBody {
			body := `{"name":"route-coverage"}`
			if route.Method == http.MethodPost && path == "/api/v1/server/administration/users" {
				body = `{"username":"route-created","email":"route-created@example.test"}`
			}
			request.Body = io.NopCloser(strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
		}
		auth := strings.ToLower(route.Auth)
		switch {
		case strings.Contains(auth, "administrator") || strings.Contains(path, "/server/administration/"):
			request.Header.Set("Authorization", "Bearer "+adminToken.Token)
		case strings.Contains(auth, "user") || strings.Contains(auth, "owning"):
			request.Header.Set("Authorization", "Bearer "+userToken.Token)
		}
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		if route.Method == http.MethodPost && path == "/api/v1/server/administration/users" && response.Code != http.StatusCreated {
			t.Errorf("POST %s status = %d, want %d: %s", path, response.Code, http.StatusCreated, response.Body.String())
		}
		if route.Method == http.MethodDelete && path == "/api/v1/server/administration/logs/access" && response.Code != http.StatusOK {
			t.Errorf("DELETE %s status = %d, want %d: %s", path, response.Code, http.StatusOK, response.Body.String())
		}
		if response.Code == http.StatusMethodNotAllowed {
			t.Errorf("%s %s is registered with the wrong method: %s", route.Method, path, response.Body.String())
		}
		if response.Code >= 500 && response.Code != http.StatusBadGateway && response.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s returned server error %d: %s", route.Method, path, response.Code, response.Body.String())
		}
	}
}
