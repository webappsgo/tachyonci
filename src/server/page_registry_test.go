package server

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestServerPageRegistryDrivesHubPagesAndTranslations(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.UsersEnabled = true
	preferences := registeredHubPages("/server/preferences", cfg, "en")
	if got, want := hubPagePaths(preferences), []string{
		"/server/preferences/sync",
	}; !reflect.DeepEqual(got, want) {
		t.Fatalf("registered preferences pages = %v, want %v", got, want)
	}
	for _, page := range preferences {
		if page.Title == "" || page.Description == "" {
			t.Errorf("registered page %s has an empty translated label", page.Path)
		}
	}

	cfg.Server.UsersEnabled = false
	preferences = registeredHubPages("/server/preferences", cfg, "en")
	if got, want := hubPagePaths(preferences), []string{"/server/preferences/sync"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("preferences pages with user accounts disabled = %v, want %v", got, want)
	}

	help := registeredHubPages("/server/help", cfg, "en")
	if got, want := hubPagePaths(help), []string{"/server/help/mcp"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("registered help pages = %v, want %v", got, want)
	}
	if translated := registeredHubPages("/server/help", cfg, "fr")[0].Description; translated == help[0].Description {
		t.Fatal("help page description did not use the requested locale")
	}
}

func TestPageRegistryRoutesAndActionRoutesAreDistinct(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.UsersEnabled = true
	if _, ok := registeredServerPage("/server/preferences/tokens", cfg); ok {
		t.Fatal("SERVER project registered the API/HYBRID owner-token page")
	}
	for _, path := range []string{
		"/server/help",
		"/server/preferences",
		"/server/preferences/sync",
		"/server/help/mcp",
		"/users/security/2fa",
		"/server/administration/security/auth",
		"/server/administration/security/auth/oidc",
		"/server/administration/security/auth/oidc/new",
		"/server/administration/security/auth/oidc/{provider}",
		"/server/administration/security/auth/ldap",
		"/server/administration/security/auth/ldap/new",
		"/server/administration/security/auth/ldap/{provider}",
		"/server/administration/security/auth/saml",
		"/server/administration/security/auth/saml/new",
		"/server/administration/security/auth/saml/{provider}",
	} {
		if _, ok := registeredServerPage(path, cfg); !ok {
			t.Errorf("page %s is absent from the page registry", path)
		}
	}
	for _, path := range []string{
		"/server/preferences/sync/import",
		"/server/preferences/consent",
	} {
		if _, ok := registeredServerPage(path, cfg); ok {
			t.Errorf("action route %s was incorrectly registered as a page", path)
		}
	}

	for _, locale := range i18n.SupportedLocales() {
		for _, entry := range serverPageRegistry {
			if i18n.T(locale.Language, entry.TitleKey) == "" {
				t.Errorf("locale %s is missing page title key %s", locale.Language, entry.TitleKey)
			}
			if entry.DescriptionKey != "" && i18n.T(locale.Language, entry.DescriptionKey) == "" {
				t.Errorf("locale %s is missing page description key %s", locale.Language, entry.DescriptionKey)
			}
		}
	}
}

func TestGlobalPageCatalogCoversMountedAdminPageInventory(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "ops"
	cfg.Server.UsersEnabled = true
	cfg.Server.ContactPage.Enabled = true
	pages := registeredPagePaths(cfg)
	for _, path := range []string{
		"/", "/server/about", "/server/contact", "/server/help", "/server/help/mcp",
		"/server/preferences", "/server/preferences/sync", "/server/ops", "/server/ops/settings",
		"/server/ops/branding", "/server/ops/network", "/server/ops/privacy", "/server/ops/security",
		"/server/ops/users", "/server/ops/ssl", "/server/ops/scheduler", "/server/ops/email", "/server/ops/announcements", "/server/ops/footer",
		"/server/ops/logs", "/server/ops/security/auth", "/server/ops/security/auth/oidc", "/server/ops/security/auth/oidc/new", "/server/ops/security/auth/oidc/work",
		"/server/ops/security/auth/ldap", "/server/ops/security/auth/ldap/new", "/server/ops/security/auth/ldap/work",
		"/server/ops/security/auth/saml", "/server/ops/security/auth/saml/new", "/server/ops/security/auth/saml/work", "/server/ops/security/tokens",
		"/server/ops/security/ratelimit", "/server/ops/security/firewall", "/server/ops/security/allowlist",
		"/server/ops/network/tor", "/server/ops/network/i2p", "/server/ops/network/geoip",
		"/server/ops/network/blocklists", "/server/ops/moderation/users", "/server/ops/users/invites",
		"/server/ops/backup", "/server/ops/maintenance", "/server/ops/updates", "/server/ops/info",
		"/server/ops/nodes", "/server/ops/nodes/add", "/server/ops/nodes/settings", "/server/ops/nodes/remove", "/server/ops/nodes/17",
		"/server/ops/agents", "/server/ops/agents/add", "/server/ops/agents/remove", "/server/ops/agents/worker-1",
		"/server/ops/pages", "/server/ops/pages/help", "/server/ops/pages/privacy",
		"/server/ops/logs/audit", "/server/ops/security/blocked-ips",
		"/server/ops/compliance", "/server/ops/compliance/breaches", "/server/ops/compliance/breaches/incident-1",
		"/server/ops/compliance/breaches/incident-1/investigate",
		"/server/ops/security/reports", "/server/ops/security/reports/report-1", "/server/ops/admins",
	} {
		entry, exists := registeredServerPage(path, cfg)
		if !exists {
			t.Errorf("mounted page %s is absent from the global page catalog", path)
			continue
		}
		if entry.PageTitle == "" {
			t.Errorf("page %s has no title metadata", path)
		}
	}
	if _, exists := pages["/server/ops/billing"]; exists {
		t.Fatal("billing page is cataloged although no billing feature route is mounted")
	}
	if entry, exists := pages["/server/ops/nodes/add"]; !exists || entry.PageTitle == "" {
		t.Fatal("implemented Add Node page is missing page metadata")
	}
	for _, action := range pageActionRegistry {
		if _, exists := pages[action.Path]; exists && action.Path == "/server/preferences/sync/import" {
			t.Errorf("action route %s was included in the page catalog", action.Path)
		}
	}
}

func TestGlobalPageCatalogCoversMountedPublicAndUserPageFamilies(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "ops"
	cfg.Server.UsersEnabled = true
	cfg.Server.RegistrationMode = "open"
	cfg.Server.ContactPage.Enabled = true
	for _, path := range []string{
		"/", "/server/healthz", "/server/about", "/server/privacy", "/server/terms", "/server/dpo",
		"/server/contact", "/server/security", "/server/security/policy", "/server/security/thanks",
		"/server/security/report/{tracking_id}", "/server/help", "/server/help/mcp", "/server/preferences",
		"/server/preferences/sync", "/server/auth/login", "/server/auth/2fa",
		"/server/auth/password/forgot", "/server/auth/password/reset/{token}",
		"/server/auth/username/forgot", "/server/auth/register", "/server/auth/activate/{token}",
		"/server/auth/verify/{token}", "/server/auth/invite/user/{token}", "/server/auth/invite/server/{token}",
		"/server/docs/swagger", "/server/docs/graphql",
		"/users", "/users/{username}", "/users/tokens", "/users/infrastructure", "/users/budgets", "/users/agents",
		"/projects", "/projects/{project_id}", "/builds/{build_id}", "/users/security", "/users/security/2fa", "/users/security/sessions",
		"/users/security/passkeys", "/users/settings", "/users/settings/privacy", "/users/settings/appearance", "/users/consents", "/users/notifications",
		"/users/settings/notifications", "/users/data/export", "/users/data/delete", "/users/data/requests/{request_id}",
	} {
		entry, exists := registeredServerPage(path, cfg)
		if !exists {
			t.Errorf("mounted page family %s is absent from the global registry", path)
			continue
		}
		if entry.PageTitle == "" {
			t.Errorf("page family %s has no title metadata", path)
		}
	}
}

func TestGlobalPageCatalogOmitsDisabledFeatures(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "ops"
	pages := registeredPagePaths(cfg)
	for _, path := range []string{
		"/server/contact", "/server/auth/register", "/server/auth/activate/token",
		"/server/auth/verify/code", "/server/auth/invite/user/code", "/users",
		"/users/tokens", "/projects", "/server/ops/users", "/server/ops/moderation/users",
		"/server/ops/users/invites", "/healthz",
	} {
		if _, exists := pages[path]; exists {
			t.Errorf("disabled or conditional page %s is present in the catalog", path)
		}
	}
	if _, exists := pages["/server/auth/password/reset/{token}"]; !exists {
		t.Fatal("administrator password reset page was omitted when user accounts are disabled")
	}
}

func TestSharedHelpAndPreferencesCopyResolvesForEveryLocale(t *testing.T) {
	keys := []string{
		"help_content.title", "help_content.lead", "help_content.authentication_title",
		"help_content.authentication", "help_content.docs_title", "help_content.openapi",
		"preferences_content.title", "preferences_content.lead", "preferences_content.saved",
		"preferences_content.consent_required", "preferences_content.appearance", "preferences_content.theme",
		"preferences_content.language", "preferences_content.privacy", "preferences_content.reset_description",
		"mcp_content.title", "mcp_content.overview_body", "mcp_content.endpoint_url",
		"mcp_content.authentication_body", "mcp_content.tools_caption", "mcp_content.troubleshooting",
		"mcp_content.error_400", "mcp_content.error_401", "mcp_content.error_403", "mcp_content.error_404", "mcp_content.error_404_fix", "mcp_content.error_405",
	}
	for _, locale := range i18n.SupportedLocales() {
		for _, key := range keys {
			if message := i18n.T(locale.Language, key); message == "" {
				t.Errorf("locale %s has no message or fallback for %s", locale.Language, key)
			}
		}
		if locale.Language == "en" {
			continue
		}
		for _, key := range []string{
			"help_content.lead",
			"preferences_content.reset_description",
			"mcp_content.overview_body",
			"mcp_content.authentication_body",
		} {
			if i18n.T(locale.Language, key) == i18n.T("en", key) {
				t.Errorf("locale %s is using English fallback for %s", locale.Language, key)
			}
		}
	}
}

func TestPageRegistryDrivesFooterHubLinks(t *testing.T) {
	server := newPublicPageTestServer(t)
	recorder := httptest.NewRecorder()
	server.handleServerHelp(recorder, httptest.NewRequest("GET", "/server/help", nil))
	for _, link := range []string{
		`href="/server/help">Help</a>`,
		`href="/server/preferences">Preferences</a>`,
	} {
		if !strings.Contains(recorder.Body.String(), link) {
			t.Errorf("footer is missing registry-backed hub link %q", link)
		}
	}
	if path, label := registeredHub("/server/help", server.config, "fr"); path != "/server/help" || label != "Aide" {
		t.Fatalf("localized help hub = (%q, %q)", path, label)
	}
}

func TestRenderedServerPagesMountThroughRouteRegistry(t *testing.T) {
	server := &Server{
		config: &config.Config{Server: config.ServerSettings{
			UsersEnabled: true,
			ContactPage:  config.ContactPageConfig{Enabled: true},
		}},
		router: newRouteMux(),
	}
	registerServerPageRoutes(server)

	registered := false
	registeredAction := false
	publicPages := make(map[string]bool)
	contactAction := false
	for _, route := range server.routeRegistry.MountedRoutes() {
		if route.Kind == string(RouteClassPage) && route.Method == http.MethodGet {
			publicPages[route.Path] = true
		}
		if route.Kind == string(RouteClassPage) && route.Method == http.MethodPost && route.Path == "/server/contact" {
			contactAction = true
		}
		if route.Method == "GET" && route.Path == "/server/help" {
			registered = true
			if route.Kind != string(RouteClassPage) || route.OperationID != "getServerHelp" {
				t.Fatalf("help route metadata = (%q, %q), want PAGE/getServerHelp", route.Kind, route.OperationID)
			}
		}
		if route.Method == "GET" && route.Path == "/server/preferences/sync/import" {
			registeredAction = true
			if route.Kind != string(RouteClassPage) || route.OperationID != "getServerPreferencesSyncImport" {
				t.Fatalf("preference import route metadata = (%q, %q)", route.Kind, route.OperationID)
			}
		}
	}
	if !registered {
		t.Fatal("rendered /server/help page is absent from the production route registry")
	}
	if !registeredAction {
		t.Fatal("GET /server/preferences/sync/import action is absent from the production route registry")
	}
	for _, path := range []string{
		"/server/about", "/server/privacy", "/server/terms", "/server/dpo", "/server/contact",
		"/server/security", "/server/security/policy", "/server/security/thanks", "/server/security/report/{tracking_id}",
		"/server/auth/login", "/server/auth/password/change-required", "/server/auth/password/forgot",
		"/server/auth/password/reset/{token}", "/server/auth/2fa", "/server/auth/username/forgot",
	} {
		if !publicPages[path] {
			t.Errorf("rendered page %s is absent from the production route registry", path)
		}
	}
	if !contactAction {
		t.Fatal("POST /server/contact action is absent from the production route registry")
	}
	hasHelp, hasImportAction := false, false
	for _, pattern := range registeredPatterns(server.router) {
		hasHelp = hasHelp || pattern == "GET /server/help"
		hasImportAction = hasImportAction || pattern == "GET /server/preferences/sync/import"
	}
	if !hasHelp || !hasImportAction {
		t.Fatalf("production router patterns omit help/action routes: help=%t import=%t", hasHelp, hasImportAction)
	}
	patterns := registeredPatterns(server.router)
	for _, route := range []string{
		"GET /server/about", "GET /server/privacy", "GET /server/terms", "GET /server/dpo", "GET /server/contact", "POST /server/contact",
		"GET /server/security", "GET /server/security/policy", "GET /server/security/thanks", "GET /server/security/report/{tracking_id}",
		"GET /server/auth/login", "POST /server/auth/login", "POST /server/auth/logout",
		"GET /server/auth/password/change-required", "POST /server/auth/password/change-required",
		"GET /server/auth/password/forgot", "POST /server/auth/password/forgot",
		"GET /server/auth/password/reset/{token}", "POST /server/auth/password/reset/{token}",
		"GET /server/auth/2fa", "POST /server/auth/2fa", "POST /server/auth/recovery/use",
		"GET /server/auth/username/forgot", "POST /server/auth/username/forgot",
	} {
		found := false
		for _, pattern := range patterns {
			found = found || pattern == route
		}
		if !found {
			t.Errorf("production router patterns omit registered page route %q", route)
		}
	}
}

func TestPasskeyLoginPageUsesRegisteredLoginFlow(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	response := httptest.NewRecorder()
	srv.router.ServeHTTP(response, httptest.NewRequest("GET", "/server/auth/passkey", nil))
	if response.Code != 200 || !strings.Contains(response.Body.String(), `id="passkey-login"`) {
		t.Fatalf("passkey login page = %d, expected rendered passkey login controls", response.Code)
	}
	var found bool
	for _, route := range srv.routeRegistry.MountedRoutes() {
		if route.Method == "GET" && route.Path == "/server/auth/passkey" {
			found = true
			if route.Kind != string(RouteClassPage) || route.Auth != "none" || route.OperationID != "getServerAuthPasskey" {
				t.Fatalf("passkey login route metadata = (kind=%q, auth=%q, operationID=%q)", route.Kind, route.Auth, route.OperationID)
			}
		}
	}
	if !found {
		t.Fatal("passkey login page is absent from RouteRegistry")
	}
}

func TestSitemapUsesPageRegistryEligibility(t *testing.T) {
	cfg := &config.Config{}
	pages := registeredSitemapPages(cfg)
	paths := make(map[string]bool, len(pages))
	for _, page := range pages {
		paths[page.path] = true
	}
	if !paths["/server/help"] || !paths["/server/help/mcp"] {
		t.Fatal("registered public help pages are missing from the sitemap")
	}
	if paths["/server/preferences/sync"] {
		t.Fatal("private preference pages were added to the sitemap")
	}
}

func TestAdminSecurityKeypairGenerateActionIsRegistered(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "ops"
	mux := http.NewServeMux()
	registry := NewRouteRegistry(mux, nil)
	server := &Server{config: cfg, router: mux, routeRegistry: registry}
	registerServerPageRoutes(server)
	for _, route := range registry.MountedRoutes() {
		if route.Method != http.MethodPost || route.Path != "/server/ops/security/keypair/generate" {
			continue
		}
		if route.Kind != string(RouteClassPage) || route.Auth != "operator" {
			t.Fatalf("keypair generation route metadata = (kind=%q, auth=%q)", route.Kind, route.Auth)
		}
		return
	}
	t.Fatal("administrator keypair generation action is absent from RouteRegistry")
}

func hubPagePaths(pages []HubPage) []string {
	paths := make([]string, 0, len(pages))
	for _, page := range pages {
		paths = append(paths, page.Path)
	}
	return paths
}
