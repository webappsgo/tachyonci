package server

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestIsAPIRoutePatternHandlesMethodQualifiedServeMuxPatterns(t *testing.T) {
	for _, test := range []struct {
		pattern string
		want    bool
	}{
		{pattern: "GET /api/v1/projects", want: true},
		{pattern: "POST /api/v1/server/administration/backup", want: true},
		{pattern: "/api/v1/legacy", want: true},
		{pattern: "GET /server/administration", want: false},
		{pattern: "/", want: false},
	} {
		if got := isAPIRoutePattern(test.pattern); got != test.want {
			t.Errorf("isAPIRoutePattern(%q) = %t, want %t", test.pattern, got, test.want)
		}
	}
}

func TestRouteRegistryEvaluatesMountedConditionForEveryRequest(t *testing.T) {
	mux := http.NewServeMux()
	enabled := map[string]bool{"users.enabled": false}
	registry := NewRouteRegistry(mux, func(name string) bool { return enabled[name] })
	handler := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }

	if err := registry.Add(Route{
		Method: http.MethodGet, Kind: "API", Path: "/api/v1/users", OperationID: "listUsers",
		Summary: "List users", Auth: "owner", Listed: true, MountedWhen: "users.enabled", Handler: handler,
	}); err != nil {
		t.Fatalf("Add(disabled route) error = %v", err)
	}
	if err := registry.Add(Route{
		Method: http.MethodGet, Kind: "API", Path: "/api/v1/health", OperationID: "getHealth",
		Summary: "Get health", Auth: "none", Listed: true, Handler: handler,
	}); err != nil {
		t.Fatalf("Add(unconditional route) error = %v", err)
	}

	if got := len(registry.Routes()); got != 2 {
		t.Fatalf("Routes() length = %d, want 2", got)
	}
	if got := len(registry.MountedRoutes()); got != 1 {
		t.Fatalf("MountedRoutes() length = %d, want 1", got)
	}
	if got := routeIDs(registry.OpenAPISuperset()); !reflect.DeepEqual(got, []string{"listUsers", "getHealth"}) {
		t.Fatalf("OpenAPISuperset() IDs = %v, want [listUsers getHealth]", got)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled route status = %d, want %d", response.Code, http.StatusNotFound)
	}

	enabled["users.enabled"] = true
	request = httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("newly enabled route status = %d, want %d", response.Code, http.StatusNoContent)
	}
	if got := len(registry.MountedRoutes()); got != 2 {
		t.Fatalf("MountedRoutes() after enabling = %d, want 2", got)
	}

	if err := registry.Add(Route{
		Method: http.MethodGet, Kind: "API", Path: "/api/v1/teams", OperationID: "listTeams",
		Summary: "List teams", Auth: "owner", Listed: true, MountedWhen: "users.enabled", Handler: handler,
	}); err != nil {
		t.Fatalf("Add(enabled route) error = %v", err)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/teams", nil)
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("enabled route status = %d, want %d", response.Code, http.StatusNoContent)
	}

	enabled["users.enabled"] = false
	request = httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("newly disabled route status = %d, want %d", response.Code, http.StatusNotFound)
	}
	if got := len(registry.MountedRoutes()); got != 1 {
		t.Fatalf("MountedRoutes() after disabling = %d, want 1", got)
	}

	routes := registry.Routes()
	routes[0].Path = "/mutated"
	if got := registry.Routes()[0].Path; got != "/api/v1/users" {
		t.Fatalf("Routes() exposed mutable registry state: %q", got)
	}
}

func TestRouteRegistrySessionRoutesAreDocumentedButNotMCPTools(t *testing.T) {
	registry := NewRouteRegistry(http.NewServeMux(), nil)
	route := Route{
		Method: http.MethodPost, Kind: string(RouteClassAPI), Path: "/api/v1/server/auth/refresh",
		OperationID: "refreshWebSession", Summary: "Refresh a web session", Auth: "session", Listed: true,
		Handler: func(http.ResponseWriter, *http.Request) {},
	}
	if err := registry.Add(route); err != nil {
		t.Fatalf("Add(session route) error = %v", err)
	}
	if got := routeIDs(registry.OpenAPIRoutes()); !reflect.DeepEqual(got, []string{"refreshWebSession"}) {
		t.Fatalf("OpenAPIRoutes() IDs = %v, want [refreshWebSession]", got)
	}
	if got := registry.MCPRoutes(); len(got) != 0 {
		t.Fatalf("MCPRoutes() = %v, want no session-cookie routes", got)
	}
}

func TestRouteRegistryRejectsInvalidAndDuplicateRoutes(t *testing.T) {
	registry := NewRouteRegistry(http.NewServeMux(), nil)
	valid := Route{
		Method: http.MethodGet, Kind: "API", Path: "/api/v1/health", OperationID: "getHealth",
		Summary: "Get health", Auth: "none", Listed: true,
		Handler: func(http.ResponseWriter, *http.Request) {},
	}
	if err := registry.Add(valid); err != nil {
		t.Fatalf("Add(valid route) error = %v", err)
	}

	duplicatePath := valid
	if err := registry.Add(duplicatePath); err == nil {
		t.Fatal("Add(duplicate method and path) returned nil")
	}
	duplicateID := valid
	duplicateID.Path = "/api/v1/status"
	if err := registry.Add(duplicateID); err == nil {
		t.Fatal("Add(duplicate operation ID) returned nil")
	}

	for name, route := range map[string]Route{
		"method":        {Method: "OPTIONS", Kind: "API", Path: "/api/v1/options", OperationID: "options", Summary: "Options", Auth: "none", Handler: valid.Handler},
		"path":          {Method: http.MethodGet, Kind: "API", Path: "api/v1/health", OperationID: "getHealthAgain", Summary: "Health", Auth: "none", Handler: valid.Handler},
		"kind":          {Method: http.MethodGet, Path: "/api/v1/other", OperationID: "getOther", Summary: "Other", Auth: "none", Handler: valid.Handler},
		"kind and path": {Method: http.MethodGet, Kind: "PAGE", Path: "/api/v1/other", OperationID: "getOther", Summary: "Other", Auth: "none", Handler: valid.Handler},
		"internal flag": {Method: http.MethodGet, Kind: "INTERNAL", Path: "/debug/config", OperationID: "getOther", Summary: "Other", Auth: "none", Handler: valid.Handler},
		"operation ID":  {Method: http.MethodGet, Kind: "API", Path: "/api/v1/other", OperationID: "GetOther", Summary: "Other", Auth: "none", Handler: valid.Handler},
		"summary":       {Method: http.MethodGet, Kind: "API", Path: "/api/v1/other", OperationID: "getOther", Summary: "Other\nroute", Auth: "none", Handler: valid.Handler},
		"auth":          {Method: http.MethodGet, Kind: "API", Path: "/api/v1/other", OperationID: "getOther", Summary: "Other", Auth: "admin", Handler: valid.Handler},
		"handler":       {Method: http.MethodGet, Kind: "API", Path: "/api/v1/other", OperationID: "getOther", Summary: "Other", Auth: "none"},
		"primary model": {Method: http.MethodGet, Kind: "API", Path: "/api/v1/other", OperationID: "getOther", Summary: "Other", Auth: "none", Primary: "name", Handler: valid.Handler},
	} {
		t.Run(name, func(t *testing.T) {
			if err := NewRouteRegistry(http.NewServeMux(), nil).Add(route); err == nil {
				t.Fatalf("Add(%s) returned nil", name)
			}
		})
	}

	conditional := valid
	conditional.Path = "/api/v1/conditional"
	conditional.OperationID = "getConditional"
	conditional.MountedWhen = "feature.enabled"
	if err := NewRouteRegistry(http.NewServeMux(), nil).Add(conditional); err == nil {
		t.Fatal("Add(conditional route without resolver) returned nil")
	}
}

func TestRouteRegistryMountsAdminIdentityRoutesThroughSharedDynamicPattern(t *testing.T) {
	mux := newRouteMux()
	registry := NewRouteRegistry(mux, nil)
	if err := registry.Add(Route{
		Method: http.MethodGet, Kind: string(RouteClassAPI),
		Path:        "/api/v1/server/administration/{admin_username}/profile",
		OperationID: "getAdminProfile", Summary: "Read the administrator profile",
		Auth: "operator", Listed: false,
		Handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("profile")) },
	}); err != nil {
		t.Fatalf("Add(admin profile route) error = %v", err)
	}
	if err := registry.Add(Route{
		Method: http.MethodGet, Kind: string(RouteClassAPI),
		Path:        "/api/v1/server/administration/agents/{name}",
		OperationID: "getAdminAgent", Summary: "Read an administrator agent",
		Auth: "operator", Listed: false,
		Handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("agent")) },
	}); err != nil {
		t.Fatalf("Add(admin agent route) error = %v", err)
	}
	if got, want := registeredPatterns(mux), []string{
		"/api/v1/server/administration/{admin_username}/{rest...}",
		"GET /api/v1/server/administration/agents/{name}",
	}; !reflect.DeepEqual(got, want) {
		t.Fatalf("registered patterns = %v, want %v", got, want)
	}
	for _, test := range []struct {
		path string
		want string
	}{
		{path: "/api/v1/server/administration/alice/profile", want: "profile"},
		{path: "/api/v1/server/administration/agents/worker", want: "agent"},
	} {
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != http.StatusOK || response.Body.String() != test.want {
			t.Errorf("GET %s = %d %q, want 200 %q", test.path, response.Code, response.Body.String(), test.want)
		}
	}
	unsupported := httptest.NewRecorder()
	mux.ServeHTTP(unsupported, httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/alice/profile", nil))
	if unsupported.Code != http.StatusMethodNotAllowed || unsupported.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST own-account route status/Allow = %d/%q, want 405/%q", unsupported.Code, unsupported.Header().Get("Allow"), "GET, HEAD")
	}
}

func TestRouteRegistryDiscoveryHidesInternalAndUnlistedRoutes(t *testing.T) {
	registry := NewRouteRegistry(http.NewServeMux(), nil)
	handler := func(http.ResponseWriter, *http.Request) {}
	for _, route := range []Route{
		{Method: http.MethodGet, Kind: "API", Path: "/api/v1/public", OperationID: "getPublic", Summary: "Public route", Auth: "none", Listed: true, Handler: handler},
		{Method: http.MethodGet, Kind: "API", Path: "/api/v1/operator", OperationID: "getOperator", Summary: "Operator route", Auth: "operator", Listed: true, Handler: handler},
		{Method: http.MethodGet, Kind: "INTERNAL", Path: "/api/v1/server/metrics", OperationID: "getMetrics", Summary: "Metrics route", Auth: "service", Listed: true, Internal: true, Handler: handler},
		{Method: http.MethodGet, Kind: "INTERNAL", Path: "/debug/config", OperationID: "getInternal", Summary: "Internal route", Auth: "none", Listed: true, Internal: true, Handler: handler},
		{Method: http.MethodGet, Kind: "API", Path: "/api/v1/private", OperationID: "getPrivate", Summary: "Private route", Auth: "token", Listed: false, Handler: handler},
		{Method: http.MethodPost, Kind: "API", Path: "/api/v1/setup", OperationID: "createSetup", Summary: "Complete setup", Auth: "setup", Listed: true, Handler: handler},
		{Method: http.MethodGet, Kind: "API", Path: "/api/v1/server/preferences", OperationID: "getPreferences", Summary: "Read guest preferences", Auth: "none", Listed: true, Handler: handler},
		{Method: http.MethodPost, Kind: "API", Path: "/api/v1/server/preferences", OperationID: "postPreferences", Summary: "Update guest preferences", Auth: "none", Listed: true, Handler: handler},
		{Method: http.MethodGet, Kind: "API", Path: "/api/v1/server/preferences/sync", OperationID: "getPreferenceSync", Summary: "Export guest preferences", Auth: "none", Listed: true, Handler: handler},
		{Method: http.MethodGet, Kind: "API", Path: "/api/v1/server/preferences/sync/import", OperationID: "getPreferenceImport", Summary: "Import guest preferences", Auth: "none", Listed: true, Handler: handler},
		{Method: http.MethodGet, Kind: "API", Path: "/api/v1/server/help", OperationID: "getHelp", Summary: "Read help content", Auth: "none", Listed: true, Handler: handler},
		{Method: http.MethodGet, Kind: "API", Path: "/api/v1/server/help/mcp", OperationID: "getMCPHelp", Summary: "Read MCP help content", Auth: "none", Listed: true, Handler: handler},
		{Method: http.MethodGet, Kind: "API", Path: "/api/v1/server/graphql", OperationID: "getGraphqlTransport", Summary: "Read GraphQL queries", Auth: "none", Listed: true, Handler: handler},
		{Method: http.MethodPost, Kind: "API", Path: "/api/v1/server/graphql", OperationID: "postGraphqlTransport", Summary: "Execute GraphQL operations", Auth: "none", Listed: true, Handler: handler},
		{Method: http.MethodGet, Kind: "API", Path: "/api/graphql", OperationID: "getGraphqlAlias", Summary: "Read GraphQL queries", Auth: "none", Listed: true, Handler: handler},
		{Method: http.MethodPost, Kind: "API", Path: "/api/graphql", OperationID: "postGraphqlAlias", Summary: "Execute GraphQL operations", Auth: "none", Listed: true, Handler: handler},
		{Method: http.MethodPost, Kind: "API", Path: "/mcp", OperationID: "callMCP", Summary: "Connect to the MCP endpoint", Auth: "token", Listed: true, Handler: handler},
		{Method: http.MethodPost, Kind: "API", Path: "/api/mcp", OperationID: "callMCPAlias", Summary: "Connect to the MCP endpoint", Auth: "token", Listed: true, Handler: handler},
		{Method: http.MethodPost, Kind: "API", Path: "/api/v1/server/mcp", OperationID: "callMCPVersioned", Summary: "Connect to the MCP endpoint", Auth: "token", Listed: true, Handler: handler},
		{Method: http.MethodGet, Kind: "PAGE", Path: "/server/about", OperationID: "getAbout", Summary: "About page", Auth: "none", Listed: true, Handler: handler},
	} {
		if err := registry.Add(route); err != nil {
			t.Fatalf("Add(%s) error = %v", route.Path, err)
		}
	}

	if got, want := routeIDs(registry.OpenAPIRoutes()), []string{"getPublic", "getPreferences", "postPreferences", "getPreferenceSync", "getPreferenceImport", "getHelp", "getMCPHelp", "getGraphqlTransport", "postGraphqlTransport", "getGraphqlAlias", "postGraphqlAlias", "callMCP", "callMCPAlias", "callMCPVersioned"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("OpenAPIRoutes() IDs = %v, want %v", got, want)
	}
	if got, want := routeIDs(registry.OpenAPISuperset()), []string{"getPublic", "getPreferences", "postPreferences", "getPreferenceSync", "getPreferenceImport", "getHelp", "getMCPHelp", "getGraphqlTransport", "postGraphqlTransport", "getGraphqlAlias", "postGraphqlAlias", "callMCP", "callMCPAlias", "callMCPVersioned"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("OpenAPISuperset() IDs = %v, want %v", got, want)
	}
	if got, want := routeIDs(registry.LLMSRoutes()), []string{"getPublic", "getPreferences", "postPreferences", "getPreferenceSync", "getPreferenceImport", "getHelp", "getMCPHelp", "getGraphqlTransport", "postGraphqlTransport", "getGraphqlAlias", "postGraphqlAlias", "callMCP", "callMCPAlias", "callMCPVersioned", "getAbout"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("LLMSRoutes() IDs = %v, want %v", got, want)
	}
	if got, want := routeIDs(registry.MCPRoutes()), []string{"getPublic", "getOperator", "getPrivate", "getHelp", "getMCPHelp"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("MCPRoutes() IDs = %v, want %v", got, want)
	}
	if got := routeClass(Route{Kind: "INTERNAL", Path: "/metrics", Internal: true}); got != RouteClassInternal {
		t.Fatalf("internal route class = %q, want %q", got, RouteClassInternal)
	}
	if got := routeClass(Route{Kind: "API", Path: "/api/v1/projects"}); got != RouteClassAPI {
		t.Fatalf("API route class = %q, want %q", got, RouteClassAPI)
	}
	if got := routeClass(Route{Kind: "PAGE", Path: "/projects"}); got != RouteClassPage {
		t.Fatalf("page route class = %q, want %q", got, RouteClassPage)
	}
}

func routeIDs(routes []Route) []string {
	ids := make([]string, len(routes))
	for index, route := range routes {
		ids[index] = route.OperationID
	}
	return ids
}
