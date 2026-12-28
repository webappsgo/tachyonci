package server

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/mode"
	"github.com/webappsgo/tachyonci/src/swagger"
	"github.com/webappsgo/tachyonci/src/user"
)

func TestTemplateProjectOpenAPIRouterRouteDrift(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	root := repositoryRootForDrift(t)
	contract, err := swagger.ReadContractRoutes(filepath.Join(root, "AI.md"), filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	expected := make(map[string]struct{}, len(contract))
	for _, route := range contract {
		expected[route.Method+" "+route.Path] = struct{}{}
	}
	openAPIExpected := make(map[string]struct{})
	for _, route := range swagger.OpenAPIRoutes(contract) {
		openAPIExpected[route.Method+" "+route.Path] = struct{}{}
	}
	annotated := make(map[string]struct{}, len(swagger.Operations))
	for _, operation := range swagger.Operations {
		annotated[strings.ToUpper(operation.Method)+" "+operation.Path] = struct{}{}
	}
	if missing, extra := routeDiff(openAPIExpected, annotated); len(missing)+len(extra) > 0 {
		t.Errorf("code annotation leg differs from AI.md + IDEA.md contract; missing: %v; extra: %v", missing, extra)
	}

	document, err := swagger.GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	generated, err := swagger.DocumentRoutes(document)
	if err != nil {
		t.Fatal(err)
	}
	if missing, extra := routeDiff(openAPIExpected, generated); len(missing)+len(extra) > 0 {
		t.Errorf("generated OpenAPI leg differs from AI.md + IDEA.md contract; missing: %v; extra: %v", missing, extra)
	}

	patterns := registeredPatterns(srv.router)
	for _, route := range srv.routeRegistry.MountedRoutes() {
		patterns = append(patterns, route.Method+" "+route.Path)
	}
	// Admin account routes intentionally share one ServeMux pattern. Keep each
	// mounted Route value in the inventory checks because AI.md requires every
	// endpoint to retain its own route contract.
	routeInventoryPatterns := append([]string(nil), patterns...)
	for _, route := range srv.routeRegistry.MountedRoutes() {
		routeInventoryPatterns = append(routeInventoryPatterns, route.Method+" "+route.Path)
	}
	templatePages, err := swagger.ReadTemplatePageRoutes(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range templatePages {
		if route.Path == "/server/auth/saml" && !srv.routeConditionEnabled("auth.saml.enabled") {
			continue
		}
		summary := strings.ToLower(route.Summary)
		if strings.Contains(summary, "if orgs enabled") || strings.Contains(summary, "when billing is enabled") ||
			(strings.Contains(summary, "if multi-user") && !srv.config.Server.UsersEnabled) {
			continue
		}
		registered := registeredRouteMatches(routeInventoryPatterns, route.Method, route.Path, srv.config.Server.AdminPath)
		_, pageRegistered := registeredServerPage(route.Path, srv.config)
		if !registered {
			t.Errorf("AI.md template PAGE route %s %s is not registered", route.Method, route.Path)
		}
		if !pageRegistered {
			t.Errorf("AI.md template PAGE route %s is absent from the page registry", route.Path)
		}
	}
	pageContract, err := swagger.ReadPageContractRoutes(filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	pageExpected := make(map[string]struct{}, len(pageContract)+len(templatePages)+len(contract))
	for _, route := range templatePages {
		pageExpected[route.Method+" "+route.Path] = struct{}{}
	}
	for _, route := range contract {
		if !strings.HasPrefix(route.Path, "/api/") && route.Path != "/mcp" {
			pageExpected[route.Method+" "+route.Path] = struct{}{}
		}
	}
	for _, route := range pageContract {
		key := route.Method + " " + route.Path
		pageExpected[key] = struct{}{}
		if route.Path == "/server/auth/saml" && !srv.routeConditionEnabled("auth.saml.enabled") {
			continue
		}
		if !srv.config.Server.UsersEnabled && strings.HasPrefix(route.Path, "/users/") {
			continue
		}
		if !registeredRouteMatches(routeInventoryPatterns, route.Method, route.Path, srv.config.Server.AdminPath) {
			t.Errorf("IDEA.md PAGE route %s is not registered", key)
		}
		if route.Method == http.MethodGet && strings.HasPrefix(route.Path, "/server/") {
			if _, ok := registeredServerPage(route.Path, srv.config); !ok {
				t.Errorf("IDEA.md PAGE route %s is absent from the page registry", route.Path)
			}
		}
	}
	var extraPages []string
	for _, pattern := range patterns {
		method, path := splitServeMuxPattern(pattern)
		path = normalizeParameters(normalizeRouteMuxPath(normalizeAdminPath(path, srv.config.Server.AdminPath)))
		if isIDEAOwnedPagePath(path) && !srv.config.Server.UsersEnabled {
			continue
		}
		adminRoot := "/server/" + srv.config.Server.AdminPath
		if !strings.HasPrefix(path, adminRoot+"/") && path != adminRoot {
			continue
		}
		if method != http.MethodGet && method != http.MethodPost {
			extraPages = append(extraPages, pattern)
			continue
		}
		if !contractHasPath(pageExpected, path, method, srv.config.Server.AdminPath) {
			extraPages = append(extraPages, pattern)
		}
	}
	sort.Strings(extraPages)
	if len(extraPages) > 0 {
		t.Errorf("registered IDEA PAGE routes absent from IDEA.md: %v", extraPages)
	}
	registered := make(map[string]struct{})
	for _, route := range contract {
		if route.Path == "/server/auth/saml" && !srv.routeConditionEnabled("auth.saml.enabled") {
			continue
		}
		if strings.HasPrefix(route.Path, "/debug/") && !mode.IsDebugEnabled() {
			continue
		}
		if route.Path == "/healthz" && !srv.config.Server.HealthzRootEnabled {
			continue
		}
		if !srv.config.Server.UsersEnabled && isMultiUserRoute(route.Path) ||
			srv.config.Server.RegistrationMode != "open" && route.Path == "/server/auth/register" {
			continue
		}
		if !registeredRouteMatches(routeInventoryPatterns, route.Method, route.Path, srv.config.Server.AdminPath) {
			registered[route.Method+" "+route.Path] = struct{}{}
		}
	}
	var missing []string
	for route := range registered {
		missing = append(missing, route)
	}
	sort.Strings(missing)
	var extra []string
	for _, pattern := range patterns {
		method, path := splitServeMuxPattern(pattern)
		if strings.HasSuffix(path, "/{admin_username}/{rest...}") {
			continue
		}
		if isPrefixPattern(path) || path == "/" || path == "" {
			continue
		}
		path = normalizeParameters(normalizeRouteMuxPath(normalizeAdminPath(path, srv.config.Server.AdminPath)))
		if strings.Contains(path, "/{admin_username}/{rest...}") {
			continue
		}
		// Methodless rendered pages are covered by page conformance, while
		// explicit PAGE actions and APIs must both match an AI.md route row.
		switch {
		case strings.HasPrefix(path, "/api/"):
		case method == http.MethodPost && strings.HasPrefix(path, "/server/"):
		default:
			continue
		}
		if !contractHasPath(expected, path, method, srv.config.Server.AdminPath) {
			extra = append(extra, pattern)
		}
	}
	sort.Strings(extra)
	if len(missing)+len(extra) > 0 {
		t.Errorf("registered ServeMux leg differs from AI.md + IDEA.md contract; missing: %v; extra: %v", missing, extra)
	}
}

func TestIDEAProjectGraphQLReadInventoryMatchesSchema(t *testing.T) {
	root := repositoryRootForDrift(t)
	idea, err := os.ReadFile(filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	section := strings.SplitN(string(idea), "### API routes\n", 2)
	if len(section) != 2 {
		t.Fatal("IDEA.md is missing its API routes inventory")
	}
	section = strings.SplitN(section[1], "\n### ", 2)
	lines := strings.Split(section[0], "\n")
	headerIndex := -1
	var header []string
	for index, line := range lines {
		if strings.HasPrefix(line, "| Method |") {
			headerIndex = index
			header = splitMarkdownTableRow(line)
			break
		}
	}
	if headerIndex < 0 {
		t.Fatal("IDEA.md API routes inventory has no table")
	}
	methodColumn := markdownColumn(header, "Method")
	pathColumn := markdownColumn(header, "Path")
	authColumn := markdownColumn(header, "Auth")
	permissionColumn := markdownColumn(header, "Permission")
	graphqlColumn := markdownColumn(header, "GraphQL field")
	if methodColumn < 0 || pathColumn < 0 || authColumn < 0 || permissionColumn < 0 || graphqlColumn < 0 {
		t.Fatal("IDEA.md API routes inventory must include Method, Path, Auth, Permission, and GraphQL field columns")
	}
	projectFields := make(map[string]struct{})
	allowedReasons := map[string]bool{
		"Authenticated": true, "Binary": true, "service": true, "Internal": true,
		"Transport": true, "Cookie write": true, "Personalized": true,
		"Redirect": true, "Document": true, "Compatibility": true, "Stateful": true,
	}
	for _, line := range lines[headerIndex+2:] {
		if !strings.HasPrefix(line, "| ") {
			continue
		}
		cells := splitMarkdownTableRow(line)
		if len(cells) != len(header) {
			t.Errorf("API route row has %d cells, want %d: %s", len(cells), len(header), line)
			continue
		}
		methods := strings.Split(cells[methodColumn], ", ")
		permission := cells[permissionColumn]
		projectResource := false
		path := strings.TrimPrefix(cells[pathColumn], "/api/{api_version}/")
		pathRoot := strings.SplitN(strings.Trim(path, "/"), "/", 2)[0]
		switch pathRoot {
		case "projects", "builds", "infrastructure", "budgets", "security", "notifications", "credentials", "audit":
			projectResource = true
		}
		if !projectResource && permission != "-" {
			t.Errorf("non-project route %s declares a project catalogue permission %q", cells[pathColumn], permission)
		}
		for _, method := range methods {
			routePermission := user.ProjectRoutePermission(cells[pathColumn], method)
			if projectResource && routePermission == "" {
				t.Errorf("project resource route %s %s is absent from the live method permission mapping", method, cells[pathColumn])
			}
			if projectResource && permission != "-" {
				t.Errorf("project resource route %s %s declares unsupported permission override %q", method, cells[pathColumn], permission)
			}
		}
		field := cells[graphqlColumn]
		isRead := false
		for _, method := range methods {
			if method == "GET" {
				isRead = true
			}
		}
		if !isRead {
			if field != "-" {
				t.Errorf("write-only route %s declares GraphQL field %q", cells[pathColumn], field)
			}
			continue
		}
		if strings.HasPrefix(field, "- (") && strings.HasSuffix(field, ")") {
			reason := strings.TrimSuffix(strings.TrimPrefix(field, "- ("), ")")
			if !allowedReasons[reason] {
				t.Errorf("route %s has unknown GraphQL exclusion reason %q", cells[pathColumn], reason)
			}
			if reason == "Authenticated" && strings.EqualFold(cells[authColumn], "None") {
				t.Errorf("public route %s is excluded as authenticated", cells[pathColumn])
			}
			continue
		}
		if strings.EqualFold(cells[authColumn], "None") && field == "-" {
			t.Errorf("public read %s has no GraphQL field or exclusion reason", cells[pathColumn])
			continue
		}
		if !strings.EqualFold(cells[authColumn], "None") && field != "- (Authenticated)" {
			t.Errorf("authenticated read %s must be excluded as Authenticated", cells[pathColumn])
			continue
		}
		if field != "-" {
			projectFields[field] = struct{}{}
		}
	}

	schema, err := os.ReadFile(filepath.Join(root, "src/graphql/schema.graphqls"))
	if err != nil {
		t.Fatal(err)
	}
	query := regexp.MustCompile(`(?s)type Query\s*\{(.*?)\}`).FindSubmatch(schema)
	if len(query) != 2 {
		t.Fatal("GraphQL schema has no Query type")
	}
	queryFields := make(map[string]struct{})
	fieldPattern := regexp.MustCompile(`(?m)^\s{2}([_A-Za-z][_0-9A-Za-z]*)\s*(?:\(|:)`)
	for _, match := range fieldPattern.FindAllSubmatch(query[1], -1) {
		queryFields[string(match[1])] = struct{}{}
	}
	for field := range projectFields {
		if _, ok := queryFields[field]; !ok {
			t.Errorf("IDEA.md project GraphQL field %q is absent from schema.graphqls", field)
		}
	}
}

func splitMarkdownTableRow(line string) []string {
	parts := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
	for index := range parts {
		parts[index] = strings.TrimSpace(parts[index])
	}
	return parts
}

func markdownColumn(header []string, name string) int {
	for index, value := range header {
		if value == name {
			return index
		}
	}
	return -1
}

func isIDEAOwnedPagePath(path string) bool {
	for _, prefix := range []string{"/projects", "/builds", "/users/tokens", "/users/infrastructure", "/users/budgets", "/users/agents"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

func isMultiUserRoute(path string) bool {
	return path == "/server/auth/register" || strings.HasPrefix(path, "/server/auth/verify/") ||
		strings.HasPrefix(path, "/server/auth/invite/user/")
}

func registeredRouteMatches(patterns []string, method, route, adminPath string) bool {
	if strings.Contains(route, "/security/auth/{kind}") {
		for _, kind := range []string{"oidc", "ldap", "saml"} {
			expanded := strings.ReplaceAll(route, "{kind}", kind)
			if !registeredRouteMatches(patterns, method, expanded, adminPath) {
				return false
			}
		}
		return true
	}
	if query := strings.IndexByte(route, '?'); query >= 0 {
		route = route[:query]
	}
	route = normalizeParameters(normalizeAdminPath(route, adminPath))
	for _, pattern := range patterns {
		registeredMethod, registeredPath := splitServeMuxPattern(pattern)
		if registeredMethod != "" && registeredMethod != method {
			continue
		}
		if registeredPath == "/" {
			continue
		}
		registeredPath = normalizeParameters(normalizeRouteMuxPath(normalizeAdminPath(registeredPath, adminPath)))
		if strings.HasSuffix(route, "/*") && registeredPath == strings.TrimSuffix(route, "*") {
			return true
		}
		if strings.HasPrefix(registeredPath, "/api/") && isPrefixPattern(registeredPath) {
			// The API root is a fallback for unknown versioned paths, not a
			// registration for every endpoint under that API version.
			trimmed := strings.TrimSuffix(registeredPath, "/")
			if !strings.Contains(strings.TrimPrefix(trimmed, "/api/"), "/") {
				continue
			}
		}
		if registeredPath == route {
			return true
		}
		if isPrefixPattern(registeredPath) && strings.HasPrefix(route, strings.TrimSuffix(registeredPath, "/")+"/") {
			return true
		}
	}
	return false
}

func splitServeMuxPattern(pattern string) (string, string) {
	parts := strings.SplitN(strings.TrimSpace(pattern), " ", 2)
	if len(parts) == 2 && isHTTPMethod(parts[0]) {
		return parts[0], parts[1]
	}
	return "", pattern
}

func isHTTPMethod(value string) bool {
	switch value {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}

func isPrefixPattern(path string) bool {
	return strings.HasSuffix(path, "/")
}

func normalizeAdminPath(path, adminPath string) string {
	if adminPath == "" {
		return path
	}
	path = strings.ReplaceAll(path, "/server/"+adminPath+"/", "/server/{admin_path}/")
	if strings.HasSuffix(path, "/server/"+adminPath) {
		path = strings.TrimSuffix(path, "/server/"+adminPath) + "/server/{admin_path}"
	}
	return path
}

func normalizeRouteMuxPath(path string) string {
	return strings.ReplaceAll(path, "/agent/binaries/{filename}", "/agent/binaries/{project_name}-agent-{os}-{arch}")
}

func contractHasPath(routes map[string]struct{}, path, method, adminPath string) bool {
	if strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, "/server/healthz.txt") {
		path = strings.TrimSuffix(path, ".txt")
	}
	if method != "" {
		_, ok := routes[method+" "+path]
		if ok {
			return true
		}
	}
	for key := range routes {
		parts := strings.SplitN(key, " ", 2)
		if len(parts) == 2 && (method == "" || parts[0] == method) && normalizeParameters(normalizeAdminPath(parts[1], adminPath)) == path {
			return true
		}
	}
	return false
}

var routeParameter = regexp.MustCompile(`\{[^{}]+\}`)

func normalizeParameters(path string) string {
	return routeParameter.ReplaceAllString(path, "{}")
}

func routeDiff(expected, actual map[string]struct{}) ([]string, []string) {
	var missing, extra []string
	actualNormalized := make(map[string]struct{}, len(actual))
	for route := range actual {
		actualNormalized[normalizeRouteKey(route)] = struct{}{}
	}
	for route := range expected {
		if _, ok := actualNormalized[normalizeRouteKey(route)]; !ok {
			missing = append(missing, route)
		}
	}
	expectedNormalized := make(map[string]struct{}, len(expected))
	for route := range expected {
		expectedNormalized[normalizeRouteKey(route)] = struct{}{}
	}
	for route := range actual {
		if _, ok := expectedNormalized[normalizeRouteKey(route)]; !ok {
			extra = append(extra, route)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return missing, extra
}

func normalizeRouteKey(route string) string {
	method, path, ok := strings.Cut(route, " ")
	if !ok {
		return route
	}
	return method + " " + normalizeParameters(path)
}

func TestRouteDiffTreatsPathParameterNamesAsEquivalent(t *testing.T) {
	missing, extra := routeDiff(
		map[string]struct{}{"GET /api/v1/nodes/{node_id}": {}},
		map[string]struct{}{"GET /api/v1/nodes/{node}": {}},
	)
	if len(missing) != 0 || len(extra) != 0 {
		t.Fatalf("routeDiff() = (%v, %v), want no path-parameter-name drift", missing, extra)
	}
}

func repositoryRootForDrift(t *testing.T) string {
	t.Helper()
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for directory := workingDirectory; ; directory = filepath.Dir(directory) {
		if _, err := os.Stat(filepath.Join(directory, "AI.md")); err == nil {
			return directory
		}
		if parent := filepath.Dir(directory); parent == directory {
			break
		}
	}
	t.Fatalf("project root with AI.md not found from %s", workingDirectory)
	return ""
}

func TestRegisteredRouteMatchesDoesNotTreatAPIRootAsEveryEndpoint(t *testing.T) {
	patterns := []string{"/api/v1/", "/api/v1/projects/"}
	if registeredRouteMatches(patterns, http.MethodGet, "/api/v1/users/security", "administration") {
		t.Fatal("versioned API fallback matched an unregistered endpoint")
	}
	if !registeredRouteMatches(patterns, http.MethodGet, "/api/v1/projects/42/pipelines", "administration") {
		t.Fatal("project subroute was not matched by its registered dispatch prefix")
	}
}
