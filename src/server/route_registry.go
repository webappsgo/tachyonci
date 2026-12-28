package server

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// Route is the shared HTTP route contract used by registration and discovery.
// See AI.md PART 14 for the field semantics.
type Route struct {
	Method      string
	Kind        string
	Path        string
	OperationID string
	Summary     string
	Auth        string
	Listed      bool
	Internal    bool
	MountedWhen string
	Request     any
	Response    any
	Primary     string
	Message     string
	Binary      string
	Handler     http.HandlerFunc
}

// RouteRegistry owns API, PAGE, and INTERNAL route definitions. It retains the
// full contract, including conditionally disabled routes, while mounting only
// routes whose conditions are enabled.
type RouteRegistry struct {
	mu        sync.RWMutex
	mux       interface{ Handle(string, http.Handler) }
	condition func(string) bool
	routes    []Route
	keys      map[string]struct{}
	ids       map[string]struct{}
	fallbacks map[string]*http.ServeMux
}

// NewRouteRegistry creates a route registry. condition resolves stable config
// predicate names in MountedWhen. It may be nil when every route is unconditional.
func NewRouteRegistry(mux interface{ Handle(string, http.Handler) }, condition func(string) bool) *RouteRegistry {
	return &RouteRegistry{
		mux:       mux,
		condition: condition,
		keys:      make(map[string]struct{}),
		ids:       make(map[string]struct{}),
		fallbacks: make(map[string]*http.ServeMux),
	}
}

// Add validates and records route, mounting it when its condition is enabled.
func (registry *RouteRegistry) Add(route Route) error {
	if registry == nil {
		return fmt.Errorf("route registry is nil")
	}
	if err := validateRoute(route); err != nil {
		return err
	}
	if registry.mux == nil {
		return fmt.Errorf("route registry has no HTTP mux")
	}

	registry.mu.Lock()
	defer registry.mu.Unlock()

	key := route.Method + " " + route.Path
	if _, exists := registry.keys[key]; exists {
		return fmt.Errorf("duplicate route %q", key)
	}
	if _, exists := registry.ids[route.OperationID]; exists {
		return fmt.Errorf("duplicate route operation ID %q", route.OperationID)
	}

	if route.MountedWhen != "" && registry.condition == nil {
		return fmt.Errorf("route %q requires condition resolver for %q", key, route.MountedWhen)
	}
	if err := registry.mount(route); err != nil {
		return err
	}

	registry.routes = append(registry.routes, route)
	registry.keys[key] = struct{}{}
	registry.ids[route.OperationID] = struct{}{}
	return nil
}

func (registry *RouteRegistry) mount(route Route) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("mount route %q: %v", route.Method+" "+route.Path, recovered)
		}
	}()
	handler := route.Handler
	if route.MountedWhen != "" {
		handler = func(w http.ResponseWriter, request *http.Request) {
			if !registry.condition(route.MountedWhen) {
				http.NotFound(w, request)
				return
			}
			route.Handler(w, request)
		}
	}
	pattern := route.Method + " " + route.Path
	// The root fallback also dispatches sitemap paths and unknown paths, so the
	// homepage remains a Route value and is served through that dispatcher.
	if route.Method == http.MethodGet && route.Path == "/" {
		if recorder, ok := registry.mux.(interface{ record(string) }); ok {
			recorder.record(pattern)
		}
		return nil
	}
	// Administrator account routes share one outer pattern and keep their method
	// and path matching inside a dedicated ServeMux.
	if strings.Contains(route.Path, "/{admin_username}/") {
		groupPattern := strings.Split(route.Path, "/{admin_username}/")[0] + "/{admin_username}/{rest...}"
		groupMux, mounted := registry.fallbacks[groupPattern]
		if !mounted {
			groupMux = http.NewServeMux()
			groupMux.Handle(pattern, handler)
			registry.mux.Handle(groupPattern, groupMux)
			registry.fallbacks[groupPattern] = groupMux
		} else {
			groupMux.Handle(pattern, handler)
		}
		return nil
	}
	// Go's ServeMux cannot express a wildcard embedded in a path segment.
	// The symbolic sitemap route is dispatched by the server's root handler.
	if route.Path == "/sitemap-{n}.xml" {
		if recorder, ok := registry.mux.(interface{ record(string) }); ok {
			recorder.record(pattern)
		}
		return nil
	}
	pattern = strings.Replace(pattern, "{project_name}-agent-{os}-{arch}", "{filename}", 1)
	// The fallback must receive unsupported methods so change-password can answer 405.
	if route.Method == http.MethodGet && route.Path == "/.well-known/" {
		pattern = route.Path
	}
	// Keep unsupported Jenkins methods on the compatibility handler so it can return its documented 405 response.
	if route.Method == http.MethodGet && route.Path == "/api/json" {
		registry.mux.Handle(route.Path, handler)
	}
	registry.mux.Handle(pattern, handler)
	if route.Method == http.MethodGet && route.Path == "/server" {
		registry.mux.Handle(route.Path, handler)
	}
	if route.Binary != "" && route.Method == http.MethodGet {
		pathPattern := strings.TrimPrefix(pattern, http.MethodGet+" ")
		registry.mux.Handle(pathPattern, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		}))
	}
	return nil
}

// Routes returns the full registered contract, including routes disabled by
// their MountedWhen condition. Returned slices cannot mutate registry state.
func (registry *RouteRegistry) Routes() []Route {
	if registry == nil {
		return nil
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	return append([]Route(nil), registry.routes...)
}

// MountedRoutes returns only route definitions actually mounted on the mux.
func (registry *RouteRegistry) MountedRoutes() []Route {
	if registry == nil {
		return nil
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	routes := make([]Route, 0, len(registry.routes))
	for _, route := range registry.routes {
		if registry.isMounted(route) {
			routes = append(routes, route)
		}
	}
	return routes
}

// OpenAPISuperset returns all listed routes permitted in OpenAPI, including
// conditional routes that the build-time document marks with x-mounted-when.
func (registry *RouteRegistry) OpenAPISuperset() []Route {
	return registry.allVisibleRoutes(func(route Route) bool {
		return isOpenAPIListedRoute(route) && route.Listed && route.Auth != "operator" && route.Auth != "service" && route.Auth != "setup"
	})
}

// OpenAPIRoutes returns listed routes visible in OpenAPI. Operator-only,
// service-authenticated, and INTERNAL routes are excluded by the AI.md contract.
func (registry *RouteRegistry) OpenAPIRoutes() []Route {
	return registry.visibleRoutes(func(route Route) bool {
		return isOpenAPIListedRoute(route) && route.Listed && route.Auth != "operator" && route.Auth != "service" && route.Auth != "setup"
	})
}

func isOpenAPIListedRoute(route Route) bool {
	return routeClass(route) == RouteClassAPI ||
		route.Path == "/server/auth/oidc/{provider}/backchannel-logout" && route.Method == http.MethodPost
}

// LLMSRoutes returns listed routes visible in llms.txt.
func (registry *RouteRegistry) LLMSRoutes() []Route {
	return registry.visibleRoutes(func(route Route) bool {
		class := routeClass(route)
		return route.Listed && !route.Internal && (class == RouteClassAPI || class == RouteClassPage) &&
			route.Auth != "operator" && route.Auth != "service" && route.Auth != "setup"
	})
}

// MCPRoutes returns API routes that may be considered for MCP authorization.
// The caller still filters these by the caller's token scope.
func (registry *RouteRegistry) MCPRoutes() []Route {
	return registry.visibleRoutes(func(route Route) bool {
		return routeClass(route) == RouteClassAPI && !route.Internal && route.Auth != "service" && route.Auth != "setup" && route.Auth != "session" && !isGraphQLTransportRoute(route.Path) && !isMCPTransportRoute(route.Path) && !isCookiePreferencesRoute(route.Path) && !isCredentialIssuanceRoute(route.Path)
	})
}

func isGraphQLTransportRoute(path string) bool {
	return path == "/api/graphql" || strings.HasSuffix(path, "/server/graphql")
}

func isMCPTransportRoute(path string) bool {
	return path == "/mcp" || path == "/api/mcp" || strings.HasSuffix(path, "/server/mcp")
}

func isCookiePreferencesRoute(path string) bool {
	return strings.HasSuffix(path, "/server/preferences") || strings.Contains(path, "/server/preferences/")
}

func isCredentialIssuanceRoute(path string) bool {
	return strings.Contains(path, "/server/auth/")
}

// TextRoutes returns mounted route metadata for content negotiation.
func (registry *RouteRegistry) TextRoutes() []Route {
	return registry.MountedRoutes()
}

func (registry *RouteRegistry) visibleRoutes(visible func(Route) bool) []Route {
	if registry == nil {
		return nil
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	routes := make([]Route, 0, len(registry.routes))
	for _, route := range registry.routes {
		if registry.isMounted(route) && visible(route) {
			routes = append(routes, route)
		}
	}
	return routes
}

func (registry *RouteRegistry) isMounted(route Route) bool {
	return route.MountedWhen == "" || registry.condition(route.MountedWhen)
}

func (registry *RouteRegistry) allVisibleRoutes(visible func(Route) bool) []Route {
	if registry == nil {
		return nil
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	routes := make([]Route, 0, len(registry.routes))
	for _, route := range registry.routes {
		if visible(route) {
			routes = append(routes, route)
		}
	}
	return routes
}

// RouteClass identifies the discovery class implied by the route path and its
// Internal visibility flag. INTERNAL is a visibility class, not mount state.
type RouteClass string

const (
	RouteClassAPI      RouteClass = "API"
	RouteClassPage     RouteClass = "PAGE"
	RouteClassInternal RouteClass = "INTERNAL"
)

func routeClass(route Route) RouteClass {
	switch route.Kind {
	case string(RouteClassAPI):
		return RouteClassAPI
	case string(RouteClassInternal):
		return RouteClassInternal
	default:
		return RouteClassPage
	}
}

func validateRoute(route Route) error {
	if !validRouteMethod(route.Method) {
		return fmt.Errorf("route method %q is invalid", route.Method)
	}
	if route.Path == "" || !strings.HasPrefix(route.Path, "/") || strings.ContainsAny(route.Path, "?#") {
		return fmt.Errorf("route path %q must be an absolute path without query or fragment", route.Path)
	}
	pathClass := routePathClass(route.Path)
	if route.Kind != string(pathClass) {
		return fmt.Errorf("route %q has kind %q, want %q for its path", route.Path, route.Kind, pathClass)
	}
	if route.Internal != (pathClass == RouteClassInternal) {
		return fmt.Errorf("route %q internal flag must match its %q kind", route.Path, pathClass)
	}
	if route.OperationID == "" || !isCamelCaseIdentifier(route.OperationID) {
		return fmt.Errorf("route operation ID %q must be a unique camelCase identifier", route.OperationID)
	}
	if strings.TrimSpace(route.Summary) == "" || strings.ContainsAny(route.Summary, "\r\n") {
		return fmt.Errorf("route %q must have a one-line summary", route.Path)
	}
	switch route.Auth {
	case "none", "owner", "operator", "token", "service", "setup", "session":
	default:
		return fmt.Errorf("route %q has invalid auth mode %q", route.Path, route.Auth)
	}
	if route.Primary != "" && route.Response == nil {
		return fmt.Errorf("route %q declares primary field without a response model", route.Path)
	}
	if route.Handler == nil {
		return fmt.Errorf("route %q has no handler", route.Path)
	}
	return nil
}

func routePathClass(path string) RouteClass {
	if path == "/debug" || strings.HasPrefix(path, "/debug/") ||
		path == "/metrics" || strings.HasPrefix(path, "/metrics/") ||
		path == "/server/metrics" || strings.HasPrefix(path, "/server/metrics/") ||
		path == "/api/metrics" || strings.HasPrefix(path, "/api/metrics/") ||
		strings.Contains(path, "/server/metrics/") || strings.HasSuffix(path, "/server/metrics") {
		return RouteClassInternal
	}
	if strings.HasPrefix(path, "/api/") || path == "/mcp" {
		return RouteClassAPI
	}
	return RouteClassPage
}

func validRouteMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isCamelCaseIdentifier(value string) bool {
	if value == "" || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' {
			continue
		}
		return false
	}
	return true
}

func routeOperationID(method, path string) string {
	var operation strings.Builder
	operation.WriteString(strings.ToLower(method))
	for _, part := range strings.FieldsFunc(path, func(char rune) bool {
		return !routeIdentifierCharacter(char)
	}) {
		operation.WriteString(strings.ToUpper(part[:1]))
		operation.WriteString(part[1:])
	}
	return operation.String()
}

func routeIdentifierCharacter(char rune) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9'
}
