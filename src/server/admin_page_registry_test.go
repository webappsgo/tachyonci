package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequiredAdminPageRoutesAreMounted(t *testing.T) {
	root := repositoryRootForDrift(t)
	contents, err := os.ReadFile(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatalf("read AI.md admin page registry: %v", err)
	}
	const heading = "### Required Admin Pages"
	start := strings.Index(string(contents), heading)
	if start < 0 {
		t.Fatal("AI.md has no Required Admin Pages registry")
	}
	section := strings.Split(string(contents[start+len(heading):]), "### Settings Page Layout")[0]
	srv := newRouterIntegrationServer(t)
	patterns := registeredPatterns(srv.router)
	for _, route := range srv.routeRegistry.MountedRoutes() {
		patterns = append(patterns, route.Method+" "+route.Path)
	}
	checked := 0
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "| `/server/{admin_path}") {
			continue
		}
		columns := strings.Split(line, "|")
		if len(columns) < 4 {
			t.Errorf("malformed AI.md admin page registry row: %q", line)
			continue
		}
		path := strings.Trim(strings.TrimSpace(columns[1]), "`")
		method := strings.TrimSpace(columns[2])
		if method != http.MethodGet {
			t.Errorf("admin page %s uses method %q, want GET", path, method)
			continue
		}
		if strings.HasSuffix(path, "/billing") {
			continue
		}
		if strings.Contains(path, "/moderation/orgs") {
			continue
		}
		path = strings.Replace(path, "/server/{admin_path}", "/server/administration", 1)
		checked++
		if !registeredRouteMatches(patterns, method, path, "administration") {
			t.Errorf("AI.md admin page %s is not mounted", path)
		}
	}
	if checked == 0 {
		t.Fatal("AI.md admin page registry contained no checked routes")
	}
}

func TestAdminManagedPageAPIRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]struct{}{
		"GET /api/v1/server/administration/pages":                 {},
		"DELETE /api/v1/server/administration/pages/{page}":       {},
		"POST /api/v1/server/administration/pages/{page}/preview": {},
		"GET /api/v1/server/administration/pages/about":           {},
		"PATCH /api/v1/server/administration/pages/about":         {},
		"GET /api/v1/server/administration/pages/privacy":         {},
		"PATCH /api/v1/server/administration/pages/privacy":       {},
		"GET /api/v1/server/administration/pages/contact":         {},
		"PATCH /api/v1/server/administration/pages/contact":       {},
		"GET /api/v1/server/administration/pages/help":            {},
		"PATCH /api/v1/server/administration/pages/help":          {},
		"GET /api/v1/server/administration/pages/terms":           {},
		"PATCH /api/v1/server/administration/pages/terms":         {},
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
		t.Errorf("administrator managed-page API routes missing from RouteRegistry: %v", want)
	}
}

func TestRequiredAdminWebActionsAreMounted(t *testing.T) {
	root := repositoryRootForDrift(t)
	contents, err := os.ReadFile(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatalf("read AI.md admin action registry: %v", err)
	}
	const heading = "#### Admin web actions (HTML, no JavaScript)"
	start := strings.Index(string(contents), heading)
	if start < 0 {
		t.Fatal("AI.md has no Admin web actions registry")
	}
	section := strings.Split(string(contents[start+len(heading):]), "### Settings Page Layout")[0]
	srv := newRouterIntegrationServer(t)
	patterns := registeredPatterns(srv.router)
	for _, route := range srv.routeRegistry.MountedRoutes() {
		patterns = append(patterns, route.Method+" "+route.Path)
	}
	checked := 0
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "| `POST /server/{admin_path}") {
			continue
		}
		columns := strings.Split(line, "|")
		if len(columns) < 3 {
			t.Errorf("malformed AI.md admin action registry row: %q", line)
			continue
		}
		action := strings.Trim(strings.TrimSpace(columns[1]), "`")
		method, path, ok := strings.Cut(action, " ")
		if !ok || method != http.MethodPost {
			t.Errorf("invalid AI.md admin action %q", action)
			continue
		}
		path = strings.Replace(path, "/server/{admin_path}", "/server/administration", 1)
		if !srv.config.Server.UsersEnabled && strings.HasPrefix(path, "/server/administration/users") ||
			!srv.config.Server.UsersEnabled && path == "/server/administration/moderation/users" {
			continue
		}
		checked++
		if !registeredRouteMatches(patterns, method, path, srv.config.Server.AdminPath) {
			t.Errorf("AI.md admin action %s is not mounted", action)
		}
	}
	if checked == 0 {
		t.Fatal("AI.md admin action registry contained no checked actions")
	}
}
