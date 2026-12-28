package server

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/mode"
)

func TestDebugRoutesAreConditionalAndRequireOperatorToken(t *testing.T) {
	previousMode := mode.GetCurrentAppMode()
	previousDebug := mode.IsDebugEnabled()
	t.Cleanup(func() {
		mode.SetAppMode(previousMode.String())
		mode.SetDebugEnabled(previousDebug)
	})
	operatorToken := "adm_0123456789abcdefghijklmnopqrstuv"

	mode.SetAppMode("production")
	production := &Server{router: newRouteMux()}
	production.registerDebugRoutes()
	if patterns := registeredPatterns(production.router); len(patterns) != 0 {
		t.Fatalf("production debug routes = %v, want none", patterns)
	}

	mode.SetAppMode("debug")
	debug := &Server{
		router:            newRouteMux(),
		operatorTokenHash: sha256.Sum256([]byte(operatorToken)),
		config:            &config.Config{EncryptionKey: "secret-encryption-key", WebhookSecret: "secret-webhook", FirstStartOperatorToken: operatorToken},
	}
	debug.registerDebugRoutes()

	unauthenticated := httptest.NewRecorder()
	debug.router.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, "/debug/memory", nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated debug response = %d, want 401", unauthenticated.Code)
	}

	request := httptest.NewRequest(http.MethodGet, "/debug/config", nil)
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response := httptest.NewRecorder()
	debug.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated debug config = %d: %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), operatorToken) || strings.Contains(response.Body.String(), "secret-encryption-key") || strings.Contains(response.Body.String(), "secret-webhook") {
		t.Fatalf("debug config exposed secret values: %s", response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/debug/pprof/cmdline", nil)
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response = httptest.NewRecorder()
	debug.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != filepath.Base(os.Args[0]) {
		t.Fatalf("sanitized pprof cmdline = (%d, %q)", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/debug/routes", nil)
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response = httptest.NewRecorder()
	debug.router.ServeHTTP(response, request)
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Count int `json:"count"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || !envelope.OK || envelope.Data.Count == 0 {
		t.Fatalf("debug route listing = %+v, error %v, response %s", envelope, err, response.Body.String())
	}
}

func TestDebugComponentGalleryRendersCatalogStatesAndThemes(t *testing.T) {
	response := httptest.NewRecorder()
	(&Server{}).handleDebugComponents(response, httptest.NewRequest(http.MethodGet, "/debug/components", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("component gallery status = %d", response.Code)
	}
	body := response.Body.String()
	if !strings.Contains(body, `class="input"`) {
		t.Fatal("component gallery does not use the catalog input class")
	}
	for _, sample := range []string{
		`data-theme="dark" dir="ltr"`,
		`data-theme="dark" dir="rtl"`,
		`data-theme="light" dir="ltr"`,
		`data-theme="light" dir="rtl"`,
		`class="toggle"`,
		`class="check-box"`,
		`class="tile" aria-checked="true"`,
		`class="alert alert-error"`,
		`class="toast toast-success"`,
		`class="hub-link"`,
		`class="hub-item"`,
		`class="search-form" role="search"`,
		`class="search-form-row"`,
		`class="input input-group-input"`,
		`class="filter-bar"`,
		`class="result-list result-list--grid"`,
		`class="result-item"`,
		`class="pagination-link" href="?page=2" aria-current="page"`,
		`class="stats-grid grid"`,
		`class="tag tag--removable"`,
		`class="tag-remove"`,
		`class="progress progress-lg"`,
		`class="admin-nav-item"`,
		`class="contact-review-card"`,
		`class="btn btn-primary btn-icon"`,
		`class="btn btn-primary btn--block"`,
		`aria-pressed="true"`,
		`class="tile tile-sm"`,
		`class="tile tile-lg"`,
		`class="tile tile-xl"`,
		`class="badge badge-ok badge-sm"`,
		`class="badge badge-warning badge-lg"`,
		`class="input input-sm"`,
		`class="check-box" type="radio"`,
		`class="toast toast-warning"`,
		`class="modal" open`,
		`popover="manual"`,
		`data-empty-label="No rows"`,
		`class="empty-state empty-state-xl"`,
		`class="icon icon-xl icon--mirror"`,
		`class="search-form search-form--lead"`,
		`class="form-group form-group--error"`,
		`class="form-group form-group--success"`,
		`class="toggle-help"`,
		`class="tile-icon"`,
		`class="tile-label"`,
		`class="alert-title"`,
		`class="toast-container"`,
		`class="toast-progress"`,
		`class="toast-close"`,
		`class="data-table data-table-sm"`,
		`class="nav-checkbox"`,
		`class="footer-onion"`,
		`class="footer-i2p"`,
		`class="info-label"`,
		`class="info-value"`,
		`class="site-banner-close"`,
		`class="site-banner site-banner-success"`,
		`class="site-banner site-banner-warning"`,
		`class="site-banner site-banner-error"`,
		`aria-label="Component state matrix samples"`,
		`aria-label="First page"`,
		`aria-label="Last page"`,
		`aria-label="Disabled and read-only states"`,
		`Read-only select`,
		`type="hidden" name="sort" value="newest"`,
		`Disabled off`,
		`name="disabled-radio-`,
		`One-page results omit pagination.`,
		`class="modal" open closing`,
		`class="stat-value">worker-identifier-with-a-long-value-that-wraps-within-the-stat-card`,
		`aria-invalid="true"`,
	} {
		if !strings.Contains(body, sample) {
			t.Errorf("component gallery is missing catalog sample %q", sample)
		}
	}
	if strings.Contains(body, `aria-label="Pagination"`) {
		t.Fatal("one-page results render pagination controls")
	}
	components, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, selector := range []string{
		".search-form", ".search-form-row", ".filter-bar", ".result-list--grid",
		".hub-item", ".form-group-label", ".input-sm", ".input-lg", ".btn-ghost", ".btn-xl",
		".result-item:focus-visible", ".pagination-link[aria-current=\"page\"]",
		".stat-value", ".tag--removable", ".tag-remove:focus-visible",
		".progress-sm", ".progress-lg", ".page-header--hero .page-title", ".hub-icon",
		".btn-icon", ".btn--block", ".btn:active", ".btn[aria-pressed=\"true\"]",
		".tile-sm", ".tile-lg", ".tile-xl", ".badge-sm", ".badge-lg",
		".icon-sm", ".icon-lg", ".icon-xl", ".icon-hero", ".icon--mirror:dir(rtl)",
		".check-box[type=\"radio\"]:checked::before", ".toast-removing", ".modal[open]",
		".table-wrapper[data-empty-label]::after",
		".alert-title", ".toast-success", ".toast-info", ".toast-warning", ".toast-error",
		".modal:popover-open", ".toggle-lg", ".toggle-sm",
		".form-group-error", ".form-group--error", ".form-group--success",
		".toggle-help", ".tile-icon", ".tile-label", ".toast-container", ".toast-progress", ".toast-close",
		".data-table-sm", ".nav-checkbox", ".footer-onion", ".footer-i2p", ".info-label", ".info-value",
		".empty-state-icon", ".empty-state-title", ".empty-state-message", ".site-banner-close",
		".modal[closing]", ".result-title", ".stat-value",
	} {
		if !strings.Contains(string(components), selector) {
			t.Errorf("component stylesheet is missing shared pattern selector %q", selector)
		}
	}
	if strings.Contains(body, "form-input") {
		t.Fatal("component gallery contains the retired form-input class")
	}
}

func TestDebugRoutesRegisterAsInternalRoutes(t *testing.T) {
	previousMode := mode.GetCurrentAppMode()
	previousDebug := mode.IsDebugEnabled()
	t.Cleanup(func() {
		mode.SetAppMode(previousMode.String())
		mode.SetDebugEnabled(previousDebug)
	})
	mode.SetAppMode("debug")
	mode.SetDebugEnabled(true)

	server := &Server{router: newRouteMux()}
	server.registerDebugRoutes()
	if server.routeRegistry == nil {
		t.Fatal("debug route registration did not initialize RouteRegistry")
	}

	want := map[string]struct{}{
		"GET /debug/pprof": {}, "GET /debug/pprof/heap": {}, "GET /debug/pprof/goroutine": {},
		"GET /debug/pprof/allocs": {}, "GET /debug/pprof/block": {}, "GET /debug/pprof/mutex": {},
		"GET /debug/pprof/threadcreate": {}, "GET /debug/pprof/cmdline": {}, "GET /debug/pprof/profile": {},
		"GET /debug/pprof/symbol": {}, "POST /debug/pprof/symbol": {}, "GET /debug/pprof/trace": {},
		"GET /debug/vars": {}, "GET /debug/config": {}, "GET /debug/routes": {}, "GET /debug/cache": {},
		"GET /debug/db": {}, "GET /debug/scheduler": {}, "GET /debug/memory": {}, "GET /debug/goroutines": {},
		"GET /debug/error500": {}, "GET /debug/components": {},
	}
	got := make(map[string]struct{})
	for _, route := range server.routeRegistry.Routes() {
		key := route.Method + " " + route.Path
		if _, expected := want[key]; !expected {
			t.Errorf("unexpected debug route in registry: %q", key)
		}
		if route.Kind != string(RouteClassInternal) || !route.Internal || route.Listed || route.Auth != "operator" {
			t.Errorf("debug route %q has incorrect metadata: %+v", key, route)
		}
		got[key] = struct{}{}
	}
	if len(got) != len(want) {
		t.Errorf("registered debug routes = %d, want %d", len(got), len(want))
	}
	for key := range want {
		if _, ok := got[key]; !ok {
			t.Errorf("debug route %q is missing from RouteRegistry", key)
		}
	}
	if visible := server.routeRegistry.MCPRoutes(); len(visible) != 0 {
		t.Errorf("MCP exposes %d INTERNAL debug routes", len(visible))
	}
}
