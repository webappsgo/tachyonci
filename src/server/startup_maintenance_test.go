package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/mode"
)

func TestStartupMaintenanceHealthUsesApplicationModeString(t *testing.T) {
	handler, err := NewStartupMaintenanceHandler(&config.Config{Server: config.ServerSettings{Mode: "configuration-value"}})
	if err != nil {
		t.Fatalf("NewStartupMaintenanceHandler: %v", err)
	}
	if got, want := handler.health("en").Mode, mode.GetAppModeString(); got != want {
		t.Fatalf("maintenance health mode = %q, want application mode %q", got, want)
	}
	if got := handler.health("fr").Maintenance.Message; got == "" || got == handler.health("en").Maintenance.Message {
		t.Fatalf("maintenance health message was not localized: %q", got)
	}
}

func TestStartupMaintenanceHandlerHealthDashboardAndUnavailableRoutes(t *testing.T) {
	cfg := &config.Config{Server: config.ServerSettings{
		ApplicationName: "Test TachyonCI", Mode: "production", APIVersion: "v1", AdminPath: "administration", URLDomains: []string{"maintenance.example.test"},
		Maintenance: config.MaintenanceConfig{RetryInterval: 45 * time.Second},
	}}
	handler, err := NewStartupMaintenanceHandler(cfg)
	if err != nil {
		t.Fatalf("NewStartupMaintenanceHandler: %v", err)
	}
	handler.SetSessionAccess(false, nil)
	next := time.Now().UTC().Add(45 * time.Second)
	attempted := time.Now().UTC()
	handler.RecordRetry(2, attempted, &next, false)

	healthRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	healthRequest.Header.Set("Accept", "application/json")
	healthResponse := httptest.NewRecorder()
	handler.ServeHTTP(healthResponse, healthRequest)
	if healthResponse.Code != http.StatusServiceUnavailable || healthResponse.Header().Get("Retry-After") != "45" || healthResponse.Header().Get("X-Maintenance-Reason") != "database_connection" {
		t.Fatalf("health response status/headers = %d/%v", healthResponse.Code, healthResponse.Header())
	}
	for name, expected := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "SAMEORIGIN",
		"Referrer-Policy":        "strict-origin-when-cross-origin",
	} {
		if got := healthResponse.Header().Get(name); got != expected {
			t.Errorf("security header %s = %q, want %q", name, got, expected)
		}
	}
	if healthResponse.Header().Get("Reporting-Endpoints") == "" || healthResponse.Header().Get("Report-To") == "" || healthResponse.Header().Get("NEL") == "" {
		t.Error("health response is missing reporting security headers")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(healthResponse.Body.Bytes(), &fields); err != nil {
		t.Fatalf("decode startup health fields: %v", err)
	}
	for _, key := range []string{"project", "status", "version", "go_version", "build", "uptime", "mode", "timestamp", "cluster", "features", "checks", "stats", "maintenance"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("startup maintenance health omitted required field %q", key)
		}
	}
	var health HealthResponse
	if err := json.Unmarshal(healthResponse.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	if health.Status != "maintenance" || health.Maintenance.SelfHealing.Attempts != 2 || health.Maintenance.SelfHealing.NextAttempt == nil || health.Checks.Database != "error" || health.Build.Date == "" || health.Timestamp.IsZero() {
		t.Fatalf("maintenance health = %+v", health)
	}

	apiText := httptest.NewRecorder()
	handler.ServeHTTP(apiText, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz.txt", nil))
	if apiText.Code != http.StatusServiceUnavailable || apiText.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("maintenance API text response = %d/%q", apiText.Code, apiText.Header().Get("Content-Type"))
	}
	for _, field := range []string{"project.name: Test TachyonCI", "status: maintenance", "mode: production", "go_version:", "build.date:", "maintenance.reason: database_connection", "maintenance.self_healing.attempts: 2", "features.geoip: active", "checks.database: error", "stats.requests_total: 0"} {
		if !strings.Contains(apiText.Body.String(), field) {
			t.Errorf("maintenance API text omitted %q: %s", field, apiText.Body.String())
		}
	}

	frontendText := httptest.NewRecorder()
	frontendTextRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	frontendTextRequest.Header.Set("Accept", "text/plain")
	handler.ServeHTTP(frontendText, frontendTextRequest)
	if frontendText.Code != http.StatusServiceUnavailable || !strings.Contains(frontendText.Body.String(), "Test TachyonCI") || strings.Contains(frontendText.Body.String(), "project.name:") || !strings.Contains(frontendText.Body.String(), "Build:") || !strings.Contains(frontendText.Body.String(), "Statistics") {
		t.Fatalf("maintenance frontend text response = %d: %s", frontendText.Code, frontendText.Body.String())
	}

	dashboard := httptest.NewRecorder()
	handler.ServeHTTP(dashboard, httptest.NewRequest(http.MethodGet, "/server/administration", nil))
	dashboardHTML := dashboard.Body.String()
	if dashboard.Code != http.StatusServiceUnavailable || !strings.Contains(dashboardHTML, "Maintenance mode") || !strings.Contains(dashboardHTML, "Operator guidance") || !strings.Contains(dashboardHTML, "No administrator contact address is configured") {
		t.Fatalf("maintenance dashboard response = %d: %s", dashboard.Code, dashboard.Body.String())
	}
	for _, forbidden := range []string{"href=\"#admin-nav\"", "admin-sidebar", "admin-notification-menu", "admin-profile-menu", "<form", "csrf_token", "site-header", "site-footer", "<script"} {
		if strings.Contains(dashboardHTML, forbidden) {
			t.Errorf("sessionless maintenance shell contains forbidden element %q", forbidden)
		}
	}
	if strings.Count(dashboardHTML, `class="skip-link"`) != 1 || !strings.Contains(dashboardHTML, `<main id="main-content" class="site-main">`) || !strings.Contains(dashboardHTML, `class="admin-footer"`) {
		t.Errorf("maintenance shell landmarks are nonconforming: %s", dashboardHTML)
	}
	frenchDashboard := httptest.NewRecorder()
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/administration?lang=fr", nil)
	handler.ServeHTTP(frenchDashboard, frenchRequest)
	if frenchDashboard.Code != http.StatusServiceUnavailable || !strings.Contains(frenchDashboard.Body.String(), "Mode maintenance") || !strings.Contains(frenchDashboard.Body.String(), "Conseils pour l’opérateur") || !strings.Contains(frenchDashboard.Body.String(), "Aucune adresse de contact administrateur") || strings.Contains(frenchDashboard.Body.String(), "Operator guidance") {
		t.Fatalf("French maintenance dashboard = %d: %s", frenchDashboard.Code, frenchDashboard.Body.String())
	}
	contactConfig := *cfg
	contactConfig.Server.Contact.Admin.Email = "admin@example.test"
	contactHandler, err := NewStartupMaintenanceHandler(&contactConfig)
	if err != nil {
		t.Fatal(err)
	}
	contactHandler.SetSessionAccess(false, nil)
	configuredContact := httptest.NewRecorder()
	contactHandler.ServeHTTP(configuredContact, httptest.NewRequest(http.MethodGet, "/server/administration", nil))
	if strings.Contains(configuredContact.Body.String(), "No administrator contact address is configured") || strings.Contains(configuredContact.Body.String(), "admin@example.test") {
		t.Fatalf("maintenance shell exposes contact configuration or shows a false missing-contact notice: %s", configuredContact.Body.String())
	}
	healthPage := httptest.NewRecorder()
	handler.ServeHTTP(healthPage, httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	if healthPage.Code != http.StatusServiceUnavailable || !strings.Contains(healthPage.Body.String(), `aria-labelledby="health-maintenance"`) || !strings.Contains(healthPage.Body.String(), "Database connection failed") || strings.Contains(healthPage.Body.String(), "Operator guidance") {
		t.Fatalf("HTML health response = %d: %s", healthPage.Code, healthPage.Body.String())
	}

	themedPage := httptest.NewRecorder()
	themedRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	themedRequest.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true}`)})
	themedRequest.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	handler.ServeHTTP(themedPage, themedRequest)
	if !strings.Contains(themedPage.Body.String(), `class="theme-light"`) || !strings.Contains(themedPage.Body.String(), `name="theme" value="auto"`) {
		t.Fatalf("maintenance theme did not honor the preference and next cycle: %s", themedPage.Body.String())
	}

	themePost := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("csrf_token=test-token&theme=auto"))
	themePost.Header.Set("Referer", "http://maintenance.example.test/server/administration")
	themePost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	themePost.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true}`)})
	themePost.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	themeResponse := httptest.NewRecorder()
	handler.ServeHTTP(themeResponse, themePost)
	if themeResponse.Code != http.StatusSeeOther || themeResponse.Header().Get("Location") != "/server/administration" {
		t.Fatalf("maintenance theme update = %d Location %q", themeResponse.Code, themeResponse.Header().Get("Location"))
	}
	if got := themeResponse.Result().Cookies(); len(got) != 1 || got[0].Name != "theme" || got[0].Value != "auto" {
		t.Fatalf("maintenance theme cookie = %+v", got)
	}

	other := httptest.NewRecorder()
	handler.ServeHTTP(other, httptest.NewRequest(http.MethodPost, "/api/v1/builds", strings.NewReader("{}")))
	if other.Code != http.StatusServiceUnavailable || other.Header().Get("Retry-After") != "45" || !strings.Contains(other.Body.String(), `"error":"MAINTENANCE"`) || !strings.Contains(other.Body.String(), `"reason":"database_connection"`) {
		t.Fatalf("unavailable route response = %d/%v: %s", other.Code, other.Header(), other.Body.String())
	}
}

func TestStartupMaintenanceDashboardRequiresSessionWhenUsersStoreIsAvailable(t *testing.T) {
	cfg := &config.Config{Server: config.ServerSettings{AdminPath: "administration", APIVersion: "v1"}}
	handler, err := NewStartupMaintenanceHandler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler.SetSessionAccess(true, func(r *http.Request) (*admin.Account, error) {
		if r.Header.Get("X-Test-Session") != "valid" {
			return nil, admin.ErrInvalidCredentials
		}
		return &admin.Account{ID: 7, Username: "operator", Role: "admin", Enabled: true}, nil
	})
	unauthenticated := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, "/server/administration", nil))
	if unauthenticated.Code != http.StatusUnauthorized || strings.Contains(unauthenticated.Body.String(), "Maintenance mode") {
		t.Fatalf("unauthenticated dashboard response = %d: %s", unauthenticated.Code, unauthenticated.Body.String())
	}
	authenticatedRequest := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	authenticatedRequest.Header.Set("X-Test-Session", "valid")
	authenticated := httptest.NewRecorder()
	handler.ServeHTTP(authenticated, authenticatedRequest)
	if authenticated.Code != http.StatusServiceUnavailable || !strings.Contains(authenticated.Body.String(), "admin-sidebar") || !strings.Contains(authenticated.Body.String(), "operator") {
		t.Fatalf("authenticated dashboard response = %d: %s", authenticated.Code, authenticated.Body.String())
	}
}

func TestStartupMaintenanceDashboardFailsClosedWhenAvailableUsersStoreHasNoVerifier(t *testing.T) {
	handler, err := NewStartupMaintenanceHandler(&config.Config{Server: config.ServerSettings{AdminPath: "administration"}})
	if err != nil {
		t.Fatal(err)
	}
	handler.SetSessionAccess(true, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/administration", nil))
	if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "Maintenance mode") {
		t.Fatalf("dashboard without session verifier = %d: %s", response.Code, response.Body.String())
	}
}

func TestHealthEndpointMaintenanceAllowlistUsesCanonicalRoutes(t *testing.T) {
	for _, path := range []string{
		"/server/healthz", "/healthz", "/livez", "/readyz",
		"/api/healthz", "/api/v1/server/healthz", "/api/v1/server/healthz.txt",
	} {
		if !isHealthEndpointPath(path, "v1") {
			t.Errorf("isHealthEndpointPath(%q) = false, want true", path)
		}
	}
	for _, path := range []string{
		"/api/v1/builds", "/api/v1/server/healthz.txt/extra", "/healthz.json",
		"/server/healthz.txt", "/healthz.txt", "/api/healthz.txt",
	} {
		if isHealthEndpointPath(path, "v1") {
			t.Errorf("isHealthEndpointPath(%q) = true, want false", path)
		}
	}
}

func TestStartupMaintenanceHandlerExhaustionStopsRetryHeaders(t *testing.T) {
	handler, err := NewStartupMaintenanceHandler(&config.Config{Server: config.ServerSettings{AdminPath: "administration"}})
	if err != nil {
		t.Fatal(err)
	}
	attempted := time.Now().UTC()
	handler.RecordRetry(3, attempted, nil, true)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	handler.ServeHTTP(response, request)
	var health HealthResponse
	if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if response.Header().Get("Retry-After") != "" || health.Maintenance.SelfHealing.Enabled || !health.Maintenance.SelfHealing.Exhausted || health.Maintenance.SelfHealing.NextAttempt != nil {
		t.Fatalf("exhausted recovery response = headers %v, state %+v", response.Header(), health.Maintenance.SelfHealing)
	}
}
