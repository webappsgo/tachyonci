package server

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/common/publicip"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/mode"
)

// StartupMaintenanceHandler keeps health and operator guidance available while
// the application cannot connect to its database.
type StartupMaintenanceHandler struct {
	config                 *config.Config
	renderer               *TemplateRenderer
	started                time.Time
	mu                     sync.RWMutex
	attempts               int
	last                   *time.Time
	next                   *time.Time
	exhausted              bool
	usersDatabaseAvailable bool
	sessionVerifier        func(*http.Request) (*admin.Account, error)
}

// NewStartupMaintenanceHandler prepares a database-independent maintenance
// page renderer and handler.
func NewStartupMaintenanceHandler(cfg *config.Config) (*StartupMaintenanceHandler, error) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		return nil, err
	}
	return &StartupMaintenanceHandler{config: cfg, renderer: renderer, started: time.Now().UTC(), usersDatabaseAvailable: true}, nil
}

// SetSessionAccess configures whether normal administrator sessions can be
// verified while the main server is in startup maintenance.
func (h *StartupMaintenanceHandler) SetSessionAccess(usersDatabaseAvailable bool, verifier func(*http.Request) (*admin.Account, error)) {
	h.mu.Lock()
	h.usersDatabaseAvailable = usersDatabaseAvailable
	h.sessionVerifier = verifier
	h.mu.Unlock()
}

// RecordRetry updates the public self-healing status without exposing the
// underlying connection error or its credentials.
func (h *StartupMaintenanceHandler) RecordRetry(attempt int, attemptedAt time.Time, next *time.Time, exhausted bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.attempts = attempt
	h.last = &attemptedAt
	h.next = next
	h.exhausted = exhausted
}

// ScheduleRetry publishes the next recovery time before the first retry runs.
func (h *StartupMaintenanceHandler) ScheduleRetry(next time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.next = &next
}

func (h *StartupMaintenanceHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	security := (&Server{config: h.config}).SecurityHeadersMiddleware(http.HandlerFunc(h.serve))
	security.ServeHTTP(w, r)
}

func (h *StartupMaintenanceHandler) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/server/preferences" && r.Method == http.MethodPost {
		if r.ParseForm() == nil && isThemeToggleForm(r) {
			(&Server{config: h.config}).handleThemePreference(w, r)
			return
		}
	}
	if isHealthEndpointPath(r.URL.Path, h.config.Server.APIVersion) {
		h.serveHealth(w, r)
		return
	}
	if r.URL.Path == "/server/"+h.config.Server.AdminPath || r.URL.Path == "/server/"+h.config.Server.AdminPath+"/" {
		h.serveDashboard(w, r)
		return
	}
	h.setMaintenanceHeaders(w)
	w.Header().Set("X-Maintenance-Mode", "true")
	w.Header().Set("X-Maintenance-Reason", "database_connection")
	apiresponse.ErrorWithDetails(w, "MAINTENANCE", "Server is in maintenance mode due to: Database connection failed", map[string]any{
		"reason": "database_connection", "self_healing": !h.retryExhausted(),
	})
}

func isHealthEndpointPath(path, apiVersion string) bool {
	switch path {
	case "/server/healthz", "/healthz", "/livez", "/readyz":
		return true
	}
	return path == "/api/healthz" || path == "/api/"+apiVersion+"/server/healthz" || path == "/api/"+apiVersion+"/server/healthz.txt"
}

func (h *StartupMaintenanceHandler) retryExhausted() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.exhausted
}

func (h *StartupMaintenanceHandler) health(language string) HealthResponse {
	h.mu.RLock()
	defer h.mu.RUnlock()
	name := h.config.Server.ApplicationName
	if name == "" {
		name = "TachyonCI"
	}
	description := strings.TrimSpace(h.config.Server.BrandingDescription)
	if description == "" {
		description = "TachyonCI (CI/CD Application Server for Continuous Integration) is a complete CI/CD platform delivered as a single static Go binary."
	}
	response := HealthResponse{
		Project: HealthProject{
			Name:        name,
			Tagline:     resolveBrandingText(h.config.Server.Tagline, h.config.Server.TaglineTranslations, language),
			Description: resolveBrandingText(description, h.config.Server.BrandingDescriptionTranslations, language),
		},
		Status: "maintenance",
		Maintenance: &HealthMaintenanceInfo{
			Reason: "database_connection", Message: i18n.TranslateFormat(language, "maintenance_page.database_failed", nil), Since: h.started,
			SelfHealing: HealthSelfHealingInfo{Enabled: !h.exhausted, Exhausted: h.exhausted, Attempts: h.attempts, LastAttempt: h.last, NextAttempt: h.next},
		},
		Version: config.Version(), GoVersion: runtime.Version(),
		Build:  HealthBuild{Commit: shortCommit(config.CommitID()), Date: healthBuildDate()},
		Uptime: compactHealthUptime(time.Since(h.started)), Mode: mode.GetAppModeString(), Timestamp: time.Now().UTC().Truncate(time.Second),
		Cluster: HealthCluster{Enabled: h.config.Cluster.Enabled},
		Features: HealthFeatures{
			Tor:   HealthTor{Enabled: false, Running: false, State: "disabled", Status: "disabled", Hostname: ""},
			I2P:   HealthI2P{Enabled: false, Running: false, State: "disabled", Status: "disabled", Hostname: "", Provider: "none"},
			GeoIP: "active", Cache: HealthFallback{}, Database: healthDatabaseFallback(h.config.Database.Type),
			MultiUser: h.config.Server.UsersEnabled,
		},
		Checks: HealthChecks{Database: "error", Cache: "ok", Disk: "ok", Scheduler: "error"},
		Stats:  HealthStats{},
	}
	if response.Cluster.Enabled {
		response.Cluster.Status = "disconnected"
		response.Checks.Cluster = "degraded"
	}
	addresses, checkedAt := publicip.Snapshot()
	for _, address := range addresses {
		if address.Is4() && response.PublicIPs.IPv4 == "" {
			response.PublicIPs.IPv4 = address.String()
		} else if address.Is6() && response.PublicIPs.IPv6 == "" {
			response.PublicIPs.IPv6 = address.String()
		}
	}
	if !checkedAt.IsZero() {
		response.PublicIPs.LastChecked = &checkedAt
	}
	return response
}

func (h *StartupMaintenanceHandler) serveHealth(w http.ResponseWriter, r *http.Request) {
	h.setMaintenanceHeaders(w)
	w.Header().Set("X-Maintenance-Mode", "true")
	w.Header().Set("X-Maintenance-Reason", "database_connection")
	status := h.health(requestPageLanguage(r))
	switch negotiateHealthzFormat(r) {
	case "html":
		h.serveHealthPage(w, r, status)
		return
	case "api-text":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		writeAPIHealthText(w, status)
	case "text":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		writeFrontendHealthText(w, status)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(status)
	}
}

func (h *StartupMaintenanceHandler) serveHealthPage(w http.ResponseWriter, r *http.Request, health HealthResponse) {
	lang := requestPageLanguage(r)
	theme := h.config.Server.UI.Theme
	if theme != "dark" && theme != "light" && theme != "auto" {
		theme = "dark"
	}
	if hasPreferencesConsent(r) {
		if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
			theme = cookie.Value
		}
	}
	baseURL := baseURLFromRequest(r, h.config.Server.BaseURL)
	description := resolveBrandingText(h.config.Server.BrandingDescription, h.config.Server.BrandingDescriptionTranslations, lang)
	if description == "" {
		description = health.Project.Description
	}
	data := struct {
		PageData
		Health HealthResponse
	}{
		PageData: PageData{
			Title: i18n.T(lang, "health_page.title"), BaseURL: baseURL, Lang: i18n.Normalize(lang), Dir: i18n.Direction(lang),
			TimeZone: resolveRequestTimeZone("", h.config.Server.Scheduler.Timezone), DateFormat: "auto", TimeFormat: "auto", FontSize: "medium",
			Theme: theme, ThemeNext: nextTheme(theme), RuntimeCSS: true,
			RuntimeCSSVersion: runtimeCSSVersion(h.config.Server.UI.Accent, h.config.Server.WebUINotifications),
			CurrentPath:       prefixedPath(baseURL, r.URL.Path), SiteName: health.Project.Name, Version: config.Version(), Mode: health.Mode,
			AdminPath: h.config.Server.AdminPath, APIVersion: h.config.Server.APIVersion, Tagline: health.Project.Tagline, Description: description,
			CurrentYear: time.Now().Year(), CSPNonce: CSPNonceFromRequest(r), NoIndex: true, Robots: "noindex,nofollow",
		},
		Health: health,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	if err := h.renderer.Render(w, "layout/public.tmpl", "page/healthz.tmpl", data); err != nil {
		lang := requestPageLanguage(r)
		title := template.HTMLEscapeString(i18n.T(lang, "health_page.title"))
		message := template.HTMLEscapeString(i18n.T(lang, "maintenance_page.fallback"))
		_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"%s\" dir=\"%s\"><title>%s</title><h1>%s</h1><p>%s</p></html>", template.HTMLEscapeString(lang), template.HTMLEscapeString(i18n.Direction(lang)), title, title, message)
	}
}

func (h *StartupMaintenanceHandler) serveDashboard(w http.ResponseWriter, r *http.Request) {
	h.setMaintenanceHeaders(w)
	w.Header().Set("X-Maintenance-Mode", "true")
	w.Header().Set("X-Maintenance-Reason", "database_connection")
	h.mu.RLock()
	usersAvailable, verifier := h.usersDatabaseAvailable, h.sessionVerifier
	h.mu.RUnlock()
	var account *admin.Account
	if usersAvailable {
		if verifier == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var err error
		account, err = verifier(r)
		if err != nil || account == nil {
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			return
		}
	}
	lang := requestPageLanguage(r)
	theme := h.config.Server.UI.Theme
	if theme != "dark" && theme != "light" && theme != "auto" {
		theme = "dark"
	}
	if hasPreferencesConsent(r) {
		if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
			theme = cookie.Value
		}
	}
	state := h.health(lang)
	data := struct {
		PageData
		Health         HealthResponse
		MissingContact bool
	}{
		PageData: PageData{
			Title: i18n.T(lang, "maintenance_page.title"), Lang: i18n.Normalize(lang), Dir: i18n.Direction(lang),
			SiteName: state.Project.Name, AdminPath: h.config.Server.AdminPath, APIVersion: h.config.Server.APIVersion,
			TimeZone: resolveRequestTimeZone("", h.config.Server.Scheduler.Timezone), DateFormat: "auto", TimeFormat: "auto", FontSize: "medium",
			Theme: theme, ThemeNext: nextTheme(theme), CurrentPath: r.URL.RequestURI(), Version: config.Version(),
			CurrentYear: time.Now().Year(), CSPNonce: CSPNonceFromRequest(r), MaintenanceShell: account == nil, NoIndex: true, Robots: "noindex,nofollow",
			User: maintenanceAdminUser(account),
		},
		Health: state, MissingContact: strings.TrimSpace(h.config.Server.Contact.Admin.Email) == "",
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	if err := h.renderer.Render(w, "layout/admin.tmpl", "page/maintenance.tmpl", data); err != nil {
		title := template.HTMLEscapeString(i18n.T(lang, "maintenance_page.title"))
		message := template.HTMLEscapeString(i18n.T(lang, "maintenance_page.fallback"))
		siteName := template.HTMLEscapeString(state.Project.Name)
		_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"%s\" dir=\"%s\"><body class=\"page-admin-panel\"><a class=\"skip-link\" href=\"#main-content\">%s</a><header class=\"admin-header\"><a class=\"admin-brand\" href=\"/server/%s\">%s</a><span class=\"badge badge-warning\">%s</span></header><main id=\"main-content\" class=\"site-main\"><h1 class=\"page-title\">%s</h1><p>%s</p></main><footer class=\"admin-footer\">%s</footer></body></html>", template.HTMLEscapeString(lang), template.HTMLEscapeString(i18n.Direction(lang)), template.HTMLEscapeString(i18n.T(lang, "public_nav.skip_main")), template.HTMLEscapeString(h.config.Server.AdminPath), siteName, title, title, message, siteName)
	}
}

func maintenanceAdminUser(account *admin.Account) *UserContext {
	if account == nil {
		return nil
	}
	return &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}
}

func (h *StartupMaintenanceHandler) setMaintenanceHeaders(w http.ResponseWriter) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if !h.exhausted {
		seconds := int((h.config.Server.Maintenance.RetryInterval + time.Second - 1) / time.Second)
		if seconds < 1 {
			seconds = 30
		}
		w.Header().Set("Retry-After", fmt.Sprint(seconds))
	}
}
