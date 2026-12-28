package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	commonformat "github.com/webappsgo/tachyonci/src/common/format"
	"github.com/webappsgo/tachyonci/src/common/i18n"
)

//go:embed all:template
var templatesFS embed.FS

//go:embed all:static
var staticFS embed.FS

// staticRoot is staticFS re-rooted at its "static" directory so that a request
// path, once its /static/ prefix has been stripped, maps directly onto an entry
// in the filesystem.
var staticRoot = mustSubFS(staticFS, "static")

var (
	embeddedTemplateSetsOnce sync.Once
	embeddedTemplateSets     map[string]*template.Template
	embeddedTemplateSetsErr  error
)

// mustSubFS re-roots an embedded filesystem at dir. The embed is resolved at
// compile time, so a failure here means the directory was renamed without the
// embed directive being updated — a build defect, not a runtime condition.
func mustSubFS(fsys embed.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		panic("embedded assets are missing directory " + dir + ": " + err.Error())
	}
	return sub
}

// TemplateRenderer handles HTML template rendering.
//
// Every page defines a template block named "content", so all pages cannot
// share one namespace — parsing them together makes the last page parsed win
// for every request. Each page therefore gets its own template set containing
// the layouts, partials and components plus exactly that one page.
type TemplateRenderer struct {
	sets                    map[string]*template.Template
	mu                      sync.RWMutex
	devMode                 bool
	adminHeaderDataProvider adminHeaderDataProvider
}

// SetAdminHeaderDataProvider supplies private, current-admin data used by the admin shell.
func (tr *TemplateRenderer) setAdminHeaderDataProvider(provider adminHeaderDataProvider) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.adminHeaderDataProvider = provider
}

// NewTemplateRenderer creates a new template renderer
func NewTemplateRenderer(devMode bool) (*TemplateRenderer, error) {
	tr := &TemplateRenderer{
		devMode: devMode,
	}

	if err := tr.loadTemplates(); err != nil {
		return nil, err
	}

	return tr, nil
}

// loadTemplates builds one template set per page from the embedded FS
func (tr *TemplateRenderer) loadTemplates() error {
	tr.mu.Lock()
	defer tr.mu.Unlock()

	if !tr.devMode {
		embeddedTemplateSetsOnce.Do(func() {
			embeddedTemplateSets, embeddedTemplateSetsErr = parseEmbeddedTemplateSets()
		})
		if embeddedTemplateSetsErr != nil {
			return embeddedTemplateSetsErr
		}
		tr.sets = embeddedTemplateSets
		return nil
	}

	sets, err := parseEmbeddedTemplateSets()
	if err != nil {
		return err
	}
	tr.sets = sets
	return nil
}

func parseEmbeddedTemplateSets() (map[string]*template.Template, error) {
	pages, err := pageTemplatePaths()
	if err != nil {
		return nil, err
	}

	sets := make(map[string]*template.Template, len(pages))
	for _, page := range pages {
		set := template.New("").Funcs(templateFuncs())

		set, err = set.ParseFS(templatesFS,
			"template/layout/*.tmpl",
			"template/partial/*.tmpl",
			"template/partial/public/*.tmpl",
			"template/partial/admin/*.tmpl",
			"template/component/*.tmpl",
			"template/"+page,
		)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", page, err)
		}

		sets[page] = set
	}

	return sets, nil
}

func statusBadgeClass(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "healthy", "ok", "success":
		return "badge-ok"
	case "running", "starting", "queued", "pending":
		return "badge-info"
	case "degraded", "warning":
		return "badge-warning"
	case "error", "failed", "unavailable":
		return "badge-error"
	default:
		return "badge-neutral"
	}
}

// templateFuncs returns the function map every template set shares
func templateFuncs() template.FuncMap {
	return template.FuncMap{
		"asset":       func(name string) string { return "/static/" + strings.TrimLeft(name, "/") + "?v=" + buildStamp() },
		"path":        func(parts ...any) string { return templatePath("/", parts...) },
		"pathSegment": func(value string) string { return strings.ReplaceAll(value, "/", "_") },
		"t":           i18n.T,
		"headerData":  func(int64, bool) AdminHeaderData { return AdminHeaderData{LoadFailed: true} },
		"healthStatus": func(lang, status string) string {
			if translated := i18n.T(lang, "health_page.status_"+status); translated != "" {
				return translated
			}
			return status
		},
		"complianceStatus": func(lang, status string) string {
			if translated := i18n.T(lang, "admin.section.forms.compliance_status_"+status); translated != "" {
				return translated
			}
			return status
		},
		"complianceSeverity": func(lang, severity string) string {
			if translated := i18n.T(lang, "admin.section.forms.compliance_"+severity); translated != "" {
				return translated
			}
			return severity
		},
		"tf": func(lang, key, name, value string) string {
			return i18n.TranslateFormat(lang, key, map[string]string{name: value})
		},
		"formatTime": func(value time.Time, lang, zone string, preferences ...string) string {
			dateFormat, timeFormat := "auto", "auto"
			if len(preferences) > 0 && preferences[0] != "" {
				dateFormat = preferences[0]
			}
			if len(preferences) > 1 && preferences[1] != "" {
				timeFormat = preferences[1]
			}
			return i18n.FormatTimeWithPreferences(value, lang, zone, dateFormat, timeFormat)
		},
		"relativeTime": func(value time.Time, lang string) string {
			return relativeNotificationTime(value, lang, time.Now())
		},
		"formatDate": func(value time.Time, lang, zone string, preferences ...string) string {
			dateFormat := "auto"
			if len(preferences) > 0 && preferences[0] != "" {
				dateFormat = preferences[0]
			}
			return i18n.FormatDateWithPreference(value, lang, dateFormat)
		},
		"formatCount":    commonformat.Count,
		"formatNumber":   commonformat.Number,
		"formatPercent":  commonformat.Percent,
		"formatSize":     commonformat.Size,
		"formatDuration": commonformat.Duration,
		"formatTimeOptional": func(value *time.Time, lang, zone string, preferences ...string) string {
			if value == nil {
				return ""
			}
			dateFormat, timeFormat := "auto", "auto"
			if len(preferences) > 0 && preferences[0] != "" {
				dateFormat = preferences[0]
			}
			if len(preferences) > 1 && preferences[1] != "" {
				timeFormat = preferences[1]
			}
			return i18n.FormatTimeWithPreferences(*value, lang, zone, dateFormat, timeFormat)
		},
		"statusBadgeClass": statusBadgeClass,
		"plural": func(lang, key string, count int64) string {
			maxInt := int64(^uint(0) >> 1)
			if count > maxInt {
				count = maxInt
			}
			if count < 0 {
				count = 0
			}
			return i18n.TranslatePlural(lang, key, int(count))
		},
		"overlayState": func(lang, network, state string) string {
			if network != "tor" && network != "i2p" && network != "vanity" {
				return i18n.T(lang, "admin.overlay.status_unknown")
			}
			if translated := i18n.T(lang, "admin.overlay."+network+"_state_"+state); translated != "" {
				return translated
			}
			return i18n.T(lang, "admin.overlay.status_unknown")
		},
		"eq": func(a, b interface{}) bool {
			return a == b
		},
		"inc": func(value int) int { return value + 1 },
		"dec": func(value int) int { return value - 1 },
	}
}

func relativeNotificationTime(value time.Time, lang string, now time.Time) string {
	ago := now.Sub(value)
	if ago < 0 {
		ago = 0
	}
	if ago < time.Minute {
		return i18n.T(lang, "relative_time.just_now")
	}
	if ago >= 24*time.Hour && ago < 48*time.Hour {
		return i18n.T(lang, "relative_time.yesterday")
	}
	var key string
	var count int
	switch {
	case ago < time.Hour:
		key = "plurals.duration.minutes"
		count = int(ago / time.Minute)
	case ago < 24*time.Hour:
		key = "plurals.duration.hours"
		count = int(ago / time.Hour)
	case ago < 7*24*time.Hour:
		key = "plurals.duration.days"
		count = int(ago / (24 * time.Hour))
	default:
		return i18n.FormatDateWithPreference(value, lang, "auto")
	}
	duration := i18n.TranslatePlural(lang, key, count)
	return i18n.TranslateFormat(lang, "relative_time.ago", map[string]string{"duration": duration})
}

// pageTemplatePaths lists every renderable page relative to the templates root
func pageTemplatePaths() ([]string, error) {
	var pages []string
	for _, dir := range []string{"page", "auth", "admin"} {
		entries, err := fs.Glob(templatesFS, "template/"+dir+"/*.tmpl")
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			pages = append(pages, strings.TrimPrefix(entry, "template/"))
		}
	}
	return pages, nil
}

// Render renders one page inside the named layout. layout is a path such as
// "layout/public.tmpl" and page is a path such as "page/index.tmpl".
func (tr *TemplateRenderer) Render(w http.ResponseWriter, layout, page string, data interface{}) error {
	// In development mode, reload templates on each request
	if tr.devMode {
		if err := tr.loadTemplates(); err != nil {
			return err
		}
	}

	tr.mu.RLock()
	set, ok := tr.sets[page]
	tr.mu.RUnlock()

	if !ok {
		return fmt.Errorf("unknown page template %q", page)
	}
	baseURL := "/"
	if pageData, ok := data.(interface{ TemplateBaseURL() string }); ok {
		baseURL = pageData.TemplateBaseURL()
	}
	renderSet, err := set.Clone()
	if err != nil {
		return err
	}
	tr.mu.RLock()
	adminHeaderProvider := tr.adminHeaderDataProvider
	tr.mu.RUnlock()
	renderSet.Funcs(template.FuncMap{
		"asset": func(name string) string {
			return prefixedPath(baseURL, "/static/"+strings.TrimLeft(name, "/")) + "?v=" + buildStamp()
		},
		"path":        func(parts ...any) string { return templatePath(baseURL, parts...) },
		"pathSegment": func(value string) string { return strings.ReplaceAll(value, "/", "_") },
		"headerData": func(ownerID int64, adminOwner bool) AdminHeaderData {
			if adminHeaderProvider == nil {
				return AdminHeaderData{LoadFailed: true}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			data, err := adminHeaderProvider(ctx, ownerID, adminOwner)
			if err != nil {
				return AdminHeaderData{LoadFailed: true}
			}
			return data
		},
	})

	var rendered bytes.Buffer
	if err := renderSet.ExecuteTemplate(&rendered, path.Base(layout), data); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, err = w.Write(rendered.Bytes())
	return err
}

type securityContextKey string

const (
	// cspNonceContextKey carries the per-request CSP nonce
	cspNonceContextKey securityContextKey = "csp_nonce"
	// requestIDContextKey carries the per-request identifier
	requestIDContextKey securityContextKey = "request_id"
)

// permissionsPolicy is the default Permissions-Policy: every browser feature the
// application does not use is disabled, per AI.md PART 11
const permissionsPolicy = "accelerometer=(), ambient-light-sensor=(), autoplay=(self), browsing-topics=(), camera=(), display-capture=(), encrypted-media=(self), fullscreen=(self), geolocation=(), gyroscope=(), interest-cohort=(), magnetometer=(), microphone=(), midi=(), payment=(self), picture-in-picture=(self), publickey-credentials-get=(self), screen-wake-lock=(), serial=(), storage-access=(self), usb=(), web-share=(self), xr-spatial-tracking=()"

// newCSPNonce returns a fresh base64 CSP nonce
func newCSPNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b)
}

// CSPNonceFromRequest returns the per-request CSP nonce assigned by the
// security headers middleware
func CSPNonceFromRequest(r *http.Request) string {
	if nonce, ok := r.Context().Value(cspNonceContextKey).(string); ok {
		return nonce
	}
	return ""
}

// RequestIDFromRequest returns the per-request identifier assigned by the
// security headers middleware
func RequestIDFromRequest(r *http.Request) string {
	if id, ok := r.Context().Value(requestIDContextKey).(string); ok {
		return id
	}
	return ""
}

// buildCSP assembles the Content-Security-Policy for a request. script-src is
// restricted to 'self' plus the per-request nonce so injected inline script can
// never execute
func (s *Server) buildCSP(nonce string, requests ...*http.Request) string {
	scriptSrc := "'self'"
	frameSrc := "'self'"
	if nonce != "" {
		scriptSrc += " 'nonce-" + nonce + "'"
	}
	connectSrc := "'self'"
	if len(requests) > 0 && requests[0] != nil {
		origins, _, _ := s.resolvedCORSOrigins(requests[0])
		for _, origin := range origins {
			connectSrc += " " + origin
		}
	}
	if len(requests) > 0 && requests[0] != nil && requests[0].URL.Path == "/server/contact" {
		provider := s.contactCaptchaProvider(requests[0])
		switch provider {
		case "recaptcha":
			const hosts = " https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/"
			scriptSrc += hosts
			frameSrc += hosts
			connectSrc += hosts
		case "hcaptcha":
			const hosts = " https://hcaptcha.com https://*.hcaptcha.com"
			scriptSrc += hosts
			frameSrc += hosts
			connectSrc += hosts
		}
	}

	// The analytics tag is only reachable when the operator has configured a
	// tracking ID, so its origins are added only in that case — a default
	// install never widens script-src beyond 'self' plus the nonce
	overlayHost := ""
	if len(requests) > 0 {
		overlayHost = s.overlayHostname(requests[0])
	}
	if len(requests) > 0 && s.trackingAllowed(requests[0]) && overlayHost == "" {
		trackingScript, trackingConnect := trackingCSPOrigins(s.config.Server.Tracking)
		scriptSrc += trackingScript
		connectSrc += trackingConnect
	}

	directives := []string{
		"default-src 'self'",
		"script-src " + scriptSrc,
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data: blob: https:",
		"font-src 'self' https:",
		"connect-src " + connectSrc,
		"media-src 'self' blob:",
		"worker-src 'self' blob:",
		"manifest-src 'self'",
		"frame-src " + frameSrc,
		"frame-ancestors 'self'",
		"base-uri 'self'",
		"form-action 'self'",
		"object-src 'none'",
	}

	if s.config.Server.TLSEnabled && overlayHost == "" {
		directives = append(directives, "upgrade-insecure-requests")
	}

	return strings.Join(directives, "; ")
}

// SecurityHeadersMiddleware applies the AI.md PART 11 security headers to every
// response — API, static, GraphQL and HTML alike
func (s *Server) SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := RequestIDFromRequest(r)
		if requestID == "" {
			requestID = newRequestID()
		}
		nonce := newCSPNonce()

		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("X-XSS-Protection", "1; mode=block")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("X-Permitted-Cross-Domain-Policies", "none")
		h.Set("Origin-Agent-Cluster", "?1")
		h.Set("Cross-Origin-Opener-Policy", "unsafe-none")
		h.Set("Cross-Origin-Embedder-Policy", "unsafe-none")
		h.Set("Cross-Origin-Resource-Policy", "cross-origin")
		if s.config.Server.CSP.Enabled {
			h.Set("Content-Security-Policy", s.buildCSP(nonce, r))
		} else {
			h.Del("Content-Security-Policy")
		}
		h.Set("Permissions-Policy", permissionsPolicy)
		h.Set("X-Request-ID", requestID)
		reportURL, nelURL := securityReportURLs(s, r)
		if reportURL != "" && nelURL != "" {
			h.Set("Reporting-Endpoints", `default="`+reportURL+`", nel="`+nelURL+`"`)
			h.Set("Report-To", fmt.Sprintf(`{"group":"default","max_age":10886400,"endpoints":[{"url":%q}]}, {"group":"nel","max_age":10886400,"endpoints":[{"url":%q}]}`, reportURL, nelURL))
			h.Set("NEL", `{"report_to":"nel","max_age":2592000,"include_subdomains":true}`)
		}

		// HSTS is only meaningful — and only safe — once TLS is serving
		if hsts := s.config.Server.HSTS; s.config.Server.TLSEnabled && hsts.Enabled && hsts.MaxAgeSeconds > 0 && s.overlayHostname(r) == "" {
			value := fmt.Sprintf("max-age=%d", hsts.MaxAgeSeconds)
			if hsts.IncludeSubdomains {
				value += "; includeSubDomains"
			}
			if hsts.Preload && hsts.IncludeSubdomains && hsts.MaxAgeSeconds >= 31536000 {
				value += "; preload"
			}
			h.Set("Strict-Transport-Security", value)
		} else {
			h.Del("Strict-Transport-Security")
		}

		ctx := context.WithValue(r.Context(), cspNonceContextKey, nonce)
		ctx = context.WithValue(ctx, requestIDContextKey, requestID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func securityReportURLs(s *Server, r *http.Request) (string, string) {
	if s == nil || s.config == nil {
		return "", ""
	}
	apiVersion := strings.Trim(s.config.Server.APIVersion, "/")
	if apiVersion == "" {
		apiVersion = "v1"
	}
	base := "/api/" + apiVersion + "/server/reports/"
	return s.BuildURL(r, base+"default"), s.BuildURL(r, base+"nel")
}
