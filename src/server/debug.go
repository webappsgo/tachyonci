package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"expvar"
	"fmt"
	"net/http"
	"net/http/pprof"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/mode"
)

func (s *Server) registerDebugRoutes() {
	if !mode.IsDebugEnabled() {
		return
	}
	routes := []struct {
		method  string
		path    string
		summary string
		handler http.Handler
	}{
		{http.MethodGet, "/debug/pprof", "Profile index", http.HandlerFunc(pprof.Index)},
		{http.MethodGet, "/debug/pprof/heap", "Heap memory profile", pprof.Handler("heap")},
		{http.MethodGet, "/debug/pprof/goroutine", "Goroutine stack profile", pprof.Handler("goroutine")},
		{http.MethodGet, "/debug/pprof/allocs", "Memory allocation profile", pprof.Handler("allocs")},
		{http.MethodGet, "/debug/pprof/block", "Blocking profile", pprof.Handler("block")},
		{http.MethodGet, "/debug/pprof/mutex", "Mutex contention profile", pprof.Handler("mutex")},
		{http.MethodGet, "/debug/pprof/threadcreate", "Thread creation profile", pprof.Handler("threadcreate")},
		{http.MethodGet, "/debug/pprof/cmdline", "Sanitized command line", http.HandlerFunc(s.handleDebugCmdline)},
		{http.MethodGet, "/debug/pprof/profile", "CPU profile", http.HandlerFunc(pprof.Profile)},
		{http.MethodGet, "/debug/pprof/symbol", "Symbol status", http.HandlerFunc(pprof.Symbol)},
		{http.MethodPost, "/debug/pprof/symbol", "Symbol lookup", http.HandlerFunc(pprof.Symbol)},
		{http.MethodGet, "/debug/pprof/trace", "Execution trace", http.HandlerFunc(pprof.Trace)},
		{http.MethodGet, "/debug/vars", "Runtime variables", http.HandlerFunc(s.handleDebugVars)},
		{http.MethodGet, "/debug/config", "Current sanitized configuration", http.HandlerFunc(s.handleDebugConfig)},
		{http.MethodGet, "/debug/routes", "Registered HTTP routes", http.HandlerFunc(s.handleDebugRoutes)},
		{http.MethodGet, "/debug/cache", "Cache statistics", http.HandlerFunc(s.handleDebugCache)},
		{http.MethodGet, "/debug/db", "Database statistics", http.HandlerFunc(s.handleDebugDB)},
		{http.MethodGet, "/debug/scheduler", "Scheduler task status", http.HandlerFunc(s.handleDebugScheduler)},
		{http.MethodGet, "/debug/memory", "Memory statistics", http.HandlerFunc(s.handleDebugMemory)},
		{http.MethodGet, "/debug/goroutines", "Goroutine count and stack summary", http.HandlerFunc(s.handleDebugGoroutines)},
		{http.MethodGet, "/debug/error500", "Deterministic themed server error", http.HandlerFunc(s.handleDebugError500)},
		{http.MethodGet, "/debug/components", "Shared component gallery", http.HandlerFunc(s.handleDebugComponents)},
	}
	for _, definition := range routes {
		handler := s.requireOperatorToken(definition.handler)
		s.addRegisteredRoute(Route{
			Method:      definition.method,
			Kind:        string(RouteClassInternal),
			Path:        definition.path,
			OperationID: routeOperationID(definition.method, definition.path),
			Summary:     definition.summary,
			Auth:        "operator",
			Internal:    true,
			Handler:     handler.ServeHTTP,
		})
	}
}

func (s *Server) requireOperatorToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.operator_token_required")
			return
		}
		token := strings.TrimPrefix(header, "Bearer ")
		got := sha256.Sum256([]byte(token))
		s.operatorTokenHashMu.RLock()
		operatorHash := s.operatorTokenHash
		s.operatorTokenHashMu.RUnlock()
		if operatorHash == ([32]byte{}) || subtle.ConstantTimeCompare(got[:], operatorHash[:]) != 1 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.operator_token_required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) setOperatorTokenHash(hash [32]byte) {
	s.operatorTokenHashMu.Lock()
	s.operatorTokenHash = hash
	s.operatorTokenHashMu.Unlock()
	if s.adminMiddleware != nil {
		s.adminMiddleware.SetOperatorTokenHash(hash)
	}
}

func (s *Server) operatorTokenConfigured() bool {
	s.operatorTokenHashMu.RLock()
	configured := s.operatorTokenHash != ([32]byte{})
	s.operatorTokenHashMu.RUnlock()
	return configured
}

func (s *Server) handleDebugCmdline(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintln(w, filepath.Base(os.Args[0]))
}

func (s *Server) handleDebugVars(w http.ResponseWriter, _ *http.Request) {
	values := make(map[string]json.RawMessage)
	expvar.Do(func(value expvar.KeyValue) {
		if strings.EqualFold(value.Key, "cmdline") {
			encoded, _ := json.Marshal([]string{filepath.Base(os.Args[0])})
			values[value.Key] = encoded
			return
		}
		if sensitiveDebugKey(value.Key) {
			return
		}
		encoded := json.RawMessage(value.Value.String())
		if !json.Valid(encoded) {
			encoded, _ = json.Marshal(value.Value.String())
		}
		values[value.Key] = encoded
	})
	apiresponse.Success(w, values)
}

func (s *Server) handleDebugConfig(w http.ResponseWriter, r *http.Request) {
	encoded, err := json.Marshal(s.config)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.configuration_unavailable")
		return
	}
	var value any
	if err := json.Unmarshal(encoded, &value); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.configuration_unavailable")
		return
	}
	apiresponse.Success(w, redactDebugValue(value))
}

func (s *Server) handleDebugRoutes(w http.ResponseWriter, _ *http.Request) {
	patterns := registeredPatterns(s.router)
	routes := make([]map[string]string, 0, len(patterns))
	for _, pattern := range patterns {
		parts := strings.SplitN(pattern, " ", 2)
		method, route := "*", parts[0]
		if len(parts) == 2 {
			method, route = parts[0], parts[1]
		}
		routes = append(routes, map[string]string{"method": method, "route": route})
	}
	apiresponse.Success(w, map[string]any{"count": len(routes), "routes": routes})
}

func (s *Server) handleDebugCache(w http.ResponseWriter, _ *http.Request) {
	apiresponse.Success(w, map[string]any{"available": false, "reason": "no shared cache is configured"})
}

func (s *Server) handleDebugDB(w http.ResponseWriter, _ *http.Request) {
	if s.db == nil {
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "database statistics are unavailable")
		return
	}
	stats, available := s.db.ConnectionStats()
	if !available {
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "database statistics are unavailable")
		return
	}
	apiresponse.Success(w, map[string]any{
		"open_connections":    stats.OpenConnections,
		"in_use":              stats.InUse,
		"idle":                stats.Idle,
		"wait_count":          stats.WaitCount,
		"wait_duration_ms":    stats.WaitDuration.Milliseconds(),
		"max_idle_closed":     stats.MaxIdleClosed,
		"max_lifetime_closed": stats.MaxLifetimeClosed,
	})
}

func (s *Server) handleDebugScheduler(w http.ResponseWriter, r *http.Request) {
	if s.scheduler == nil {
		apiresponse.Success(w, []any{})
		return
	}
	tasks, err := s.scheduler.List(r.Context())
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "scheduler status unavailable")
		return
	}
	apiresponse.Success(w, tasks)
}

func (s *Server) handleDebugMemory(w http.ResponseWriter, _ *http.Request) {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	apiresponse.Success(w, map[string]any{
		"alloc_mb":       memory.Alloc / 1024 / 1024,
		"total_alloc_mb": memory.TotalAlloc / 1024 / 1024,
		"sys_mb":         memory.Sys / 1024 / 1024,
		"num_gc":         memory.NumGC,
		"heap_objects":   memory.HeapObjects,
		"goroutines":     runtime.NumGoroutine(),
	})
}

func (s *Server) handleDebugGoroutines(w http.ResponseWriter, _ *http.Request) {
	stack := make([]byte, 1<<20)
	length := runtime.Stack(stack, true)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(stack[:length])
}

func (s *Server) handleDebugError500(w http.ResponseWriter, r *http.Request) {
	s.handleError(w, r, http.StatusInternalServerError, "This is the deterministic debug error page.", nil)
}

func (s *Server) handleDebugComponents(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, `<!doctype html><html lang="en" class="theme-dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Component gallery</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css"></head><body><main class="container stack"><h1>Component gallery</h1>`)
	for _, theme := range []string{"dark", "light"} {
		for _, direction := range []string{"ltr", "rtl"} {
			id := theme + "-" + direction
			_, _ = fmt.Fprintf(w, `<section class="section-card stack" data-theme="%s" dir="%s" aria-labelledby="gallery-%s"><h2 id="gallery-%s">%s theme, %s direction</h2>
<div class="cluster"><button class="btn btn-primary">Primary</button><button class="btn btn-secondary">Secondary</button><button class="btn btn-danger">Danger</button><button class="btn btn-ghost">Ghost</button><button class="btn btn-primary btn-sm">Small</button><button class="btn btn-primary btn-lg">Large</button><button class="btn btn-primary btn-xl">Extra large</button><button class="btn btn-primary" disabled>Disabled</button><button class="btn btn-primary" aria-busy="true"><span class="spinner" aria-hidden="true"></span>Loading</button></div>
<div class="cluster"><a class="nav-link" href="/server/about">Link</a><a class="nav-link" href="/server/about" aria-current="page">Current link</a><span class="badge badge-ok">OK</span><span class="badge badge-warning">Warning</span><span class="badge badge-error">Error</span><span class="badge badge-info">Info</span><span class="badge badge-neutral">Neutral</span></div>
<div class="grid"><div class="form-group"><label class="form-group-label" for="input-%s">Input</label><input class="input" id="input-%s" value="Example"><p class="form-group-help">Help text</p></div><div class="form-group"><label class="form-group-label" for="invalid-%s">Invalid input</label><input class="input" id="invalid-%s" aria-invalid="true" aria-describedby="error-%s" value="Invalid"><p class="form-group-error" id="error-%s">Correct this value.</p></div><div class="form-group"><label for="readonly-%s">Read-only input</label><input class="input" id="readonly-%s" value="Read only" readonly></div><div class="form-group"><label for="disabled-%s">Disabled input</label><input class="input" id="disabled-%s" value="Disabled" disabled></div><div class="form-group"><label class="form-group-label" for="large-%s">Large input</label><input class="input input-lg" id="large-%s" value="Large"></div></div>
<div class="stack"><label class="toggle"><input type="checkbox"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Off</span></label><label class="toggle toggle-sm"><input type="checkbox" checked><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">On, small</span></label><label class="toggle toggle-lg"><input type="checkbox" disabled checked><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Disabled</span></label><label class="check"><input class="check-box" type="checkbox"><span class="check-label">Unchecked</span></label><label class="check"><input class="check-box" type="checkbox" checked><span class="check-label">Checked</span></label><label class="check"><input class="check-box" type="checkbox" disabled><span class="check-label">Disabled</span></label><label class="check"><input class="check-box" type="checkbox" data-indeterminate><span class="check-label">Indeterminate</span></label></div>
<div class="grid"><button class="tile" aria-checked="false">Default tile</button><button class="tile" aria-checked="true">Selected tile</button><button class="tile" disabled>Disabled tile</button><div class="alert alert-info" role="status">Information</div><div class="alert alert-success" role="status">Success</div><div class="alert alert-warning" role="status">Warning</div><div class="alert alert-error" role="alert">Error</div></div>
<div class="cluster"><div class="toast toast-success" role="status"><span class="toast-icon" aria-hidden="true"></span><div class="toast-content"><strong class="toast-title">Saved</strong><p class="toast-message">Changes were saved.</p></div></div><div class="toast toast-error" role="alert"><span class="toast-icon" aria-hidden="true"></span><div class="toast-content"><strong class="toast-title">Error</strong><p class="toast-message">The operation failed.</p></div></div></div>
<div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col" aria-sort="ascending">State</th><th scope="col">Description</th></tr></thead><tbody><tr><td>One row</td><td>Sorted table sample</td></tr><tr><td>Many rows</td><td>Overflow stays inside the table wrapper.</td></tr></tbody></table></div>
<ul class="hub-list"><li class="hub-item"><a class="hub-link" href="/server/help"><span class="hub-icon" aria-hidden="true">›</span><span class="hub-title">Hub entry</span><span class="hub-desc">Default and focusable state</span></a></li></ul>
<form class="search-form" role="search" method="get" action="/search"><div class="search-form-row"><label class="visually-hidden" for="gallery-search">Search</label><input class="input" id="gallery-search" name="q" type="search" value="build"><button class="btn btn-primary" type="submit" data-loading-text="Searching...">Search</button></div><div class="filter-bar"><div class="filter-bar-field"><label class="form-group-label" for="gallery-sort">Sort</label><select class="input input-sm" id="gallery-sort" name="sort"><option>Newest</option></select></div><a class="btn btn-ghost btn-sm" href="/search">Reset</a></div></form>
<p class="text-muted" role="status">2 results</p><ol class="result-list result-list--grid"><li class="result-item"><a class="result-title" href="/server/help" tabindex="0">Build isolation</a><p class="result-meta">Documentation · <time datetime="2026-12-05">December 5, 2026</time></p><p class="result-desc">Builds run in an isolated environment.</p><ul class="tag-list"><li class="tag"><a class="tag-link" href="/search?q=security">security</a><span class="tag-meta">recent</span><form class="tag-form" method="post" action="/search/history/remove"><button class="tag-remove" type="submit" aria-label="Remove security">×</button></form></li></ul><div class="result-actions"><a class="btn btn-secondary btn-sm" href="/server/help">Read guidance</a></div></li><li class="result-item" tabindex="0"><span class="result-title">Second result</span><p class="result-meta">Guide</p><p class="result-desc">A second result state.</p></li></ol>
<nav class="pagination" aria-label="Pages"><a class="pagination-link" href="?page=1" rel="prev">Previous</a><a class="pagination-link" href="?page=1">1</a><a class="pagination-link" href="?page=2" aria-current="page">2</a><span class="pagination-link" aria-disabled="true">Next</span><p class="pagination-info text-muted">Page 2 of 2</p></nav>
<dl class="stats-grid grid"><div class="stat"><dt class="stat-label">Build workers</dt><dd class="stat-value">8</dd></div><div class="stat"><dt class="stat-label">Status</dt><dd class="stat-value">Ready</dd></div></dl>
<ul class="tag-list"><li class="tag"><a href="/search?q=security">security</a><span class="tag-meta">recent</span></li><li class="tag tag--removable"><a href="/search?q=build">build</a><span class="tag-meta">today</span><form method="post" action="/search/history/remove"><input type="hidden" name="q" value="build"><button class="tag-remove" type="submit" aria-label="Remove build">×</button></form></li></ul>
<progress class="progress" value="40" max="100">40%%</progress><progress class="progress progress-sm" value="20" max="100">20%%</progress><progress class="progress progress-lg" max="100">Loading</progress>
<div class="input-group"><input class="input input-group-input" aria-label="Grouped value" value="Example"><button class="btn btn-secondary" type="button">Action</button></div><p><span class="copy-status" aria-live="polite">Copied</span> <span class="selectable-value">select-all-value</span></p>
<header class="site-header"><a class="site-brand" href="/server/about">TachyonCI</a><nav class="nav-links" aria-label="Gallery navigation"><a class="nav-link" href="/server/about">About</a></nav><button class="nav-toggle" type="button" aria-expanded="false">Menu</button><a class="site-header-link" href="/server/help">Help</a><div class="site-header-actions"><button class="theme-button" type="button" aria-label="Theme">Theme</button></div></header><nav class="nav-panel"><a class="nav-close" href="#">Close</a></nav><div class="nav-overlay" aria-hidden="true"></div>
<div class="empty-state"><span class="empty-state-icon icon icon-hero" aria-hidden="true">◎</span><h3 class="empty-state-title">Empty state</h3><p class="empty-state-message">There are no items yet.</p></div><div class="code-block"><pre class="code-content"><code>tachyonci --version</code></pre><button class="btn btn-secondary copy-btn" type="button" data-js-copy data-copy-target="gallery-code">Copy</button><code class="copy-value" id="gallery-code">tachyonci</code><span class="long-string">Long values wrap safely.</span></div>
<div class="email-template-editor"><textarea class="email-template-highlight" aria-label="Email template">Hello</textarea><span class="email-template-token">{{name}}</span><div class="email-template-suggestions"><button class="email-template-variable" type="button">name</button></div><div class="email-template-preview">Hello, TachyonCI</div></div><div class="install-card"><ol class="install-steps"><li>Install the application</li></ol></div><form class="cookie-preferences-dialog"><button class="manage-preferences" type="button">Manage preferences</button></form><div class="site-footer"><p class="footer-links"><a href="/server/about">About</a></p><p class="footer-branding">TachyonCI</p><p class="footer-meta">Build gallery</p></div>
<div class="contact-review-card"><strong class="contact-review-email">review@example.test</strong><p>Contact review sample</p></div><div class="cluster footer-links"><a href="/server/about">About</a><a href="/server/help">Help</a></div><p class="footer-branding">TachyonCI</p><p class="footer-meta">Component gallery</p>
<ul class="notification-list"><li class="notification-item unread">Unread notification</li></ul><ul class="provider-list"><li>External provider</li></ul><ul class="passkey-list"><li>Passkey</li></ul><ul class="recovery-codes"><li>Recovery code</li></ul><ul class="session-list"><li>Session</li></ul><div class="log-entries"><div>Log entry</div></div><p class="text-muted">One-page results omit pagination.</p><div class="markdown-content"><p>Rendered documentation content</p></div><div class="profile-dropdown-heading">Account</div><div class="provider-list"><span class="g-recaptcha">CAPTCHA widget</span><span class="h-captcha">CAPTCHA widget</span></div>
<div class="admin-layout"><header class="admin-header"><a class="admin-brand" href="/server/administration">Admin</a><form class="admin-header-action-form"><button class="btn btn-secondary" type="button">Action</button></form></header><aside class="admin-sidebar"><nav class="admin-nav"><a class="admin-nav-item" href="/server/administration" aria-current="page">Dashboard</a></nav></aside><main class="site-main" id="main-content">Admin content</main><input class="admin-nav-checkbox" type="checkbox" aria-label="Toggle admin navigation"><label class="admin-nav-toggle-label">Menu</label><label class="admin-nav-scrim">Close</label></div>
<div class="site-banner site-banner-info"><span class="site-banner-icon" aria-hidden="true">i</span><span class="site-banner-text">Banner sample</span><button class="site-banner-dismiss" type="button">Dismiss</button></div></section>`, theme, direction, id, id, theme, direction, id, id, id, id, id, id, id, id, id, id, id, id)
			_, _ = fmt.Fprintf(w, `<section class="section-card stack" data-theme="%s" dir="%s" aria-label="Component sizes and states">
<div class="cluster"><button class="btn btn-primary btn-icon" type="button" aria-label="Icon action">+</button><button class="btn btn-primary btn--block" type="button">Full width</button><button class="btn btn-primary" type="button" aria-pressed="true">Pressed</button><button class="btn btn-primary" type="button" tabindex="0">Focus me</button></div>
<div class="grid"><button class="tile tile-sm" aria-checked="false">Small tile</button><button class="tile tile-lg" aria-checked="true">Large selected tile</button><button class="tile tile-xl" aria-checked="false">Extra large tile</button></div>
<div class="cluster"><span class="badge badge-ok badge-sm">OK small</span><span class="badge badge-warning badge-lg">Warning large</span><span class="badge badge-error">Error</span><span class="badge badge-info">Info</span><span class="badge badge-neutral">Neutral</span><span class="badge badge-production">Production</span><span class="badge badge-development">Development</span><span class="badge badge-debug">Debug</span></div>
<div class="grid"><div class="form-group"><label class="form-group-label" for="small-%s">Small input</label><input class="input input-sm" id="small-%s" value="Small"></div><div class="form-group"><label class="form-group-label" for="readonly-state-%s">Read-only</label><input class="input" id="readonly-state-%s" value="Read only" readonly></div><div class="form-group"><label class="form-group-label" for="disabled-state-%s">Disabled</label><input class="input" id="disabled-state-%s" value="Disabled" disabled></div><div class="form-group"><label class="form-group-label" for="textarea-state-%s">Textarea</label><textarea class="input" id="textarea-state-%s" disabled>Disabled text</textarea></div><div class="form-group"><label class="form-group-label" for="select-state-%s">Select</label><select class="input input-sm" id="select-state-%s"><option>Selected</option></select></div></div>
<div class="cluster"><label class="toggle"><input type="checkbox" tabindex="0"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Focusable off</span></label><label class="toggle"><input type="checkbox" checked disabled><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Disabled on</span></label><label class="check"><input class="check-box" type="radio" name="gallery-radio"><span class="check-label">Radio off</span></label><label class="check"><input class="check-box" type="radio" name="gallery-radio" checked><span class="check-label">Radio on</span></label><label class="check"><input class="check-box" type="checkbox" checked disabled><span class="check-label">Disabled on</span></label></div>
<div class="cluster"><div class="toast toast-info" role="status">Info toast</div><div class="toast toast-warning" role="status">Warning toast</div><div class="toast toast-error toast-removing" role="alert">Closing error toast</div></div>
<dialog class="modal" open aria-label="Open modal"><div class="modal-container"><div class="modal-header">Open modal</div><div class="modal-body">Focus is contained by the native dialog.</div><div class="modal-actions"><button class="btn btn-secondary" type="button">Cancel</button><button class="btn btn-primary" type="button">Save</button></div></div></dialog><div popover="manual" open class="modal">Popover backdrop sample</div>
<div class="table-wrapper" data-empty-label="No rows"><table class="data-table"><thead><tr><th scope="col">Empty state</th></tr></thead><tbody></tbody></table></div><div class="empty-state empty-state-lg"><span class="empty-state-icon icon icon-sm" aria-hidden="true">○</span><h3 class="empty-state-title">Large empty state</h3><p class="empty-state-message">No results match this invalid query.</p></div><div class="empty-state empty-state-xl"><span class="empty-state-icon icon icon-xl icon--mirror" aria-hidden="true">←</span><h3 class="empty-state-title">Extra large empty state</h3><p class="empty-state-message">No matching records.</p></div>
<div class="cluster"><span class="icon icon-sm" aria-hidden="true">•</span><span class="icon icon-lg" aria-hidden="true">•</span><span class="icon icon-xl icon--mirror" aria-hidden="true">→</span><span class="icon icon-hero" aria-hidden="true">◎</span></div><nav class="pagination" aria-label="Pages"><span class="pagination-link" aria-disabled="true">Previous</span><a class="pagination-link" href="?page=1">1</a><a class="pagination-link" href="?page=2" aria-current="page">2</a><a class="pagination-link" href="?page=3">3</a><span class="pagination-link" aria-disabled="true">Next</span></nav>
</section>`, theme, direction, id, id, id, id, id, id, id, id, id, id)
			_, _ = fmt.Fprintf(w, `<section class="section-card stack" data-theme="%s" dir="%s" aria-label="Component catalog samples">
<form class="search-form search-form--lead" role="search" method="get" action="/search"><div class="search-form-row"><label class="visually-hidden" for="lead-search-%s">Search</label><input class="input" id="lead-search-%s" name="q" type="search"><button class="btn btn-primary" type="submit">Search</button></div></form>
<div class="grid"><div class="form-group form-group--error"><label class="form-group-label" for="error-state-%s">Error state</label><input class="input" id="error-state-%s" aria-invalid="true"><p class="form-group-error">Invalid value</p></div><div class="form-group form-group--success"><label class="form-group-label" for="success-state-%s">Success state</label><input class="input" id="success-state-%s" value="Valid"></div></div>
<div class="stack"><label class="toggle"><input type="checkbox"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Toggle label</span><span class="toggle-help">Additional guidance</span></label><button class="tile" aria-checked="false"><span class="tile-icon" aria-hidden="true">◇</span><span class="tile-label">Picker tile</span></button></div>
<div class="alert alert-info" role="status"><strong class="alert-title">Information</strong><span>Alert with its title element.</span></div>
<div class="toast-container"><div class="toast toast-success" role="status"><span class="toast-icon" aria-hidden="true">✓</span><span class="toast-message">Saved successfully.</span><button class="toast-close" type="button" aria-label="Dismiss notification">×</button><span class="toast-progress" aria-hidden="true"></span></div></div>
<div class="table-wrapper"><table class="data-table data-table-sm"><thead><tr><th scope="col">Compact table</th></tr></thead><tbody><tr><td>One row</td></tr></tbody></table></div>
<nav class="nav-links" aria-label="Drawer sample"><input class="nav-checkbox" id="drawer-%s" type="checkbox"><label class="nav-toggle" for="drawer-%s" aria-expanded="false">Menu</label><div class="nav-panel"><a class="nav-close" href="#">Close</a><a class="nav-link" href="/server/help">Help</a></div><div class="nav-overlay" aria-hidden="true"></div></nav>
<dl class="info-list"><dt class="info-label">Status</dt><dd class="info-value">Ready</dd></dl><footer class="site-footer"><span class="footer-onion"><span class="icon" aria-hidden="true">◉</span>Tor</span><span class="footer-i2p"><span class="icon" aria-hidden="true">◉</span>I2P</span></footer>
<div class="site-banner site-banner-info"><span class="site-banner-text">Info banner</span><button class="site-banner-close" type="button" aria-label="Close">×</button></div><div class="site-banner site-banner-success"><span class="site-banner-text">Success banner</span></div><div class="site-banner site-banner-warning"><span class="site-banner-text">Warning banner</span></div><div class="site-banner site-banner-error"><span class="site-banner-text">Error banner</span></div>
</section>`, theme, direction, id, id, id, id, id, id, id, id)
			_, _ = fmt.Fprintf(w, `<section class="section-card stack" data-theme="%s" dir="%s" aria-label="Component state matrix samples">
<form class="search-form" role="search" method="get" action="/search"><div class="search-form-row"><label class="visually-hidden" for="invalid-search-%s">Search</label><input class="input" id="invalid-search-%s" name="q" type="search" aria-invalid="true"><button class="btn btn-primary" type="submit">Search</button></div><p class="form-group-error">Enter a valid search.</p></form>
<ol class="result-list"><li class="result-item"><a class="result-title" href="/server/help?reference=guide-reference-guide-reference-guide-reference-guide-reference-guide-reference-guide-reference-guide-reference-guide-reference-guide-reference-guide-reference-guide-reference-guide-reference-guide-reference-guide-reference-guide-reference">A long title that wraps before it overflows the result item container at narrow viewports</a><p class="result-meta">Guide</p><p class="result-desc">A long URL and title remain readable on mobile.</p></li></ol>
<dl class="stats-grid"><div class="stat"><dt class="stat-label">Count</dt><dd class="stat-value">8</dd></div><div class="stat"><dt class="stat-label">Long value</dt><dd class="stat-value">worker-identifier-with-a-long-value-that-wraps-within-the-stat-card</dd></div></dl>
<dialog class="modal" open closing aria-label="Closing modal"><div class="modal-container"><div class="modal-body">Closing transition state.</div></div></dialog>
<nav class="pagination" aria-label="First page"><span class="pagination-link" aria-disabled="true">Previous</span><a class="pagination-link" href="?page=1" aria-current="page">1</a><a class="pagination-link" href="?page=2">2</a><a class="pagination-link" href="?page=2" rel="next">Next</a></nav><nav class="pagination" aria-label="Last page"><a class="pagination-link" href="?page=1" rel="prev">Previous</a><a class="pagination-link" href="?page=1">1</a><a class="pagination-link" href="?page=2" aria-current="page">2</a><span class="pagination-link" aria-disabled="true">Next</span></nav>

</section>`, theme, direction, id, id)
			_, _ = fmt.Fprintf(w, `<section class="section-card stack" data-theme="%s" dir="%s" aria-label="Disabled and read-only states">
<div class="form-group"><label class="form-group-label" for="readonly-sort-%s">Read-only select</label><input class="input" id="readonly-sort-%s" value="Newest" readonly><input type="hidden" name="sort" value="newest"></div>
<div class="cluster"><label class="toggle"><input type="checkbox" disabled><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Disabled off</span></label><label class="toggle"><input type="checkbox" checked disabled><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Disabled on</span></label><label class="check"><input class="check-box" type="radio" name="disabled-radio-%s" disabled><span class="check-label">Disabled radio</span></label><label class="check"><input class="check-box" type="checkbox" checked disabled><span class="check-label">Disabled checkbox on</span></label></div>
</section>`, theme, direction, id, id, id)
			_, _ = fmt.Fprintf(w, `<section class="section-card stack" data-theme="%s" dir="%s" aria-labelledby="component-catalog-%s"><h2 id="component-catalog-%s">Filters and panels</h2>
<div class="filter-bar-layout"><form class="filter-bar filter-bar-desktop" method="get" action="/debug/components"><div class="filter-bar-field filter-bar-search"><label class="form-group-label" for="desktop-search-%s">Search projects</label><input class="input" id="desktop-search-%s" name="q" type="search" value="payments"></div><div class="filter-bar-field"><label class="form-group-label" for="desktop-status-%s">Build status</label><select class="input" id="desktop-status-%s" name="status"><option value="all">All statuses</option><option value="failed">Failed</option></select></div><div class="filter-bar-field"><label class="form-group-label" for="desktop-owner-%s">Project owner</label><select class="input" id="desktop-owner-%s" name="owner"><option value="all">All owners</option><option value="team">Platform team</option></select></div><button class="btn btn-primary" type="submit">Apply</button><a class="btn btn-ghost" href="/debug/components">Reset</a></form><form class="search-form filter-bar-mobile" role="search" method="get" action="/debug/components"><div class="search-form-row"><label class="visually-hidden" for="mobile-search-%s">Search projects</label><input class="input" id="mobile-search-%s" name="q" type="search" value="payments"><button class="btn btn-primary" type="submit">Apply</button><a class="btn btn-ghost" href="/debug/components">Reset</a></div><details class="filter-bar-toggle"><summary>2 additional filters</summary><div class="filter-bar-fields"><div class="filter-bar-field"><label class="form-group-label" for="mobile-status-%s">Build status</label><select class="input" id="mobile-status-%s" name="status"><option value="all">All statuses</option><option value="failed">Failed</option></select></div><div class="filter-bar-field"><label class="form-group-label" for="mobile-owner-%s">Project owner</label><select class="input" id="mobile-owner-%s" name="owner"><option value="all">All owners</option><option value="team">Platform team</option></select></div></div></details></form></div>
<div class="grid panel-grid"><section class="panel" aria-labelledby="panel-queue-%s"><header class="panel-header"><h3 class="panel-title" id="panel-queue-%s">Build queue</h3><div class="panel-actions"><details class="menu"><summary class="btn btn-icon btn-ghost" aria-label="Build queue actions" title="Build queue actions">⋮</summary><div class="dropdown-content"><a class="dropdown-item" href="/server/help">Queue guidance</a></div></details></div></header><div class="panel-body"><p class="text-muted">No builds are waiting. New builds appear here when a project starts a run.</p></div></section>
<details class="panel" open aria-labelledby="panel-empty-%s"><summary class="panel-header"><span class="panel-title" id="panel-empty-%s">Recent artifacts</span><svg class="icon panel-chevron" aria-hidden="true" focusable="false" viewBox="0 0 24 24"><path d="m6 9 6 6 6-6"></path></svg></summary><div class="panel-body"><div class="panel-toolbar"><a class="btn btn-secondary btn-sm" href="/server/help">View retention policy</a></div><div class="empty-state"><span class="empty-state-icon icon" aria-hidden="true">◇</span><h4 class="empty-state-title">No artifacts yet</h4><p class="empty-state-message">Run a build to create downloadable artifacts.</p></div></div></details>
<section class="panel panel--wide" aria-labelledby="panel-errors-%s"><header class="panel-header"><h3 class="panel-title" id="panel-errors-%s">Worker health</h3><div class="panel-actions"><span class="badge badge-warning">Attention</span></div></header><div class="panel-body"><div class="alert alert-error" role="alert"><strong class="alert-title">Worker connection lost</strong><span>Reconnect the worker to resume queued builds.</span></div></div></section></div>

</section>`, theme, direction, id, id, id, id, id, id, id, id, id, id, id, id, id, id, id, id, id, id, id, id)
			writeComponentStateMatrix(w, theme, direction, id)
		}
	}
	_, _ = fmt.Fprint(w, `</main><script src="/static/js/app.js"></script></body></html>`)
}

func writeComponentStateMatrix(w http.ResponseWriter, theme, direction, id string) {
	_, _ = fmt.Fprintf(w, `<section class="section-card stack component-state-matrix" data-theme="%s" dir="%s" aria-labelledby="matrix-%s">
<h2 class="matrix-heading" id="matrix-%s">Sized component states</h2>
<p class="text-muted matrix-description">Focus or hover each sample to inspect its interactive state. Disabled, selected and busy states are shown as rendered.</p>`, theme, direction, id, id)
	for _, size := range []string{"sm", "lg", "xl"} {
		for _, state := range []string{"default", "hover", "active", "focus-visible", "disabled", "loading"} {
			writeMatrixSample(w, "button", size, state)
			attributes := ` type="button"`
			switch state {
			case "disabled":
				attributes += ` disabled`
			case "loading":
				attributes += ` aria-busy="true" aria-disabled="true" data-loading-text="Saving..."`
			case "focus-visible":
				attributes += ` tabindex="0"`
			}
			_, _ = fmt.Fprintf(w, `<button class="btn btn-primary btn-%s"%s>Save (%s)</button>`, size, attributes, state)
			endMatrixSample(w)
		}
	}
	for _, component := range []string{"input", "select", "textarea"} {
		for _, size := range []string{"sm", "lg"} {
			for _, state := range []string{"default", "hover", "focus", "invalid", "disabled", "readonly"} {
				writeMatrixSample(w, component, size, state)
				writeInputMatrixControl(w, component, size, state, id)
				endMatrixSample(w)
			}
		}
	}
	for _, size := range []string{"sm", "lg"} {
		for _, state := range []string{"off", "on", "focus", "off-disabled", "on-disabled"} {
			writeMatrixSample(w, "toggle", size, state)
			checked, disabled, tabindex := "", "", ""
			if state == "on" || state == "on-disabled" {
				checked = ` checked`
			}
			if state == "off-disabled" || state == "on-disabled" {
				disabled = ` disabled`
			}
			if state == "focus" {
				tabindex = ` tabindex="0"`
			}
			_, _ = fmt.Fprintf(w, `<label class="toggle toggle-%s"><input type="checkbox"%s%s%s><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Toggle %s</span></label>`, size, checked, disabled, tabindex, state)
			endMatrixSample(w)
		}
	}
	for _, size := range []string{"sm", "lg", "xl"} {
		for _, state := range []string{"default", "hover", "selected", "focus", "disabled"} {
			writeMatrixSample(w, "tile", size, state)
			attributes := ` type="button" aria-checked="false"`
			switch state {
			case "selected":
				attributes = ` type="button" aria-checked="true"`
			case "focus":
				attributes += ` tabindex="0"`
			case "disabled":
				attributes += ` disabled`
			}
			_, _ = fmt.Fprintf(w, `<button class="tile tile-%s"%s><span class="tile-icon" aria-hidden="true">◇</span><span class="tile-label">Storage %s</span></button>`, size, attributes, state)
			endMatrixSample(w)
		}
	}
	for _, size := range []string{"sm", "lg"} {
		for _, status := range []string{"ok", "warning", "error", "info", "neutral"} {
			writeMatrixSample(w, "badge", size, status)
			_, _ = fmt.Fprintf(w, `<span class="badge badge-%s badge-%s">%s status</span>`, status, size, strings.ToUpper(status))
			endMatrixSample(w)
		}
	}
	for _, size := range []string{"sm", "lg"} {
		for _, state := range []string{"determinate", "indeterminate"} {
			writeMatrixSample(w, "progress", size, state)
			if state == "determinate" {
				_, _ = fmt.Fprintf(w, `<progress class="progress progress-%s" aria-label="Build progress, determinate" value="40" max="100">40%%</progress>`, size)
			} else {
				_, _ = fmt.Fprintf(w, `<progress class="progress progress-%s" aria-label="Build progress, indeterminate" max="100">Build progress</progress>`, size)
			}
			endMatrixSample(w)
		}
	}
	_, _ = fmt.Fprint(w, `</section>`)
}

func writeMatrixSample(w http.ResponseWriter, component, size, state string) {
	_, _ = fmt.Fprintf(w, `<div class="matrix-sample" data-matrix-component="%s" data-matrix-size="%s" data-matrix-state="%s">`, component, size, state)
}

func endMatrixSample(w http.ResponseWriter) {
	_, _ = fmt.Fprint(w, `</div>`)
}

func writeInputMatrixControl(w http.ResponseWriter, component, size, state, id string) {
	controlID := fmt.Sprintf("matrix-%s-%s-%s-%s", id, component, size, state)
	errorID := controlID + "-error"
	label := strings.ToUpper(component[:1]) + component[1:]
	_, _ = fmt.Fprintf(w, `<div class="form-group"><label class="form-group-label" for="%s">%s %s (%s)</label>`, controlID, label, size, state)
	attributes := ""
	switch state {
	case "invalid":
		attributes = ` aria-invalid="true" aria-describedby="` + errorID + `"`
	case "disabled":
		attributes = ` disabled`
	case "readonly":
		attributes = ` readonly`
	case "focus":
		attributes = ` tabindex="0"`
	}
	className := "input input-" + size
	switch component {
	case "input":
		_, _ = fmt.Fprintf(w, `<input class="%s" id="%s" type="text" value="Worker"%s>`, className, controlID, attributes)
	case "select":
		if state == "readonly" {
			_, _ = fmt.Fprintf(w, `<input class="%s" id="%s" type="text" value="S3 storage" readonly><input type="hidden" name="storage" value="s3">`, className, controlID)
		} else {
			_, _ = fmt.Fprintf(w, `<select class="%s" id="%s"%s><option value="s3">S3 storage</option></select>`, className, controlID, attributes)
		}
	case "textarea":
		_, _ = fmt.Fprintf(w, `<textarea class="%s" id="%s"%s>Worker metadata</textarea>`, className, controlID, attributes)
	}
	if state == "invalid" {
		_, _ = fmt.Fprintf(w, `<p class="form-group-error" id="%s">Enter a valid value.</p>`, errorID)
	}
	_, _ = fmt.Fprint(w, `</div>`)
}

func sensitiveDebugKey(key string) bool {
	key = strings.ToLower(key)
	for _, marker := range []string{"secret", "token", "password", "credential", "key", "authorization"} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

func redactDebugValue(value any) any {
	switch value := value.(type) {
	case map[string]any:
		for key, item := range value {
			if sensitiveDebugKey(key) || strings.HasSuffix(strings.ToLower(key), "url") {
				value[key] = "********"
				continue
			}
			value[key] = redactDebugValue(item)
		}
		return value
	case []any:
		for index, item := range value {
			value[index] = redactDebugValue(item)
		}
		return value
	default:
		return value
	}
}
