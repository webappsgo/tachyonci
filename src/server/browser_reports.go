package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	browserReportLimit     = 60
	browserReportInterval  = time.Minute
	browserReportBodyLimit = 64 * 1024
	maxBrowserReportKeys   = 10000
)

var (
	browserReportLimiter = &browserReportRateLimiter{clients: make(map[string]browserReportWindow)}
	absolutePathPattern  = regexp.MustCompile(`/[^\s:]+`)
	urlFieldPattern      = regexp.MustCompile(`(?i)(?:url|uri|source|source[-_]?file|referrer)$`)
	metricsTokenPattern  = regexp.MustCompile(`\b(?:adm|usr|mtr)_[A-Za-z0-9_-]{16,}`)
)

type browserReportWindow struct {
	count      int
	reset      time.Time
	burstCount int
	burstReset time.Time
}

type browserReportRateLimiter struct {
	mu      sync.Mutex
	clients map[string]browserReportWindow
}

func (l *browserReportRateLimiter) allow(address string, now time.Time, limit, burst int) bool {
	if limit < 1 {
		limit = browserReportLimit
	}
	if burst < 1 {
		burst = 10
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	state := l.clients[address]
	if state.reset.IsZero() || !now.Before(state.reset) {
		state = browserReportWindow{reset: now.Add(browserReportInterval)}
	}
	if state.burstReset.IsZero() || !now.Before(state.burstReset) {
		state.burstCount = 0
		state.burstReset = now.Add(time.Second)
	}
	if state.count >= limit || state.burstCount >= burst {
		l.clients[address] = state
		return false
	}
	state.count++
	state.burstCount++
	l.clients[address] = state
	if len(l.clients) > maxBrowserReportKeys {
		for key, window := range l.clients {
			if !now.Before(window.reset) {
				delete(l.clients, key)
			}
		}
		for len(l.clients) > maxBrowserReportKeys {
			for key := range l.clients {
				delete(l.clients, key)
				break
			}
		}
	}
	return true
}

// handleBrowserReport accepts anonymous browser telemetry, sanitizes it, and
// writes it only to the configured operational logs.
func (s *Server) handleBrowserReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	kind := reportTypeFromPath(r.URL.Path)
	if !validBrowserReportType(kind) {
		http.NotFound(w, r)
		return
	}
	if kind == "csp" && s.config != nil && s.config.Server.CSP.ReportsSampleRate < 1 && rand.Float64() >= s.config.Server.CSP.ReportsSampleRate {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	rateLimit := browserReportLimit
	burstLimit := 10
	if s.config != nil && s.config.Server.Reports.RateLimitPerMinute > 0 {
		rateLimit = s.config.Server.Reports.RateLimitPerMinute
	}
	if s.config != nil && s.config.Server.Reports.RateLimitPerIPBurst > 0 {
		burstLimit = s.config.Server.Reports.RateLimitPerIPBurst
	}
	if !s.isAllowlistedRequest(r) && !browserReportLimiter.allow(loginClientAddress(r), time.Now(), rateLimit, burstLimit) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	mediaType, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), ";")
	if !validBrowserReportContentType(kind, strings.TrimSpace(mediaType)) {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.browser_report_invalid")
		return
	}
	reader := http.MaxBytesReader(w, r.Body, browserReportBodyLimit)
	defer func() { _ = r.Body.Close() }()
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.browser_report_invalid")
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.browser_report_invalid")
		return
	}
	entries, ok := sanitizeBrowserReport(kind, value)
	if !ok {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.browser_report_invalid")
		return
	}
	if len(entries) == 0 {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.browser_report_invalid")
		return
	}
	for _, entry := range entries {
		if err := s.writeBrowserReport(r, kind, entry); err != nil {
			localizedHTTPError(w, r, http.StatusInternalServerError, "errors.browser_report_unavailable")
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func reportTypeFromPath(path string) string {
	path = strings.TrimSuffix(path, "/")
	if index := strings.LastIndexByte(path, '/'); index >= 0 {
		return path[index+1:]
	}
	return ""
}

func validBrowserReportType(kind string) bool {
	switch kind {
	case "csp", "nel", "deprecation", "intervention", "crash", "error", "default":
		return true
	default:
		return false
	}
}

func validBrowserReportContentType(kind, contentType string) bool {
	if kind == "csp" && contentType == "application/csp-report" {
		return true
	}
	if kind == "error" {
		return contentType == "application/json"
	}
	return contentType == "application/reports+json"
}

func sanitizeBrowserReport(kind string, value any) ([]map[string]any, bool) {
	if kind == "csp" {
		if wrapper, ok := value.(map[string]any); ok {
			value = wrapper["csp-report"]
		}
		body, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		return []map[string]any{sanitizeReportFields(kind, body)}, true
	}
	if kind == "error" {
		body, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		return []map[string]any{sanitizeReportFields(kind, body)}, true
	}
	var reports []any
	switch typed := value.(type) {
	case []any:
		reports = typed
	case map[string]any:
		reports = []any{typed}
	default:
		return nil, false
	}
	entries := make([]map[string]any, 0, len(reports))
	for _, raw := range reports {
		report, ok := raw.(map[string]any)
		if !ok {
			return nil, false
		}
		entry := make(map[string]any)
		if value, ok := report["type"].(string); ok {
			entry["type"] = truncateReportText(value, 80)
		}
		if value, ok := report["age"].(json.Number); ok {
			if _, err := value.Int64(); err == nil {
				entry["age"] = value
			}
		}
		for _, field := range []string{"url", "user_agent"} {
			if value, ok := report[field].(string); ok {
				entry[field] = sanitizeReportField(field, value)
			}
		}
		body, _ := report["body"].(map[string]any)
		if body == nil {
			body = report
		}
		entry["body"] = sanitizeReportFields(kind, body)
		entries = append(entries, entry)
	}
	return entries, len(entries) > 0
}

func sanitizeReportFields(kind string, fields map[string]any) map[string]any {
	allowed := reportAllowedFields(kind)
	clean := make(map[string]any)
	for key, raw := range fields {
		if _, ok := allowed[key]; !ok {
			continue
		}
		switch value := raw.(type) {
		case string:
			clean[key] = sanitizeReportField(key, value)
		case json.Number:
			if _, err := value.Float64(); err == nil {
				clean[key] = value
			}
		case bool:
			clean[key] = value
		}
	}
	return clean
}

func reportAllowedFields(kind string) map[string]struct{} {
	fields := map[string][]string{
		"csp":          {"document-uri", "referrer", "blocked-uri", "effective-directive", "violated-directive", "original-policy", "disposition", "status-code", "source-file", "line-number", "column-number", "script-sample"},
		"nel":          {"age", "type", "url", "body", "referrer", "server_ip", "protocol", "status_code", "elapsed_time", "method", "phase", "sampling_fraction", "failure_fraction", "request_headers", "response_headers"},
		"error":        {"message", "source", "lineno", "colno", "stack"},
		"deprecation":  {"id", "message", "sourceFile", "lineNumber", "columnNumber", "anticipatedRemoval", "url"},
		"intervention": {"id", "message", "sourceFile", "lineNumber", "columnNumber", "url"},
		"crash":        {"id", "message", "sourceFile", "lineNumber", "columnNumber", "url", "reason"},
		"default":      {"id", "message", "sourceFile", "lineNumber", "columnNumber", "url", "reason", "type", "age", "status_code", "elapsed_time", "phase"},
	}
	result := make(map[string]struct{}, len(fields[kind]))
	for _, field := range fields[kind] {
		result[field] = struct{}{}
	}
	return result
}

func sanitizeReportField(key, value string) string {
	if key == "user_agent" || strings.EqualFold(key, "User-Agent") {
		return value
	}
	value = redactAuditText(value)
	value = metricsTokenPattern.ReplaceAllString(value, "[REDACTED]")
	if urlFieldPattern.MatchString(key) {
		value = sanitizeReportURL(value)
	}
	if key == "stack" || strings.Contains(strings.ToLower(key), "stack") {
		value = absolutePathPattern.ReplaceAllStringFunc(value, func(path string) string { return filepath.Base(path) })
		return truncateReportText(value, 2048)
	}
	if key == "script-sample" || key == "message" || key == "error.message" || key == "body.message" || key == "original-policy" {
		return truncateReportText(value, 200)
	}
	return truncateReportText(value, 2048)
}

func sanitizeReportURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return truncateReportText(redactAuditText(raw), 2048)
	}
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	return truncateReportText(redactAuditText(parsed.String()), 2048)
}

func truncateReportText(value string, max int) string {
	value = logASCII(value)
	if len(value) > max {
		return value[:max]
	}
	return value
}

func (s *Server) writeBrowserReport(r *http.Request, kind string, entry map[string]any) error {
	if s.requestLogger == nil {
		return fmt.Errorf("request logger unavailable")
	}
	address := loginClientAddress(r)
	loggedAddress := address
	if s.config == nil || s.config.Privacy.HashReportIPs {
		loggedAddress = hashReportAddress(s.currentInstallationSecret(), address, time.Now().UTC())
	}
	line := map[string]any{
		"time":       time.Now().UTC().Format(time.RFC3339Nano),
		"type":       kind,
		"source_ip":  loggedAddress,
		"user_agent": r.UserAgent(),
		"report":     entry,
	}
	encoded, err := json.Marshal(line)
	if err != nil {
		return err
	}
	if kind == "csp" || kind == "nel" || kind == "error" {
		return s.requestLogger.writeSecurity(string(encoded))
	}
	config, configured := s.requestLogger.serverLogConfig()
	if !configured {
		config.Enabled, config.Format = true, "json"
	}
	if !config.Enabled {
		return nil
	}
	config.Format = "json"
	lineText, err := jsonLog(map[string]any{"time": time.Now().UTC().Format(time.RFC3339Nano), "level": "INFO", "category": "browser_report", "report": line})
	if err != nil {
		return err
	}
	s.requestLogger.mu.Lock()
	err = appendConfiguredLogLine(s.requestLogger.dir, "server.log", lineText, config)
	s.requestLogger.mu.Unlock()
	if err == nil {
		s.requestLogger.forwardSyslog("server", lineText, s.requestLogger.syslogConfig())
	}
	return err
}

func hashReportAddress(secret []byte, address string, now time.Time) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		address = host
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = io.WriteString(mac, "casci-report-ip:"+now.UTC().Format("2006-01-02")+":"+address)
	return fmt.Sprintf("sha256:%x", mac.Sum(nil))
}
