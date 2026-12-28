package server

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

type requestLogger struct {
	dir            string
	access         config.LogKindConfig
	server         config.LogKindConfig
	error          config.LogKindConfig
	security       config.LogKindConfig
	debug          config.LogKindConfig
	syslog         config.SyslogConfig
	syslogQueue    chan syslogEvent
	syslogStart    sync.Once
	syslogStop     chan struct{}
	syslogDone     chan struct{}
	syslogDropped  atomic.Uint64
	syslogWarnedAt atomic.Int64
	syslogSecrets  []string
	configured     bool
	configMu       sync.RWMutex
	mu             sync.Mutex
}

func (l *requestLogger) updateLoggingConfig(settings config.LoggingConfig) {
	if l == nil {
		return
	}
	l.configMu.Lock()
	defer l.configMu.Unlock()
	l.access = settings.Access
	l.server = settings.Server
	l.error = settings.Error
	l.security = settings.Security
	l.debug = settings.Debug
	l.syslog = settings.Syslog
	l.configured = true
}

func (l *requestLogger) serverLogConfig() (config.LogKindConfig, bool) {
	if l == nil {
		return config.LogKindConfig{}, false
	}
	l.configMu.RLock()
	defer l.configMu.RUnlock()
	return l.server, l.configured
}

func (l *requestLogger) syslogConfig() config.SyslogConfig {
	if l == nil {
		return config.SyslogConfig{}
	}
	l.configMu.RLock()
	defer l.configMu.RUnlock()
	return l.syslog
}

type trackedResponseWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *trackedResponseWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *trackedResponseWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(data)
	w.bytes += n
	return n, err
}

func (w *trackedResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *trackedResponseWriter) Flush() {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *trackedResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("response writer does not support hijacking")
	}
	if w.status == 0 {
		w.status = http.StatusSwitchingProtocols
	}
	return hijacker.Hijack()
}

func (w *trackedResponseWriter) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

func (l *requestLogger) write(r *http.Request, status, size int, elapsed time.Duration) error {
	if l == nil || (isSuccessfulHealthCheck(r) && status >= 200 && status < 300) {
		return nil
	}
	l.configMu.RLock()
	accessConfig := l.access
	errorConfig := l.error
	configured := l.configured
	syslogConfig := l.syslog
	l.configMu.RUnlock()
	if !configured {
		accessConfig.Enabled, accessConfig.Format = true, "apache"
		errorConfig.Enabled, errorConfig.Format = true, "text"
	}
	remoteIP := remoteIP(r.RemoteAddr)
	requestID := requestIDForLog(r)
	country, asn := geoIPLogFields(r)
	requestPath := redactLogPath(r.URL.EscapedPath())
	requestLine := r.Method + " " + requestPath + " " + r.Proto
	line := fmt.Sprintf("%s - - [%s] %q %d %d %q %q request_id=%s country=%s asn=%s\n",
		logASCII(remoteIP), time.Now().Format("02/Jan/2006:15:04:05 -0700"),
		logASCII(requestLine), status, size, "-", logASCII(r.UserAgent()), logASCII(requestID), logASCII(country), logASCII(asn))
	if strings.TrimSpace(requestPath) == "" {
		line = strings.Replace(line, "GET  HTTP", "GET / HTTP", 1)
	}
	switch accessConfig.Format {
	case "nginx":
		line = fmt.Sprintf("%s - - [%s] %q %d %d request_id=%s country=%s asn=%s\n", logASCII(remoteIP), time.Now().Format("02/Jan/2006:15:04:05 -0700"), logASCII(requestLine), status, size, logASCII(requestID), logASCII(country), logASCII(asn))
	case "json":
		line, _ = jsonLog(map[string]any{"ip": logASCII(remoteIP), "time": time.Now().UTC().Format(time.RFC3339), "method": logASCII(r.Method), "path": logASCII(requestPath), "status": status, "size": size, "ua": logASCII(r.UserAgent()), "request_id": logASCII(requestID), "country": logASCII(country), "asn": logASCII(asn)})
	case "custom":
		line = formatCustomAccessLog(accessConfig.Custom, r, remoteIP, status, size, elapsed)
		if !strings.Contains(accessConfig.Custom, "{request_id}") {
			line = strings.TrimSuffix(line, "\n") + " request_id=" + logASCII(requestID) + "\n"
		}
	}
	l.mu.Lock()
	if accessConfig.Enabled {
		if err := appendConfiguredLogLine(l.dir, "access.log", line, accessConfig); err != nil {
			l.mu.Unlock()
			return err
		}
	}
	if (status >= 500 || (isHealthCheck(r) && (status < 200 || status >= 300))) && errorConfig.Enabled {
		errorLine := fmt.Sprintf("%s [ERROR] %s %s %d %dms request_id=%s\n", time.Now().Format(time.RFC3339), logASCII(r.Method), logASCII(requestPath), status, elapsed.Milliseconds(), logASCII(requestID))
		if errorConfig.Format == "json" {
			errorLine, _ = jsonLog(map[string]any{"time": time.Now().UTC().Format(time.RFC3339), "level": "ERROR", "msg": "HTTP request failed", "method": logASCII(r.Method), "path": logASCII(requestPath), "status": status, "latency_ms": elapsed.Milliseconds(), "request_id": logASCII(requestID)})
		}
		if err := appendConfiguredLogLine(l.dir, "error.log", errorLine, errorConfig); err != nil {
			l.mu.Unlock()
			return err
		}
		l.mu.Unlock()
		l.forwardSyslog("access", line, syslogConfig)
		l.forwardSyslog("error", errorLine, syslogConfig)
		return nil
	}
	l.mu.Unlock()
	l.forwardSyslog("access", line, syslogConfig)
	return nil
}

func requestIDForLog(r *http.Request) string {
	if id := RequestIDFromRequest(r); requestIDPattern.MatchString(id) {
		return id
	}
	if id := r.Header.Get("X-Request-ID"); requestIDPattern.MatchString(id) {
		return id
	}
	return ""
}

func geoIPLogFields(r *http.Request) (string, string) {
	record, ok := GeoIPRecordFromRequest(r)
	if !ok {
		return "", ""
	}
	asn := ""
	if record.ASN > 0 {
		asn = fmt.Sprint(record.ASN)
	}
	return record.CountryCode, asn
}

func formatCustomAccessLog(template string, r *http.Request, remoteIP string, status, size int, elapsed time.Duration) string {
	now := time.Now()
	country, asn := geoIPLogFields(r)
	tlsVersion := ""
	if r.TLS != nil {
		switch r.TLS.Version {
		case tls.VersionTLS10:
			tlsVersion = "TLS1.0"
		case tls.VersionTLS11:
			tlsVersion = "TLS1.1"
		case tls.VersionTLS12:
			tlsVersion = "TLS1.2"
		case tls.VersionTLS13:
			tlsVersion = "TLS1.3"
		}
	}
	values := map[string]string{
		"{time}": now.Format("15:04:05"), "{date}": now.Format("2006-01-02"),
		"{datetime}": now.Format(time.RFC3339), "{remote_ip}": remoteIP,
		"{method}": r.Method, "{path}": redactLogPath(r.URL.EscapedPath()), "{query}": redactLogQuery(r.URL.RawQuery),
		"{status}": fmt.Sprint(status), "{bytes}": fmt.Sprint(size),
		"{latency}": elapsed.String(), "{latency_ms}": fmt.Sprint(elapsed.Milliseconds()),
		"{user_agent}": r.UserAgent(), "{referer}": redactLogURL(r.Referer()),
		"{request_id}": requestIDForLog(r), "{fqdn}": r.Host,
		"{protocol}": r.Proto, "{tls_version}": tlsVersion, "{country}": country, "{asn}": asn,
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	replacements := make([]string, 0, len(values)*2)
	for _, key := range keys {
		replacements = append(replacements, key, logASCII(values[key]))
	}
	return strings.NewReplacer(replacements...).Replace(template) + "\n"
}

func redactLogQuery(rawQuery string) string {
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "[REDACTED]"
	}
	for key := range values {
		switch strings.ToLower(key) {
		case "security_id", "token", "status_token", "form_token", "review_token":
			values.Set(key, "[REDACTED]")
		}
	}
	return values.Encode()
}

func redactLogURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "[REDACTED]"
	}
	if parsed.RawQuery != "" {
		parsed.RawQuery = redactLogQuery(parsed.RawQuery)
	}
	parsed.Path = redactLogPath(parsed.Path)
	return parsed.String()
}

func redactLogPath(path string) string {
	parts := strings.Split(path, "/")
	for index := 0; index < len(parts); index++ {
		if parts[index] != "auth" || index+1 >= len(parts) {
			continue
		}
		switch parts[index+1] {
		case "verify":
			if index+2 < len(parts) {
				parts[index+2] = "[REDACTED]"
			}
		case "invite":
			if index+3 < len(parts) && (parts[index+2] == "server" || parts[index+2] == "user") {
				parts[index+3] = "[REDACTED]"
			}
		}
	}
	return strings.Join(parts, "/")
}

func (l *requestLogger) writeSecurity(message string) error {
	if l == nil {
		return nil
	}
	l.configMu.RLock()
	securityConfig := l.security
	syslogConfig := l.syslog
	configured := l.configured
	l.configMu.RUnlock()
	if !configured {
		securityConfig.Enabled, securityConfig.Format = true, "fail2ban"
	}
	line := formatSecurityLogLine(securityConfig.Format, message, time.Now())
	var err error
	if securityConfig.Enabled {
		l.mu.Lock()
		err = appendConfiguredLogLine(l.dir, "security.log", line, securityConfig)
		l.mu.Unlock()
	}
	if err == nil {
		l.forwardSyslog("security", line, syslogConfig)
	}
	return err
}

func (l *requestLogger) writeDebug(message string) error {
	if l == nil {
		return nil
	}
	l.configMu.RLock()
	settings := l.debug
	configured := l.configured
	syslogConfig := l.syslog
	l.configMu.RUnlock()
	if !configured {
		settings.Format = "text"
	}
	if !settings.Enabled {
		return nil
	}
	now := time.Now().UTC()
	line := fmt.Sprintf("%s [DEBUG] %s\n", now.Format(time.RFC3339), logASCII(message))
	if settings.Format == "json" {
		line, _ = jsonLog(map[string]any{"time": now.Format(time.RFC3339Nano), "level": "DEBUG", "msg": message})
	}
	l.mu.Lock()
	err := appendConfiguredLogLine(l.dir, "debug.log", line, settings)
	l.mu.Unlock()
	if err == nil {
		l.forwardSyslog("debug", line, syslogConfig)
	}
	return err
}

func formatSecurityLogLine(format, message string, at time.Time) string {
	message = logASCII(message)
	switch format {
	case "json":
		line, _ := jsonLog(map[string]any{"time": at.UTC().Format(time.RFC3339), "level": "WARN", "category": "security", "msg": message})
		return line
	case "syslog":
		return fmt.Sprintf("<132>%s localhost tachyonci security: %s\n", at.Format(time.RFC3339), message)
	case "cef":
		return fmt.Sprintf("CEF:0|tachyonci|tachyonci|1|security|Security event|5|msg=%s\n", message)
	case "text":
		return fmt.Sprintf("%s [WARN] %s\n", at.Format(time.RFC3339), message)
	default:
		return fmt.Sprintf("%s [security] %s\n", at.Format(time.RFC3339), message)
	}
}

func jsonLog(value map[string]any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(data) + "\n", nil
}

func appendLogLine(dir, name, line string) error {
	file, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if err := file.Chmod(0o640); err != nil {
		return err
	}
	_, err = file.WriteString(line)
	return err
}

func logASCII(value string) string {
	var result strings.Builder
	for _, r := range value {
		switch {
		case r == '\\' || r == '"':
			result.WriteByte('\\')
			result.WriteRune(r)
		case r < 0x20 || r > 0x7e:
			result.WriteByte('?')
		default:
			result.WriteRune(r)
		}
	}
	return result.String()
}

func isHealthCheck(r *http.Request) bool {
	path := r.URL.Path
	return r.Method == http.MethodGet && (path == "/server/healthz" || path == "/api/healthz" || path == "/healthz" || (strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, "/server/healthz")))
}

func isSuccessfulHealthCheck(r *http.Request) bool {
	return isHealthCheck(r)
}
