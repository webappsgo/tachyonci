package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

type fail2banFile struct {
	File      string `json:"file"`
	InstallTo string `json:"install_to"`
	Content   string `json:"content"`
}

type logFormatTestRequest struct {
	Kind   string `json:"kind"`
	Type   string `json:"type"`
	Custom string `json:"custom"`
}

var logFormatTypes = map[string][]string{
	"access":   {"apache", "nginx", "json", "custom"},
	"server":   {"text", "json"},
	"error":    {"text", "json"},
	"audit":    {"json"},
	"security": {"fail2ban", "syslog", "cef", "json", "text"},
	"debug":    {"text", "json"},
}

var logFormatVariable = regexp.MustCompile(`\{([^{}]+)\}`)

func (s *Server) handleAdminLogContractAPI(w http.ResponseWriter, r *http.Request, relative string) bool {
	switch {
	case relative == "/settings" && (r.Method == http.MethodGet || r.Method == http.MethodPatch):
		s.handleAdminLogSettingsAPI(w, r)
		return true
	case r.Method == http.MethodGet && relative == "/security/fail2ban":
		s.handleAdminFail2banAPI(w, r)
		return true
	case r.Method == http.MethodPost && relative == "/test-format":
		s.handleAdminLogFormatTestAPI(w, r)
		return true
	case r.Method == http.MethodGet && strings.HasSuffix(relative, "/export"):
		s.handleAdminLogExportAPI(w, r, strings.TrimSuffix(strings.TrimPrefix(relative, "/"), "/export"))
		return true
	default:
		return false
	}
}
func (s *Server) handleAdminLogSettingsAPI(w http.ResponseWriter, r *http.Request) {
	settings := s.currentLoggingConfig()
	if r.Method == http.MethodGet {
		apiresponse.Success(w, logSettingsResponse(settings))
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatus(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	var body map[string]json.RawMessage
	if err := decoder.Decode(&body); err != nil || body == nil {
		apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "request body must contain a log object", map[string]string{"field": "log"})
		return
	}
	if err := ensureJSONEOF(decoder); err != nil {
		apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "request body contains trailing data", map[string]string{"field": "body"})
		return
	}
	rawLog, found := body["log"]
	if !found || len(body) != 1 {
		field := "log"
		for key := range body {
			if key != "log" {
				field = key
				break
			}
		}
		apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "unknown log settings field", map[string]string{"field": field})
		return
	}
	var patch map[string]json.RawMessage
	if err := json.Unmarshal(rawLog, &patch); err != nil || patch == nil {
		apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "log must be an object", map[string]string{"field": "log"})
		return
	}
	next := settings
	changed := make([]string, 0, 8)
	if err := applyLogPatch(&next, patch, &changed); err != nil {
		apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), map[string]string{"field": strings.SplitN(err.Error(), ":", 2)[0]})
		return
	}
	if len(changed) == 0 {
		apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "log object has no supported settings", map[string]string{"field": "log"})
		return
	}
	if err := config.SaveLogSettings(next, changed); err != nil {
		apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), map[string]string{"field": strings.SplitN(err.Error(), ":", 2)[0]})
		return
	}
	s.loggingConfig.Store(&next)
	if s.requestLogger != nil {
		s.requestLogger.updateLoggingConfig(next)
	}
	sort.Strings(changed)
	if s.auditService != nil {
		actor := admin.FromContext(r.Context())
		if actor != nil {
			_ = s.auditService.LogAction(r.Context(), int64(actor.ID), actor.Username, "config.updated", "log", 0, "changed_keys="+strings.Join(changed, ","), true, nil)
		}
	}
	apiresponse.Success(w, logSettingsResponse(next))
}

func (s *Server) currentLoggingConfig() config.LoggingConfig {
	if s != nil {
		if settings := s.loggingConfig.Load(); settings != nil {
			return *settings
		}
		if s.config != nil {
			return s.config.Server.Logs
		}
	}
	return config.LoggingConfig{}
}

func logSettingsResponse(settings config.LoggingConfig) map[string]any {
	kind := func(value config.LogKindConfig) map[string]any { return map[string]any{"type": value.Format} }
	access := kind(settings.Access)
	access["custom"] = settings.Access.Custom
	syslog := settings.Syslog
	tlsName := func(value string) string {
		if value == "" {
			return ""
		}
		return filepath.Base(value)
	}
	return map[string]any{
		"log": map[string]any{
			"access": access, "custom": settings.Defaults.Custom, "server": kind(settings.Server),
			"error": kind(settings.Error), "audit": kind(settings.Audit), "security": kind(settings.Security),
			"debug": kind(settings.Debug), "compress": settings.Compress,
			"syslog": map[string]any{
				"enabled": syslog.Enabled, "forward_debug": syslog.ForwardDebug, "address": syslog.Address,
				"transport": syslog.Transport, "app_name": syslog.AppName, "facility": syslog.Facility,
				"tls_verify_peer": syslog.TLSVerifyPeer, "tls_ca_file": tlsName(syslog.TLSCAFile),
				"tls_client_cert_file": tlsName(syslog.TLSClientCert), "tls_client_key_file": tlsName(syslog.TLSClientKey),
			},
		},
		"allowed_types": logFormatTypes,
	}
}

func applyLogPatch(settings *config.LoggingConfig, patch map[string]json.RawMessage, changed *[]string) error {
	for key, raw := range patch {
		if key == "syslog" {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
				return fmt.Errorf("log.syslog: must be an object")
			}
			if err := applySyslogPatch(&settings.Syslog, fields, changed); err != nil {
				return err
			}
			continue
		}
		if key == "custom" || key == "compress" {
			if key == "custom" {
				var value string
				if err := json.Unmarshal(raw, &value); err != nil || !validCustomLogFormat(value) && value != "" {
					return fmt.Errorf("log.custom: invalid custom format")
				}
				settings.Defaults.Custom = value
				*changed = append(*changed, "log.custom")
			} else {
				var value bool
				if err := json.Unmarshal(raw, &value); err != nil {
					return fmt.Errorf("log.compress: must be a boolean")
				}
				settings.Compress = value
				*changed = append(*changed, "log.compress")
			}
			continue
		}
		kind, ok := map[string]*config.LogKindConfig{
			"access": &settings.Access, "server": &settings.Server, "error": &settings.Error,
			"audit": &settings.Audit, "security": &settings.Security, "debug": &settings.Debug,
		}[key]
		if !ok {
			return fmt.Errorf("log.%s: unknown setting", key)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
			return fmt.Errorf("log.%s: must be an object", key)
		}
		for field, fieldRaw := range fields {
			if field == "type" {
				var value string
				if err := json.Unmarshal(fieldRaw, &value); err != nil || !validLogFormat(key, value) {
					return fmt.Errorf("log.%s.type: unsupported type", key)
				}
				kind.Format = value
				*changed = append(*changed, "log."+key+".type")
				continue
			}
			if key == "access" && field == "custom" {
				var value string
				if err := json.Unmarshal(fieldRaw, &value); err != nil || !validCustomLogFormat(value) && value != "" {
					return fmt.Errorf("log.access.custom: invalid custom format")
				}
				settings.Access.Custom = value
				*changed = append(*changed, "log.access.custom")
				continue
			}
			return fmt.Errorf("log.%s.%s: unknown setting", key, field)
		}
		if len(fields) == 0 {
			return fmt.Errorf("log.%s: no settings supplied", key)
		}
	}
	return nil
}

func applySyslogPatch(settings *config.SyslogConfig, fields map[string]json.RawMessage, changed *[]string) error {
	for field, raw := range fields {
		key := "log.syslog." + field
		stringTarget := map[string]*string{
			"address": &settings.Address, "transport": &settings.Transport, "app_name": &settings.AppName,
			"facility": &settings.Facility, "tls_ca_file": &settings.TLSCAFile,
			"tls_client_cert_file": &settings.TLSClientCert, "tls_client_key_file": &settings.TLSClientKey,
		}[field]
		if stringTarget != nil {
			if err := json.Unmarshal(raw, stringTarget); err != nil {
				return fmt.Errorf("%s: must be a string", key)
			}
			*changed = append(*changed, key)
			continue
		}
		boolTarget := map[string]*bool{"enabled": &settings.Enabled, "forward_debug": &settings.ForwardDebug, "tls_verify_peer": &settings.TLSVerifyPeer}[field]
		if boolTarget != nil {
			if err := json.Unmarshal(raw, boolTarget); err != nil {
				return fmt.Errorf("%s: must be a boolean", key)
			}
			*changed = append(*changed, key)
			continue
		}
		return fmt.Errorf("%s: unknown setting", key)
	}
	if len(fields) == 0 {
		return fmt.Errorf("log.syslog: no settings supplied")
	}
	return nil
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err == io.EOF {
		return nil
	} else if err != nil {
		return err
	}
	return fmt.Errorf("unexpected trailing JSON value")
}

func (s *Server) handleAdminLogExportAPI(w http.ResponseWriter, r *http.Request, kind string) {
	name, ok := adminLogFiles[kind]
	if kind == "audit" {
		name, ok = "audit.log", true
	}
	if !ok || strings.Contains(kind, "/") || kind == "" {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.log_type_not_found")
		return
	}
	query := r.URL.Query()
	format := query.Get("format")
	if format == "" {
		format = "text"
	}
	formatSupported := format == "json" || format == "text"
	if format == "cef" && kind == "security" && s.currentLoggingConfig().Security.Format == "cef" {
		formatSupported = true
	}
	if !formatSupported {
		apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "format is not supported for this log", map[string]string{"field": "format"})
		return
	}
	limit := 100000
	if raw := query.Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 100000 {
			apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "limit must be between 1 and 100000", map[string]string{"field": "limit"})
			return
		}
		limit = value
	}
	since, err := parseOptionalRFC3339("since", query.Get("since"))
	if err != nil {
		apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), map[string]string{"field": "since"})
		return
	}
	until, err := parseOptionalRFC3339("until", query.Get("until"))
	if err != nil {
		apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), map[string]string{"field": "until"})
		return
	}
	if !since.IsZero() && !until.IsZero() && until.Before(since) {
		apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "until must be at or after since", map[string]string{"field": "until"})
		return
	}
	file, err := os.Open(filepath.Join(paths.LogDir(), name))
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.log_file_unavailable")
		return
	}
	defer func() { _ = file.Close() }()
	var output bytes.Buffer
	reader := bufio.NewReader(file)
	count := 0
	for count < limit {
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			if exportLineMatches(line, query.Get("q"), since, until) {
				if format == "json" {
					line = encodeExportLine(line)
				}
				if output.Len()+len(line) > 100<<20 {
					apiresponse.ErrorForStatus(w, http.StatusRequestEntityTooLarge, "export exceeds 100 MiB; narrow the filter")
					return
				}
				output.WriteString(line)
				count++
			}
		}
		if readErr != nil {
			if readErr != io.EOF {
				apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "log export could not be read")
				return
			}
			break
		}
	}
	if s.auditService != nil {
		if actor := admin.FromContext(r.Context()); actor != nil {
			filters := fmt.Sprintf("type=%s format=%s since=%s until=%s q=%s limit=%d count=%d", kind, format, query.Get("since"), query.Get("until"), redactAuditText(query.Get("q")), limit, count)
			_ = s.auditService.LogAction(r.Context(), int64(actor.ID), actor.Username, "log.exported", "log", 0, filters, true, nil)
		}
	}
	extension := ".log"
	contentType := "text/plain; charset=utf-8"
	if format == "json" {
		extension = ".ndjson"
		contentType = "application/x-ndjson"
	}
	filename := fmt.Sprintf("%s-%s-%s%s", paths.InternalName, kind, time.Now().UTC().Format("20060102150405"), extension)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(output.Bytes())
}

func parseOptionalRFC3339(key, value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s must be RFC 3339", key)
	}
	_, offset := parsed.Zone()
	if offset != 0 {
		return time.Time{}, fmt.Errorf("%s must be UTC", key)
	}
	return parsed.UTC(), nil
}

func exportLineMatches(line, query string, since, until time.Time) bool {
	if query != "" && !strings.Contains(line, query) {
		return false
	}
	if since.IsZero() && until.IsZero() {
		return true
	}
	entryTime, ok := logLineTime(line)
	if !ok {
		return false
	}
	return (since.IsZero() || !entryTime.Before(since)) && (until.IsZero() || entryTime.Before(until))
}

func logLineTime(line string) (time.Time, bool) {
	var entry map[string]any
	if json.Unmarshal([]byte(line), &entry) == nil {
		if value, ok := entry["time"].(string); ok {
			parsed, err := time.Parse(time.RFC3339Nano, value)
			return parsed.UTC(), err == nil
		}
	}
	open := strings.IndexByte(line, '[')
	close := strings.IndexByte(line, ']')
	if open >= 0 && close > open {
		value := strings.TrimSpace(line[open+1 : close])
		parsed, err := time.Parse("02/Jan/2006:15:04:05 -0700", value)
		return parsed.UTC(), err == nil
	}
	fields := strings.Fields(line)
	if len(fields) > 0 {
		parsed, err := time.Parse(time.RFC3339Nano, fields[0])
		return parsed.UTC(), err == nil
	}
	return time.Time{}, false
}

func encodeExportLine(line string) string {
	line = strings.TrimSuffix(line, "\n")
	var entry any
	if json.Unmarshal([]byte(line), &entry) == nil {
		encoded, _ := json.Marshal(map[string]any{"time": exportLineTimestamp(line), "entry": entry})
		return string(encoded) + "\n"
	}
	encoded, _ := json.Marshal(map[string]string{"time": exportLineTimestamp(line), "line": line})
	return string(encoded) + "\n"
}

func exportLineTimestamp(line string) string {
	if value, ok := logLineTime(line); ok {
		return value.UTC().Format(time.RFC3339)
	}
	return ""
}

func (s *Server) handleAdminFail2banAPI(w http.ResponseWriter, r *http.Request) {
	if s.config == nil || s.currentLoggingConfig().Security.Format != "fail2ban" {
		apiresponse.ErrorWithStatus(w, http.StatusConflict, "CONFLICT", "Fail2ban rules require log.security.type=fail2ban")
		return
	}
	name := paths.InternalName
	logPath := paths.LogDir() + "/security.log"
	filter := fail2banFile{
		File: name + ".conf", InstallTo: "/etc/fail2ban/filter.d/",
		Content: "[Definition]\n" +
			"failregex = ^\\S+ \\[security\\] Failed login attempt from <HOST> for user .*$\n" +
			"            ^\\S+ \\[security\\] Rate limit exceeded from <HOST>$\n",
	}
	jail := fail2banFile{
		File: name + ".local", InstallTo: "/etc/fail2ban/jail.d/",
		Content: fmt.Sprintf("[%s]\nenabled  = true\nfilter   = %s\nlogpath  = %s\nmaxretry = 5\n", name, name, logPath),
	}
	part := r.URL.Query().Get("part")
	if part != "" {
		var selected fail2banFile
		switch part {
		case "filter":
			selected = filter
		case "jail":
			selected = jail
		default:
			apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "part must be filter or jail", map[string]string{"field": "part"})
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+selected.File+`"`)
		_, _ = w.Write([]byte(selected.Content))
		return
	}
	apiresponse.Success(w, map[string]any{"filter": filter, "jail": jail})
}

func (s *Server) handleAdminLogFormatTestAPI(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request logFormatTestRequest
	if err := decoder.Decode(&request); err != nil {
		apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "request body is invalid", map[string]string{"field": "body"})
		return
	}
	if err := ensureJSONEOF(decoder); err != nil {
		apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "request body contains trailing data", map[string]string{"field": "body"})
		return
	}
	if !validLogFormat(request.Kind, request.Type) {
		apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "type is not supported for kind")
		return
	}
	if request.Type == "custom" && !validCustomLogFormat(request.Custom) {
		apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "custom format contains an unsupported variable")
		return
	}
	line := renderLogFormatSample(request, time.Now().UTC())
	apiresponse.Success(w, map[string]string{"kind": request.Kind, "type": request.Type, "line": strings.TrimSuffix(line, "\n")})
}

func validLogFormat(kind, format string) bool {
	for _, allowed := range logFormatTypes[kind] {
		if format == allowed {
			return true
		}
	}
	return false
}

func validCustomLogFormat(format string) bool {
	if strings.TrimSpace(format) == "" || len(format) > 4096 {
		return false
	}
	allowed := map[string]bool{
		"time": true, "date": true, "datetime": true, "remote_ip": true, "method": true,
		"path": true, "query": true, "status": true, "bytes": true, "latency": true,
		"latency_ms": true, "user_agent": true, "referer": true, "request_id": true,
		"fqdn": true, "protocol": true, "tls_version": true, "country": true, "asn": true,
	}
	for _, match := range logFormatVariable.FindAllStringSubmatch(format, -1) {
		if !allowed[match[1]] {
			return false
		}
	}
	return strings.Count(format, "{") == strings.Count(format, "}") &&
		!strings.Contains(logFormatVariable.ReplaceAllString(format, ""), "{") &&
		!strings.Contains(logFormatVariable.ReplaceAllString(format, ""), "}")
}

func renderLogFormatSample(request logFormatTestRequest, at time.Time) string {
	const requestID = "d60cf22b-4ad0-4c35-8819-a25dc37ea83e"
	const message = "Failed login attempt from 192.0.2.1 for user example"
	requestHTTP := httptest.NewRequest(http.MethodGet, "https://tachyonci.example/server/healthz", nil)
	requestHTTP.RemoteAddr = "192.0.2.1:443"
	requestHTTP.Header.Set("User-Agent", "TachyonCI format preview")
	requestHTTP.Header.Set("X-Request-ID", requestID)
	if request.Type == "custom" {
		line := strings.TrimSuffix(formatCustomAccessLog(request.Custom, requestHTTP, "192.0.2.1", http.StatusOK, 2326, 12*time.Millisecond), "\n")
		if !strings.Contains(request.Custom, "{request_id}") {
			line += " request_id=" + requestID
		}
		return line + "\n"
	}
	if request.Kind == "security" {
		return formatSecurityLogLine(request.Type, message, at)
	}
	switch request.Type {
	case "json":
		value := map[string]any{"time": at.Format(time.RFC3339), "level": "INFO", "msg": "Sample log entry"}
		if request.Kind == "access" {
			value = map[string]any{"ip": "192.0.2.1", "time": at.Format(time.RFC3339), "method": "GET", "path": "/server/healthz", "status": 200, "size": 2326, "ua": "TachyonCI format preview", "request_id": requestID}
		}
		line, _ := jsonLog(value)
		return line
	case "apache":
		return fmt.Sprintf("192.0.2.1 - - [%s] %q 200 2326 %q %q %q\n", at.Format("02/Jan/2006:15:04:05 -0700"), "GET /server/healthz HTTP/1.1", "-", "TachyonCI format preview", requestID)
	case "nginx":
		return fmt.Sprintf("192.0.2.1 - - [%s] %q 200 2326 request_id=%s\n", at.Format("02/Jan/2006:15:04:05 -0700"), "GET /server/healthz HTTP/1.1", requestID)
	default:
		level := "INFO"
		if request.Kind == "error" {
			level = "ERROR"
		}
		return fmt.Sprintf("%s [%s] Sample log entry\n", at.Format(time.RFC3339), level)
	}
}
