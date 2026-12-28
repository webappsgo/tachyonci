package server

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/paths"
)

type adminLogPageData struct {
	PageData
	LogType        string
	Search         string
	Since          string
	Until          string
	Limit          int
	Page           int
	TotalPages     int
	TotalEntries   int
	PageLinks      []adminLogPageLink
	Entries        []string
	Available      bool
	Refresh        bool
	Notice         string
	Error          string
	PrevURL        string
	NextURL        string
	ResetSearchURL string
	DownloadURL    string
	RefreshURL     string
}

type adminLogPageLink struct {
	Page    int
	URL     string
	Current bool
	Gap     bool
}

var adminLogFiles = map[string]string{
	"access":   "access.log",
	"server":   "server.log",
	"error":    "error.log",
	"security": "security.log",
	"debug":    "debug.log",
}

var adminLogTypes = []string{"access", "server", "error", "security", "debug"}

func (s *Server) handleAdminLogs(w http.ResponseWriter, r *http.Request, account *UserContext) {
	data := adminLogPageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "admin_logs_page.title"), Active: "logs", User: account}, LogType: r.URL.Query().Get("type"), Limit: 100, Page: 1}
	if data.LogType == "" {
		data.LogType = "access"
	}
	if _, valid := adminLogFiles[data.LogType]; !valid && data.LogType != "audit" {
		data.Error = i18n.T(requestPageLanguage(r), "admin_logs_page.invalid_type")
		data.LogType = "access"
	}
	data.Search = strings.TrimSpace(r.URL.Query().Get("q"))
	data.Since = r.URL.Query().Get("since")
	data.Until = r.URL.Query().Get("until")
	if limit, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && (limit == 100 || limit == 500) {
		data.Limit = limit
	}
	if page, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && page > 0 {
		data.Page = page
	}
	data.Refresh = r.URL.Query().Get("refresh") == "1"
	data.ResetSearchURL = logSearchURL(s.config.Server.AdminPath, data)
	data.RefreshURL = logPageURL(s.config.Server.AdminPath, data, 1)
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			data.Error = i18n.T(requestPageLanguage(r), "admin_logs_page.form_read")
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = i18n.T(requestPageLanguage(r), "admin_logs_page.form_expired")
		} else if data.LogType == "audit" {
			data.Error = i18n.T(requestPageLanguage(r), "admin_logs_page.audit_append")
		} else if r.FormValue("confirm") != "clear" {
			data.Error = i18n.T(requestPageLanguage(r), "admin_logs_page.confirm_clear_required")
		} else if err := clearAdminLog(data.LogType); err != nil {
			data.Error = i18n.T(requestPageLanguage(r), "admin_logs_page.clear_failed")
		} else {
			if s.auditService != nil {
				_ = s.auditService.Log(r.Context(), &audit.AuditEvent{Timestamp: time.Now().UTC(), UserID: account.ID, Username: account.Username, ActorType: "admin", ActorID: strconv.FormatInt(account.ID, 10), Action: "admin.logs_cleared", Category: "admin", Severity: "warn", Resource: "log", Details: "type=" + data.LogType, IPAddress: loginClientAddress(r), Success: true})
			}
			data.Notice = i18n.T(requestPageLanguage(r), "admin_logs_page.cleared")
		}
	}
	if data.LogType == "audit" {
		data.Available = true
		data.Notice = i18n.T(requestPageLanguage(r), "admin_logs_page.audit_available")
		data.DownloadURL = "/server/" + s.config.Server.AdminPath + "/logs/audit"
	} else {
		path := filepath.Join(paths.LogDir(), adminLogFiles[data.LogType])
		data.Entries, data.Available = readAdminLog(path, data.Search, 10000)
		if _, _, err := parseAdminLogTimeBounds(data.Since, data.Until); err != nil {
			data.Error = err.Error()
			data.Entries = nil
		}
		data.Entries = filterAdminLogTimes(data.Entries, data.Since, data.Until)
		filteredCount := len(data.Entries)
		data.TotalEntries = filteredCount
		data.TotalPages = (filteredCount + data.Limit - 1) / data.Limit
		if data.TotalPages == 0 {
			data.TotalPages = 1
		}
		if data.Page > data.TotalPages {
			data.Page = data.TotalPages
		}
		start := (data.Page - 1) * data.Limit
		if start > filteredCount {
			start = filteredCount
		}
		end := start + data.Limit
		if end > filteredCount {
			end = filteredCount
		}
		data.Entries = data.Entries[start:end]
		data.DownloadURL = logDownloadURL(s.config.Server.AdminPath, data.LogType, data.Search)
		if data.Page > 1 {
			data.PrevURL = logPageURL(s.config.Server.AdminPath, data, data.Page-1)
		}
		if data.Page < data.TotalPages {
			data.NextURL = logPageURL(s.config.Server.AdminPath, data, data.Page+1)
		}
		data.PageLinks = adminLogPageLinks(s.config.Server.AdminPath, data)
	}
	if data.Refresh {
		w.Header().Set("Refresh", "30; url="+logPageURL(s.config.Server.AdminPath, data, 1))
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/logs.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) handleAdminLogSubroutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	root := "/server/" + s.config.Server.AdminPath + "/logs/"
	relative := strings.TrimPrefix(r.URL.Path, root)
	parts := strings.Split(relative, "/")
	if len(parts) != 2 || parts[1] != "download" {
		s.handle404(w, r)
		return
	}
	if s.requireAdmin(w, r) == nil {
		return
	}
	name, ok := adminLogFiles[parts[0]]
	if !ok {
		localizedHTTPError(w, r, http.StatusNotFound, "errors.log_type_unavailable")
		return
	}
	file, err := os.Open(filepath.Join(paths.LogDir(), name))
	if err != nil {
		localizedHTTPError(w, r, http.StatusNotFound, "errors.log_file_unavailable")
		return
	}
	defer func() { _ = file.Close() }()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"\"")
	if _, err := io.Copy(w, file); err != nil {
		return
	}
}

func (s *Server) handleAdminLogsAPI(w http.ResponseWriter, r *http.Request) {
	apiVersion := strings.TrimSpace(s.config.Server.APIVersion)
	if apiVersion == "" {
		apiVersion = "v1"
	}
	root := "/api/" + apiVersion + "/server/" + s.config.Server.AdminPath + "/logs"
	relative := strings.TrimPrefix(r.URL.Path, root)
	if s.handleAdminLogContractAPI(w, r, relative) {
		return
	}
	if r.Method == http.MethodDelete {
		parts := strings.Split(strings.TrimPrefix(relative, "/"), "/")
		if relative == "" || len(parts) != 1 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.log_route_not_found")
			return
		}
		if parts[0] == "audit" {
			apiresponse.ErrorForStatus(w, http.StatusForbidden, "audit log is append-only")
			return
		}
		if _, ok := adminLogFiles[parts[0]]; !ok {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.log_type_not_found")
			return
		}
		if err := clearAdminLog(parts[0]); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "log file could not be truncated")
			return
		}
		apiresponse.Success(w, map[string]string{"type": parts[0], "status": "truncated"})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, DELETE")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if relative == "" {
		files := make([]map[string]any, 0, len(adminLogFiles)+1)
		for _, kind := range adminLogTypes {
			name := adminLogFiles[kind]
			info, err := os.Stat(filepath.Join(paths.LogDir(), name))
			file := map[string]any{"type": kind, "name": name, "available": err == nil, "clearable": true}
			if err == nil {
				file["size"] = info.Size()
				file["modified"] = info.ModTime().UTC().Format(time.RFC3339)
			}
			files = append(files, file)
		}
		auditInfo, auditErr := os.Stat(filepath.Join(paths.LogDir(), "audit.log"))
		auditFile := map[string]any{"type": "audit", "name": "audit.log", "available": auditErr == nil, "clearable": false}
		if auditErr == nil {
			auditFile["size"] = auditInfo.Size()
			auditFile["modified"] = auditInfo.ModTime().UTC().Format(time.RFC3339)
		}
		files = append(files, auditFile)
		apiresponse.Success(w, files)
		return
	}
	parts := strings.Split(strings.TrimPrefix(relative, "/"), "/")
	if len(parts) == 2 && parts[1] == "download" {
		if parts[0] == "audit" {
			query := r.URL.Query()
			query.Set("export", "json")
			r.URL.RawQuery = query.Encode()
			if err := s.exportAdminAudit(w, r, &audit.AuditFilter{}); err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.audit_unavailable")
			}
			return
		}
		name, ok := adminLogFiles[parts[0]]
		if !ok {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.log_type_not_found")
			return
		}
		file, err := os.Open(filepath.Join(paths.LogDir(), name))
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.log_file_unavailable")
			return
		}
		defer func() { _ = file.Close() }()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"\"")
		_, _ = io.Copy(w, file)
		return
	}
	if len(parts) != 1 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.log_route_not_found")
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 500 {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "limit must be between 1 and 500")
			return
		}
		limit = parsed
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	since, until, err := parseAdminLogTimeBounds(r.URL.Query().Get("since"), r.URL.Query().Get("until"))
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
		return
	}
	offset, err := decodeAdminLogCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "cursor is invalid")
		return
	}
	if parts[0] == "audit" {
		if s.auditService == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.audit_unavailable")
			return
		}
		events, err := s.auditService.Query(r.Context(), &audit.AuditFilter{Limit: 10000, StartTime: since, EndTime: until})
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.audit_unavailable")
			return
		}
		filtered := make([]audit.AuditEvent, 0, len(events))
		needle := strings.ToLower(q)
		for i := range events {
			events[i].Details = redactAuditText(events[i].Details)
			events[i].Error = redactAuditText(events[i].Error)
			if q == "" || strings.Contains(strings.ToLower(fmt.Sprintf("%+v", events[i])), needle) {
				filtered = append(filtered, events[i])
			}
		}
		page, next := paginateAdminLogEntries(filtered, offset, limit)
		apiresponse.Success(w, map[string]any{"entries": page, "next_cursor": next})
		return
	}
	name, ok := adminLogFiles[parts[0]]
	if !ok {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.log_type_not_found")
		return
	}
	entries, available := readAdminLog(filepath.Join(paths.LogDir(), name), q, 10000)
	if !available {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.log_file_unavailable")
		return
	}
	entries = filterAdminLogTimes(entries, r.URL.Query().Get("since"), r.URL.Query().Get("until"))
	page, next := paginateAdminLogEntries(entries, offset, limit)
	apiresponse.Success(w, map[string]any{"entries": page, "next_cursor": next})
}

func encodeAdminLogCursor(offset int) string {
	if offset <= 0 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset)))
}

func decodeAdminLogCursor(cursor string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, err
	}
	offset, err := strconv.Atoi(string(decoded))
	if err != nil || offset < 0 || offset > 10000 {
		return 0, fmt.Errorf("invalid log cursor")
	}
	return offset, nil
}

func paginateAdminLogEntries[T any](entries []T, offset, limit int) ([]T, string) {
	if offset > len(entries) {
		offset = len(entries)
	}
	end := min(len(entries), offset+limit)
	next := ""
	if end < len(entries) && end < 10000 {
		next = encodeAdminLogCursor(end)
	}
	return entries[offset:end], next
}

func parseAdminLogTimeBounds(rawSince, rawUntil string) (*time.Time, *time.Time, error) {
	parse := func(name, raw string) (*time.Time, error) {
		if raw == "" {
			return nil, nil
		}
		value, err := time.Parse(time.RFC3339Nano, raw)
		_, offset := value.Zone()
		if err != nil || offset != 0 {
			return nil, fmt.Errorf("%s must be a UTC RFC 3339 timestamp", name)
		}
		value = value.UTC()
		return &value, nil
	}
	since, err := parse("since", rawSince)
	if err != nil {
		return nil, nil, err
	}
	until, err := parse("until", rawUntil)
	if err != nil {
		return nil, nil, err
	}
	if since != nil && until != nil && !since.Before(*until) {
		return nil, nil, fmt.Errorf("since must be earlier than until")
	}
	return since, until, nil
}

func filterAdminLogTimes(entries []string, rawSince, rawUntil string) []string {
	since, until, err := parseAdminLogTimeBounds(rawSince, rawUntil)
	if err != nil || (since == nil && until == nil) {
		return entries
	}
	filtered := entries[:0]
	for _, line := range entries {
		var fields map[string]any
		var stamp time.Time
		if json.Unmarshal([]byte(line), &fields) == nil {
			for _, key := range []string{"time", "timestamp", "ts"} {
				if value, ok := fields[key].(string); ok {
					stamp, _ = time.Parse(time.RFC3339Nano, value)
					if !stamp.IsZero() {
						break
					}
				}
			}
		}
		if stamp.IsZero() {
			for start := 0; start+20 <= len(line); start++ {
				candidate := line[start : start+20]
				if parsed, parseErr := time.Parse(time.RFC3339, candidate); parseErr == nil {
					stamp = parsed
					break
				}
			}
		}
		if stamp.IsZero() {
			for _, layout := range []string{"02/Jan/2006:15:04:05 -0700", "2006-01-02 15:04:05"} {
				for start := 0; start < len(line); start++ {
					end := start + len(layout)
					if end > len(line) {
						break
					}
					if parsed, parseErr := time.Parse(layout, line[start:end]); parseErr == nil {
						stamp = parsed
						break
					}
				}
				if !stamp.IsZero() {
					break
				}
			}
		}
		if stamp.IsZero() || (since != nil && stamp.Before(*since)) || (until != nil && !stamp.Before(*until)) {
			continue
		}
		filtered = append(filtered, line)
	}
	return filtered
}

func readAdminLog(path, search string, maxLines int) ([]string, bool) {
	file, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer func() { _ = file.Close() }()
	if maxLines < 1 {
		return nil, true
	}
	lines := make([]string, maxLines)
	count, next := 0, 0
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		lines[next] = scanner.Text()
		next = (next + 1) % maxLines
		if count < maxLines {
			count++
		}
	}
	if scanner.Err() != nil {
		return nil, false
	}
	if count < maxLines {
		lines = lines[:count]
	} else {
		lines = append(lines[next:], lines[:next]...)
	}
	if search != "" {
		filtered := lines[:0]
		needle := strings.ToLower(search)
		for _, line := range lines {
			if strings.Contains(strings.ToLower(line), needle) {
				filtered = append(filtered, line)
			}
		}
		lines = filtered
	}
	for left, right := 0, len(lines)-1; left < right; left, right = left+1, right-1 {
		lines[left], lines[right] = lines[right], lines[left]
	}
	return lines, true
}

func clearAdminLog(logType string) error {
	name, ok := adminLogFiles[logType]
	if !ok {
		return fmt.Errorf("unsupported log type %q", logType)
	}
	file, err := os.OpenFile(filepath.Join(paths.LogDir(), name), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return file.Chmod(0o640)
}

func logPageURL(adminPath string, data adminLogPageData, page int) string {
	query := url.Values{"type": {data.LogType}, "limit": {strconv.Itoa(data.Limit)}, "page": {strconv.Itoa(page)}}
	if data.Search != "" {
		query.Set("q", data.Search)
	}
	if data.Since != "" {
		query.Set("since", data.Since)
	}
	if data.Until != "" {
		query.Set("until", data.Until)
	}
	if data.Refresh {
		query.Set("refresh", "1")
	}
	return "/server/" + adminPath + "/logs?" + query.Encode()
}

func logSearchURL(adminPath string, data adminLogPageData) string {
	query := url.Values{"type": {data.LogType}, "limit": {strconv.Itoa(data.Limit)}}
	if data.Since != "" {
		query.Set("since", data.Since)
	}
	if data.Until != "" {
		query.Set("until", data.Until)
	}
	if data.Refresh {
		query.Set("refresh", "1")
	}
	return "/server/" + adminPath + "/logs?" + query.Encode()
}

func adminLogPageLinks(adminPath string, data adminLogPageData) []adminLogPageLink {
	if data.TotalPages < 2 {
		return nil
	}
	pages := make([]int, 0, 7)
	appendRange := func(first, last int) {
		for page := first; page <= last; page++ {
			pages = append(pages, page)
		}
	}
	switch {
	case data.TotalPages <= 7:
		appendRange(1, data.TotalPages)
	case data.Page <= 4:
		appendRange(1, 5)
		pages = append(pages, data.TotalPages)
	case data.Page >= data.TotalPages-3:
		pages = append(pages, 1)
		appendRange(data.TotalPages-4, data.TotalPages)
	default:
		pages = append(pages, 1, data.Page-1, data.Page, data.Page+1, data.TotalPages)
	}
	links := make([]adminLogPageLink, 0, len(pages)+2)
	previous := 0
	for _, page := range pages {
		if previous > 0 && page-previous > 1 {
			links = append(links, adminLogPageLink{Gap: true})
		}
		links = append(links, adminLogPageLink{
			Page: page, URL: logPageURL(adminPath, data, page), Current: page == data.Page,
		})
		previous = page
	}
	return links
}

func logDownloadURL(adminPath, logType, search string) string {
	query := url.Values{}
	if search != "" {
		query.Set("q", search)
	}
	base := "/server/" + adminPath + "/logs/" + logType + "/download"
	if len(query) > 0 {
		return base + "?" + query.Encode()
	}
	return base
}
