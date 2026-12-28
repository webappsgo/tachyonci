package server

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
)

type adminAuditPageData struct {
	PageData
	Events      []adminAuditRow
	Filter      map[string]string
	QueryString string
	Page        int
	Pages       int
	Total       int64
	Retention   string
	Categories  map[string]int64
	Severities  map[string]int64
	Error       string
}

type adminAuditRow struct {
	Event    audit.AuditEvent
	Category string
	Severity string
}

var auditSecretPattern = regexp.MustCompile(`(?i)((?:password|token|secret|authorization|cookie)\b["']?\s*[:=]\s*["']?)[^,\s"'&}]+`)
var auditBearerPattern = regexp.MustCompile(`(?i)((?:bearer|basic)\s+)[A-Za-z0-9._~+/-]+=*`)
var auditEmailPattern = regexp.MustCompile(`(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b`)

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	filter, err := parseAdminAuditFilter(r)
	if err != nil {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.audit_filter_invalid")
		return
	}
	filter.Limit = 50
	if r.URL.Query().Get("export") != "" {
		scope := r.URL.Query().Get("scope")
		switch scope {
		case "", "all":
			filter.Limit = 0
		case "current":
			page := 1
			if raw := r.URL.Query().Get("page"); raw != "" {
				page, err = strconv.Atoi(raw)
				if err != nil || page < 1 || page > 1000000 {
					localizedHTTPError(w, r, http.StatusBadRequest, "errors.page_invalid")
					return
				}
			}
			filter.Offset = (page - 1) * filter.Limit
		case "full":
			filter = &audit.AuditFilter{}
		default:
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.export_scope_invalid")
			return
		}
		if format := r.URL.Query().Get("export"); format != "json" && format != "csv" {
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.export_format_invalid")
			return
		}
		if err := s.exportAdminAudit(w, r, filter); err != nil {
			localizedHTTPError(w, r, http.StatusInternalServerError, "errors.audit_export_unavailable")
		}
		return
	}
	page := 1
	if raw := r.URL.Query().Get("page"); raw != "" {
		page, err = strconv.Atoi(raw)
		if err != nil || page < 1 || page > 1000000 {
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.page_invalid")
			return
		}
	}
	filter.Offset = (page - 1) * filter.Limit
	events, err := s.auditService.Query(r.Context(), filter)
	if err != nil {
		localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.audit_unavailable")
		return
	}
	total, err := s.auditService.Count(r.Context(), filter)
	if err != nil {
		localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.audit_unavailable")
		return
	}
	data := adminAuditPageData{
		PageData:   PageData{Title: i18n.T(requestPageLanguage(r), "admin_audit_page.title"), Active: "audit", User: account},
		Filter:     auditFormValues(r.URL.Query()),
		Page:       page,
		Pages:      max(1, int((total+int64(filter.Limit)-1)/int64(filter.Limit))),
		Total:      total,
		Retention:  s.auditService.GetRetention().String(),
		Categories: make(map[string]int64),
		Severities: map[string]int64{"info": 0, "warn": 0, "error": 0, "critical": 0},
	}
	query := r.URL.Query()
	query.Del("page")
	query.Del("export")
	data.QueryString = query.Encode()
	for _, category := range []string{"authentication", "configuration", "security", "user", "org", "project", "build", "credential", "node", "other"} {
		countFilter := *filter
		countFilter.Category = category
		countFilter.Limit, countFilter.Offset = 0, 0
		count, countErr := s.auditService.Count(r.Context(), &countFilter)
		if countErr != nil {
			localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.audit_unavailable")
			return
		}
		data.Categories[category] = count
	}
	for _, severity := range []string{"info", "warn", "error", "critical"} {
		countFilter := *filter
		countFilter.Severity = severity
		countFilter.Limit, countFilter.Offset = 0, 0
		count, countErr := s.auditService.Count(r.Context(), &countFilter)
		if countErr != nil {
			localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.audit_unavailable")
			return
		}
		data.Severities[severity] = count
	}
	for _, event := range events {
		event.Details = redactAuditText(event.Details)
		event.Error = redactAuditText(event.Error)
		category, severity := classifyAuditEvent(event)
		data.Events = append(data.Events, adminAuditRow{Event: event, Category: category, Severity: severity})
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/audit.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func auditFormValues(values url.Values) map[string]string {
	form := make(map[string]string, len(values))
	for key, entries := range values {
		if len(entries) > 0 {
			form[key] = entries[0]
		}
	}
	return form
}

func parseAdminAuditFilter(r *http.Request) (*audit.AuditFilter, error) {
	query := r.URL.Query()
	filter := &audit.AuditFilter{
		Category:  strings.ToLower(strings.TrimSpace(query.Get("category"))),
		Severity:  strings.ToLower(strings.TrimSpace(query.Get("severity"))),
		Actor:     strings.TrimSpace(query.Get("actor")),
		IPAddress: strings.TrimSpace(query.Get("ip")),
	}
	if filter.IPAddress == "" {
		filter.IPAddress = strings.TrimSpace(query.Get("q"))
	}
	if filter.Category != "" && !validAuditCategory(filter.Category) {
		return nil, fmt.Errorf("invalid category")
	}
	if filter.Severity != "" && filter.Severity != "info" && filter.Severity != "warn" && filter.Severity != "error" && filter.Severity != "critical" {
		return nil, fmt.Errorf("invalid severity")
	}
	switch query.Get("result") {
	case "":
	case "success":
		value := true
		filter.Success = &value
	case "failure":
		value := false
		filter.Success = &value
	default:
		return nil, fmt.Errorf("invalid result")
	}
	now := time.Now()
	var start time.Time
	switch query.Get("range") {
	case "", "7d":
		start = now.AddDate(0, 0, -7)
	case "today":
		y, m, d := now.Date()
		start = time.Date(y, m, d, 0, 0, 0, 0, now.Location())
	case "30d":
		start = now.AddDate(0, 0, -30)
	case "custom":
		if query.Get("from") != "" {
			parsed, err := time.ParseInLocation("2006-01-02", query.Get("from"), time.Local)
			if err != nil {
				return nil, err
			}
			start = parsed
		}
		if query.Get("to") != "" {
			parsed, err := time.ParseInLocation("2006-01-02", query.Get("to"), time.Local)
			if err != nil {
				return nil, err
			}
			end := parsed.Add(24*time.Hour - time.Nanosecond)
			filter.EndTime = &end
		}
	default:
		return nil, fmt.Errorf("invalid date range")
	}
	if !start.IsZero() {
		filter.StartTime = &start
	}
	return filter, nil
}

func validAuditCategory(category string) bool {
	switch category {
	case "authentication", "configuration", "admin", "user", "org", "project", "build", "credential", "node", "security", "other":
		return true
	default:
		return false
	}
}

func classifyAuditEvent(event audit.AuditEvent) (string, string) {
	category := event.Category
	if !validAuditCategory(category) {
		category = "other"
	}
	severity := event.Severity
	if severity != "info" && severity != "warn" && severity != "error" && severity != "critical" {
		severity = "info"
		if !event.Success {
			severity = "warn"
		}
	}
	return category, severity
}

// redactAuditText masks credential-shaped values in legacy free-form audit fields.
func redactAuditText(value string) string {
	value = auditSecretPattern.ReplaceAllString(value, `${1}[REDACTED]`)
	value = auditBearerPattern.ReplaceAllString(value, `${1}[REDACTED]`)
	return auditEmailPattern.ReplaceAllString(value, `[REDACTED]`)
}

func (s *Server) exportAdminAudit(w http.ResponseWriter, r *http.Request, filter *audit.AuditFilter) error {
	events, err := s.auditService.Query(r.Context(), filter)
	if err != nil {
		return err
	}
	format := r.URL.Query().Get("export")
	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="audit-log.json"`)
		for i := range events {
			events[i].Details = redactAuditText(events[i].Details)
			events[i].Error = redactAuditText(events[i].Error)
		}
		return json.NewEncoder(w).Encode(events)
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="audit-log.csv"`)
		writer := csv.NewWriter(w)
		if err := writer.Write([]string{"time", "event", "actor", "target", "ip", "result", "details"}); err != nil {
			return err
		}
		for _, event := range events {
			result := "failure"
			if event.Success {
				result = "success"
			}
			if err := writer.Write([]string{event.Timestamp.Local().Format(time.RFC3339), event.Action, event.Username, event.Resource, event.IPAddress, result, redactAuditText(event.Details + " " + event.Error)}); err != nil {
				return err
			}
		}
		writer.Flush()
		return writer.Error()
	default:
		return fmt.Errorf("unsupported export format")
	}
}
