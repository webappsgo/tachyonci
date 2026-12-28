package server

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
)

type adminSecurityReportsPageData struct {
	PageData
	Reports      []securityreports.ReportView
	Report       *securityreports.ReportView
	Error        string
	Notice       string
	FilterStatus string
	SortBy       string
}

func (s *Server) registerAdminSecurityReportsAPIRoutes(api string) {
	base := api + "/server/" + s.config.Server.AdminPath + "/security/reports"
	handler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminSecurityReportsAPI))
	for _, route := range []struct {
		method  string
		path    string
		summary string
	}{
		{method: http.MethodGet, path: base, summary: "List security reports"},
		{method: http.MethodGet, path: base + "/{tracking_id}", summary: "Read a security report"},
		{method: http.MethodPatch, path: base + "/{tracking_id}", summary: "Update a security report"},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Handler: http.HandlerFunc(handler.ServeHTTP),
		})
	}
}

func (s *Server) handleAdminSecurityReports(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		s.handleError(w, r, http.StatusUnauthorized, i18n.T(requestPageLanguage(r), "errors.admin_session_required"), nil)
		return
	}
	base := "/server/" + s.config.Server.AdminPath + "/security/reports"
	relative := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	page := adminSecurityReportsPageData{PageData: PageData{
		Active: "security-reports", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true},
	}}
	s.populatePageData(&page.PageData, r)
	page.Title = i18n.T(page.Lang, "admin_security_reports_page.title")
	page.NoIndex = true
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = "admin_security_reports_page.notice_saved"
	}
	if relative == "" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		reports, err := s.securityReportService.List(r.Context())
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(page.Lang, "admin_security_reports_page.error_load"), err)
			return
		}
		page.FilterStatus = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
		page.SortBy = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sort")))
		if page.SortBy != "severity" && page.SortBy != "status" && page.SortBy != "summary" {
			page.SortBy = "created"
		}
		if page.FilterStatus != "" && !securityreports.ValidReportStatus(page.FilterStatus) {
			page.FilterStatus = ""
		}
		for _, report := range reports {
			if page.FilterStatus == "" || report.Status == page.FilterStatus {
				page.Reports = append(page.Reports, report)
			}
		}
		sort.SliceStable(page.Reports, func(i, j int) bool {
			a, b := page.Reports[i], page.Reports[j]
			switch page.SortBy {
			case "severity":
				return a.Severity < b.Severity
			case "status":
				return a.Status < b.Status
			case "summary":
				return strings.ToLower(a.Submission.Summary) < strings.ToLower(b.Submission.Summary)
			default:
				return a.CreatedAt.After(b.CreatedAt)
			}
		})
		if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/security_reports.tmpl", page); err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(page.Lang, "admin_security_reports_page.error_load"), err)
		}
		return
	}
	if strings.Contains(relative, "/") || !strings.HasPrefix(relative, "sec_") || len(relative) != 20 {
		http.NotFound(w, r)
		return
	}
	csrfToken := s.GetCSRFToken(r)
	s.SetCSRFCookie(w, csrfToken, r)
	page.CSRFToken = csrfToken
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			page.Error = "admin_security_reports_page.error_form"
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.rejectCSRF(w, r)
			return
		} else {
			oldStatus, updateErr := s.securityReportService.Update(r.Context(), relative, securityreports.ReportUpdate{
				Status: r.FormValue("status"), Severity: r.FormValue("severity"),
				ResearcherComment: r.FormValue("researcher_comment"), DisclosureDate: r.FormValue("disclosure_date"),
			})
			if updateErr != nil {
				page.Error = "admin_security_reports_page.error_update"
			} else {
				newStatus := strings.TrimSpace(r.FormValue("status"))
				_ = s.requestLogger.writeSecurity(fmt.Sprintf("security.report_updated tracking_id=%s old_status=%s new_status=%s", relative, oldStatus, newStatus))
				if err := s.auditService.Log(r.Context(), &audit.AuditEvent{
					Timestamp: time.Now().UTC(), Username: account.Username, Action: "security.report_updated", Category: "security",
					Severity: "info", Resource: "security_report", Details: fmt.Sprintf("tracking_id=%s old_status=%s new_status=%s", relative, oldStatus, newStatus), Success: true,
				}); err != nil {
					page.Error = "admin_security_reports_page.error_audit"
				} else {
					if oldStatus != newStatus {
						s.notifyResearcherStatusChange(r, relative, newStatus)
					}
					http.Redirect(w, r, base+"/"+relative+"?saved=1", http.StatusSeeOther)
					return
				}
			}
		}
	}
	report, err := s.securityReportService.Get(r.Context(), relative)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(page.Lang, "admin_security_reports_page.error_load"), err)
		return
	}
	if err := s.auditService.Log(r.Context(), &audit.AuditEvent{
		Timestamp: time.Now().UTC(), Username: account.Username, Action: "security.report_viewed", Category: "security",
		Severity: "info", Resource: "security_report", Details: fmt.Sprintf("tracking_id=%s", report.TrackingID), Success: true,
	}); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(page.Lang, "admin_security_reports_page.error_load"), err)
		return
	}
	page.Title = i18n.T(page.Lang, "admin_security_reports_page.detail_title") + " " + report.TrackingID
	page.Report = &report
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/security_report.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(page.Lang, "admin_security_reports_page.error_load"), err)
	}
}

func (s *Server) notifyResearcherStatusChange(r *http.Request, trackingID, status string) {
	if s.emailMailer == nil || !s.emailMailer.Configured() {
		return
	}
	report, err := s.securityReportService.Get(r.Context(), trackingID)
	if err != nil || report.Email == "" {
		return
	}
	base := s.authLifecycleBaseURL(r)
	if base == "" {
		return
	}
	token, err := s.securityReportService.RotateResearcherStatusToken(r.Context(), trackingID)
	if err != nil {
		_ = s.requestLogger.writeSecurity(fmt.Sprintf("security.report_status_email_failed tracking_id=%s reason=token", trackingID))
		return
	}
	link := base + "/server/security/report/" + trackingID + "?token=" + url.QueryEscape(token)
	template, err := s.loadEmailTemplate("security_report_status")
	if err != nil {
		_ = s.requestLogger.writeSecurity(fmt.Sprintf("security.report_status_email_failed tracking_id=%s reason=template", trackingID))
		return
	}
	subject, body, _ := renderEmailTemplate(template, map[string]string{
		"app_name": s.config.Server.ApplicationName, "app_url": base, "fqdn": requestURLHostname(base),
		"recipient_email": report.Email, "tracking_id": trackingID, "status": status, "status_url": link,
	})
	if err := s.sendAuthLifecycleEmail(r.Context(), report.Email, subject, body); err != nil {
		_ = s.requestLogger.writeSecurity(fmt.Sprintf("security.report_status_email_failed tracking_id=%s reason=delivery", trackingID))
	}
}
