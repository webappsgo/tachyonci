package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
)

type securityReportDetail struct {
	TrackingID        string                     `json:"tracking_id"`
	Status            string                     `json:"status"`
	Severity          string                     `json:"severity"`
	Component         string                     `json:"component"`
	Submission        securityreports.Submission `json:"submission"`
	Email             string                     `json:"email"`
	ResearcherGPG     string                     `json:"researcher_gpg"`
	Version           string                     `json:"app_version"`
	CommitID          string                     `json:"commit_hash"`
	UserAgent         string                     `json:"user_agent"`
	CreatedAt         time.Time                  `json:"created_at"`
	UpdatedAt         time.Time                  `json:"updated_at"`
	ResearcherComment string                     `json:"researcher_comment"`
	DisclosureDate    string                     `json:"disclosure_date"`
}

func (s *Server) handleAdminSecurityReportsAPI(w http.ResponseWriter, r *http.Request) {
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	trackingID := r.PathValue("tracking_id")
	if trackingID == "" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		reports, err := s.securityReportService.ListSummaries(r.Context())
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "security reports are unavailable")
			return
		}
		status := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
		if status != "" && !securityreports.ValidReportStatus(status) {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid report status")
			return
		}
		limit, offset := 20, 0
		if value := r.URL.Query().Get("limit"); value != "" {
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed < 1 || parsed > 100 {
				apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.limit_range_invalid")
				return
			}
			limit = parsed
		}
		if value := r.URL.Query().Get("offset"); value != "" {
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed < 0 {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, "offset must not be negative")
				return
			}
			offset = parsed
		}
		items := make([]securityreports.ReportSummary, 0)
		for _, report := range reports {
			if status == "" || strings.EqualFold(status, report.Status) {
				items = append(items, report)
			}
		}
		total := len(items)
		if offset > total {
			offset = total
		}
		end := offset + limit
		if end > total {
			end = total
		}
		apiresponse.Success(w, map[string]any{"reports": items[offset:end], "total": total, "limit": limit, "offset": offset})
		return
	}
	if !securityTrackingIDPattern.MatchString(trackingID) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.security_report_not_found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		report, err := s.securityReportService.Get(r.Context(), trackingID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.security_report_not_found")
			return
		}
		if err := s.auditService.Log(r.Context(), &audit.AuditEvent{Timestamp: time.Now().UTC(), UserID: int64(account.ID), Username: account.Username, ActorType: "admin", ActorID: account.Username, Action: "security.report_decrypted", Category: "security", Severity: "warning", Resource: "security_report", Details: "tracking_id=" + trackingID, IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true}); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "security report access could not be audited")
			return
		}
		apiresponse.Success(w, securityReportDetail{TrackingID: report.TrackingID, Status: report.Status, Severity: report.Severity, Component: report.Component, Submission: report.Submission, Email: report.Email, ResearcherGPG: report.ResearcherGPG, Version: report.Version, CommitID: report.CommitID, UserAgent: report.UserAgent, CreatedAt: report.CreatedAt, UpdatedAt: report.UpdatedAt, ResearcherComment: report.ResearcherComment, DisclosureDate: report.DisclosureDate})
	case http.MethodPatch:
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var update securityreports.ReportUpdate
		if err := decoder.Decode(&update); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid security report update")
			return
		}
		if err := decoder.Decode(&struct{}{}); err != io.EOF {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "request must contain one JSON value")
			return
		}
		if update.Status == "" && update.Severity == "" && update.ResearcherComment == "" && update.DisclosureDate == "" {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "at least one report field is required")
			return
		}
		current, err := s.securityReportService.Get(r.Context(), trackingID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.security_report_not_found")
			return
		}
		if update.Status == "" {
			update.Status = current.Status
		}
		if update.Severity == "" {
			update.Severity = current.Severity
		}
		if update.ResearcherComment == "" {
			update.ResearcherComment = current.ResearcherComment
		}
		if update.DisclosureDate == "" {
			update.DisclosureDate = current.DisclosureDate
		}
		oldStatus, err := s.securityReportService.Update(r.Context(), trackingID, update)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "security report update was rejected")
			return
		}
		if err := s.auditService.Log(r.Context(), &audit.AuditEvent{Timestamp: time.Now().UTC(), UserID: int64(account.ID), Username: account.Username, ActorType: "admin", ActorID: account.Username, Action: "security.report_updated", Category: "security", Severity: "info", Resource: "security_report", Details: fmt.Sprintf("tracking_id=%s old_status=%s new_status=%s", trackingID, oldStatus, update.Status), IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true}); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "report was updated but audit logging failed")
			return
		}
		if update.Status != "" && oldStatus != update.Status {
			s.notifyResearcherStatusChange(r, trackingID, update.Status)
		}
		apiresponse.Success(w, map[string]bool{"updated": true})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}
