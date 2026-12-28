package server

import (
	"database/sql"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
)

var securityTrackingIDPattern = regexp.MustCompile(`^sec_[0-9a-f]{16}$`)

type securityReportStatusPageData struct {
	PageData
	Status securityreports.ResearcherStatus
}

func (s *Server) handleSecurityReportStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	trackingID := r.PathValue("tracking_id")
	if !securityTrackingIDPattern.MatchString(trackingID) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	status, err := s.securityReportService.ResearcherStatus(r.Context(), trackingID, r.URL.Query().Get("token"), time.Now().UTC())
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "security_report_status_page.load_error"), err)
		return
	}
	page := securityReportStatusPageData{
		PageData: PageData{Title: i18n.T(requestPageLanguage(r), "security_report_status_page.title")},
		Status:   status,
	}
	s.populatePageData(&page.PageData, r)
	page.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/security_report_status.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "security_report_status_page.render_error"), err)
	}
}
