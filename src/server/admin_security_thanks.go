package server

import (
	"net/http"
	"strings"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
)

func (s *Server) handleAdminSecurityThanks(w http.ResponseWriter, r *http.Request, account *UserContext) {
	if s.securityReportService == nil && r.Method == http.MethodPost {
		s.handleError(w, r, http.StatusServiceUnavailable, "Security acknowledgment management is unavailable.", nil)
		return
	}
	lang := requestPageLanguage(r)
	page := AdminSectionPageData{
		PageData:    PageData{Title: i18n.T(lang, "admin_security_section.thanks_title"), Active: "security-thanks", User: account},
		Description: i18n.T(lang, "admin_security_section.thanks_description"), ThanksSection: true,
	}
	page.ThanksSort = r.URL.Query().Get("sort")
	if page.ThanksSort != "severity" {
		page.ThanksSort = "disclosed_on"
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil {
			page.Error = i18n.T(lang, "admin_security_section.thanks_form_read")
		} else if s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			page.Error = i18n.T(lang, "admin_security_section.thanks_form_expired")
		} else if r.FormValue("action") != "update" {
			page.Error = i18n.T(lang, "admin_security_section.thanks_action_invalid")
		} else {
			trackingID := strings.TrimSpace(r.FormValue("tracking_id"))
			credit := strings.TrimSpace(r.FormValue("credit"))
			handle := strings.TrimSpace(r.FormValue("handle"))
			visible := r.FormValue("visible") == "1"
			if trackingID == "" || credit == "" || len([]rune(credit)) > 120 || len([]rune(handle)) > 120 {
				page.Error = i18n.T(lang, "admin_security_section.thanks_credit_invalid")
			} else if err := s.securityReportService.UpdateThanks(r.Context(), trackingID, securityreports.ThankYouUpdate{Credit: credit, Handle: handle, Visible: visible}); err != nil {
				page.Error = i18n.T(lang, "admin_security_section.thanks_update_failed")
			} else {
				if s.auditService != nil {
					_ = s.auditService.LogAction(r.Context(), account.ID, account.Username, "security.acknowledgment_updated", "security_thanks", 0, "acknowledgment updated", true, nil)
				}
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/security/thanks?saved=1&sort="+page.ThanksSort, http.StatusSeeOther)
				return
			}
		}
		w.WriteHeader(http.StatusBadRequest)
	} else if r.URL.Query().Get("saved") == "1" {
		page.Notice = i18n.T(lang, "admin_security_section.thanks_updated")
	}
	if s.securityReportService != nil {
		entries, err := s.securityReportService.AdminThanks(r.Context(), page.ThanksSort)
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Unable to load acknowledgments.", err)
			return
		}
		page.ThanksEntries = entries
	}
	s.populatePageData(&page.PageData, r)
	page.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render acknowledgments.", err)
	}
}
