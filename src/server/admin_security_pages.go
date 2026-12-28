package server

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/ipblocklist"
	"github.com/webappsgo/tachyonci/src/paths"
)

type adminBlockedIPDetailPageData struct {
	PageData
	Entry       ipblocklist.Entry
	AddressPath string
	Events      []audit.AuditEvent
}

type adminFail2banPageData struct {
	PageData
	Filter fail2banFile
	Jail   fail2banFile
	Error  string
}

func (s *Server) handleAdminBlockedIPDetailPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if account == nil {
		return
	}
	if s.ipBlocklist == nil || s.auditService == nil {
		localizedHTTPError(w, r, http.StatusServiceUnavailable, "admin_security_pages.unavailable")
		return
	}
	address := strings.ReplaceAll(r.PathValue("ip"), "_", "/")
	entry, err := s.ipBlocklist.Get(r.Context(), address)
	if err != nil {
		localizedHTTPError(w, r, http.StatusNotFound, "admin_security_pages.block_not_found")
		return
	}
	entries, err := s.ipBlocklist.List(r.Context())
	if err != nil {
		localizedHTTPError(w, r, http.StatusServiceUnavailable, "admin_security_pages.unavailable")
		return
	}
	blockIDs := make(map[int64]struct{})
	for _, candidate := range entries {
		if candidate.IP == entry.IP && candidate.CIDR == entry.CIDR {
			blockIDs[candidate.ID] = struct{}{}
		}
	}
	events, err := s.auditService.Query(r.Context(), &audit.AuditFilter{Resource: "ip_blocklist", Limit: 10000})
	if err != nil {
		localizedHTTPError(w, r, http.StatusServiceUnavailable, "admin_security_pages.unavailable")
		return
	}
	filtered := make([]audit.AuditEvent, 0, 3)
	for _, event := range events {
		if _, found := blockIDs[event.ResourceID]; !found || (event.Action != "security.ip_blocked" && event.Action != "security.ip_unblocked" && event.Action != "security.ip_block_extended") {
			continue
		}
		event.Details = redactAuditText(event.Details)
		event.Error = redactAuditText(event.Error)
		filtered = append(filtered, event)
	}
	data := adminBlockedIPDetailPageData{
		PageData:    PageData{Title: i18n.T(requestPageLanguage(r), "admin_security_pages.block_title"), Active: "firewall", User: account},
		Entry:       *entry,
		AddressPath: strings.ReplaceAll(entry.IP, "/", "_"),
		Events:      filtered,
	}
	if entry.CIDR != "" {
		data.AddressPath = strings.ReplaceAll(entry.CIDR, "/", "_")
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/blocked_ip_detail.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Blocked IP detail could not be rendered", err)
	}
}

func (s *Server) handleAdminFail2banPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if account == nil {
		return
	}
	data := adminFail2banPageData{
		PageData: PageData{Title: i18n.T(requestPageLanguage(r), "admin_security_pages.fail2ban_title"), Active: "logs", User: account},
	}
	if s.config == nil || s.currentLoggingConfig().Security.Format != "fail2ban" {
		data.Error = i18n.T(requestPageLanguage(r), "admin_security_pages.fail2ban_unavailable")
		w.WriteHeader(http.StatusConflict)
	} else {
		data.Filter, data.Jail = s.adminFail2banFiles()
		if strings.HasSuffix(r.URL.Path, "/download") {
			s.writeAdminFail2banDownload(w, r, data.Filter, data.Jail)
			return
		}
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/fail2ban.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Fail2ban page could not be rendered", err)
	}
}

func (s *Server) adminFail2banFiles() (fail2banFile, fail2banFile) {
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
	return filter, jail
}

func (s *Server) writeAdminFail2banDownload(w http.ResponseWriter, r *http.Request, filter, jail fail2banFile) {
	var selected fail2banFile
	switch r.URL.Query().Get("part") {
	case "filter":
		selected = filter
	case "jail":
		selected = jail
	default:
		localizedHTTPError(w, r, http.StatusBadRequest, "admin_security_pages.fail2ban_part_invalid")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+selected.File+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(selected.Content))
}
