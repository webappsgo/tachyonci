package server

import (
	"net/http"
	"strings"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
)

type securityContact struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type publicSecurityOverview struct {
	Contacts  []securityContact `json:"contacts"`
	Expires   string            `json:"expires"`
	PGP       publicPGPKey      `json:"pgp"`
	PolicyURL string            `json:"policy_url"`
	ThanksURL string            `json:"thanks_url"`
	ReportURL string            `json:"report_url"`
}

type publicPGPKey struct {
	Available   bool    `json:"available"`
	URL         *string `json:"url"`
	Fingerprint *string `json:"fingerprint"`
}

func (s *Server) handleSecurityOverviewAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	contacts := make([]securityContact, 0, 3)
	if reportURL := s.config.Server.Security.ReportURL; reportURL != "" {
		contacts = append(contacts, securityContact{Type: "github", Value: reportURL})
	}
	if reportURL := s.securityReportURL(r); reportURL != "" {
		contacts = append(contacts, securityContact{Type: "contact_form", Value: reportURL})
	}
	if email := s.securityContactEmail(r); email != "" {
		contacts = append(contacts, securityContact{Type: "email", Value: "mailto:" + email})
	}
	response := publicSecurityOverview{
		Contacts: contacts, Expires: s.config.Server.Security.Expires,
		PGP:       publicPGPKey{Available: false},
		PolicyURL: s.BuildURL(r, "/server/security/policy"),
		ThanksURL: s.BuildURL(r, "/server/security/thanks"),
		ReportURL: s.BuildURL(r, "/server/contact"),
	}
	apiresponse.Success(w, response)
}

func (s *Server) handleSecurityPolicyAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	apiresponse.Success(w, map[string]string{"policy": s.securityPolicyMarkdown(r)})
}

func (s *Server) handleSecurityThanks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	entries, err := s.securityReportService.Thanks(r.Context())
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "security_thanks_page.load_error"), err)
		return
	}
	data := struct {
		PageData
		Entries []securityreports.ThankYou
	}{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "security_thanks_page.title"), Active: "security"}, Entries: entries}
	s.populatePageData(&data.PageData, r)
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/security_thanks.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "security_thanks_page.render_error"), err)
	}
}

func (s *Server) handleSecurityThanksAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	entries, err := s.securityReportService.Thanks(r.Context())
	if err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusInternalServerError, "SERVER_ERROR", "Acknowledgments are unavailable.")
		return
	}
	apiresponse.Success(w, map[string]any{"entries": entries})
}

func defaultSecurityPolicyMarkdown(appName, fqdn string) string {
	return "{app_name}\n\n" +
		"## Scope\n\nThe application served at {fqdn} (and the other hosts in DOMAIN, the Tor address and the I2P address when published), including its API\n\n" +
		"## Out of scope\n\nDenial of service and volumetric testing, social engineering of operators or users, physical attacks, findings in third-party services or dependencies without an exploitable path here, automated scanner output without a demonstrated impact, and missing best-practice headers on non-sensitive pages\n\n" +
		"## Coordinated disclosure\n\nPlease report privately through /server/security and allow 90 days from the report to publish; the window ends early once a fix is released, and may be extended by agreement\n\n" +
		"## Safe harbor\n\nGood-faith research that follows this policy, avoids privacy violations and service disruption, accesses only what is needed to show the issue and stops when it has done so is authorized, and no legal action will be taken for it\n\n" +
		"## Reporting\n\nA link to /server/security"
}

func (s *Server) securityPolicyMarkdown(r *http.Request) string {
	policy := strings.TrimSpace(s.config.Server.SecurityPolicy)
	if policy == "" {
		policy = defaultSecurityPolicyMarkdown(s.config.Server.ApplicationName, s.requestHost(r))
	}
	appName := strings.TrimSpace(s.config.Server.ApplicationName)
	fqdn := s.requestHost(r)
	if fqdn == "" {
		fqdn = strings.TrimSpace(s.config.Server.Domain)
	}
	if appName == "" {
		appName = "Application"
	}
	return strings.NewReplacer("{app_name}", appName, "{fqdn}", fqdn).Replace(policy)
}
