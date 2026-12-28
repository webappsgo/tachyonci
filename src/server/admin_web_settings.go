package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/config"
)

func parseRobotsRules(value string) []string {
	var rules []string
	for _, rule := range strings.Split(value, "\n") {
		if rule = strings.TrimSpace(rule); rule != "" {
			rules = append(rules, rule)
		}
	}
	return rules
}

func currentWebAdminSettings(s *Server) config.WebAdminSettings {
	return config.WebAdminSettings{
		CORS: s.config.Server.CORS, HonorSecGPC: s.config.Server.HonorSecGPC, HonorDNT: s.config.Server.HonorDNT,
		ReportsSampleRate: s.config.Server.CSP.ReportsSampleRate, ReportsRatePerMinute: s.config.Server.Reports.RateLimitPerMinute,
		ReportsIPBurst: s.config.Server.Reports.RateLimitPerIPBurst, HealthzRootEnabled: s.config.Server.HealthzRootEnabled,
	}
}

type webAdminSettingsResponse struct {
	config.WebAdminSettings
	Healthz struct {
		Root struct {
			Enabled bool `json:"enabled"`
		} `json:"root"`
	} `json:"healthz"`
	WellKnown []map[string]string `json:"well_known"`
}

func (s *Server) webAdminSettingsResponse() webAdminSettingsResponse {
	response := webAdminSettingsResponse{WebAdminSettings: currentWebAdminSettings(s), WellKnown: s.wellKnownMetadata()}
	response.Healthz.Root.Enabled = s.config.Server.HealthzRootEnabled
	return response
}

func (s *Server) handleAdminWellKnownPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	data := AdminSectionPageData{
		PageData:         PageData{Title: "Well-known Endpoints", Active: "web", User: account},
		Description:      "Review implemented well-known resources, their source, current status, and rendered previews.",
		WellKnownSection: true,
	}
	metadata := s.wellKnownMetadata()
	for _, entry := range metadata {
		pageEntry := AdminWellKnownEntry{Path: entry["path"], Source: entry["source"], Status: entry["status"]}
		switch pageEntry.Path {
		case "/.well-known/security.txt":
			pageEntry.Preview = s.securityTxtDocument(r)
		case "/.well-known/llms.txt":
			recorder := httptest.NewRecorder()
			s.handleLLMsTxt(recorder, r)
			pageEntry.Preview = recorder.Body.String()
		case "/.well-known/pgp-key.asc":
			if s.securityKeyManager != nil {
				if key, err := s.securityKeyManager.PublicKey(); err == nil {
					pageEntry.Preview = string(key)
				}
			}
		case "/.well-known/change-password":
			pageEntry.Preview = "Authenticated: /users/security/password\nUnauthenticated: /server/auth/password/forgot"
		}
		data.WellKnownEntries = append(data.WellKnownEntries, pageEntry)
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Well-known endpoints page could not be rendered", err)
	}
}

func (s *Server) applyWebAdminSettings(settings config.WebAdminSettings) {
	s.config.Server.CORS = settings.CORS
	s.config.Server.HonorSecGPC = settings.HonorSecGPC
	s.config.Server.HonorDNT = settings.HonorDNT
	s.config.Server.CSP.ReportsSampleRate = settings.ReportsSampleRate
	s.config.Server.Reports.RateLimitPerMinute = settings.ReportsRatePerMinute
	s.config.Server.Reports.RateLimitPerIPBurst = settings.ReportsIPBurst
	s.config.Server.HealthzRootEnabled = settings.HealthzRootEnabled
}

func (s *Server) handleAdminWebSettingsPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	data := AdminSectionPageData{
		PageData:        PageData{Title: "Web Settings", Active: "web", User: account},
		Description:     "Configure cross-origin access, privacy signals, and public report rate limits.",
		WebSettingsPage: true, WebSettings: currentWebAdminSettings(s),
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = "The submitted form could not be read."
		} else if s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = "The form expired. Reload the page and try again."
		} else {
			settings := config.WebAdminSettings{CORS: strings.TrimSpace(r.FormValue("cors")), HonorSecGPC: formCheckboxEnabled(r, "honor_sec_gpc"), HonorDNT: formCheckboxEnabled(r, "honor_dnt"), HealthzRootEnabled: formCheckboxEnabled(r, "healthz_root_enabled")}
			sampleRate, sampleErr := strconv.ParseFloat(r.FormValue("reports_sample_rate"), 64)
			rate, rateErr := strconv.Atoi(r.FormValue("rate_limit_per_minute"))
			burst, burstErr := strconv.Atoi(r.FormValue("rate_limit_per_ip_burst"))
			settings.ReportsSampleRate, settings.ReportsRatePerMinute, settings.ReportsIPBurst = sampleRate, rate, burst
			var settingErr error
			if sampleErr != nil || rateErr != nil || burstErr != nil {
				settingErr = fmt.Errorf("web report limits and sample rate must be numeric")
			} else {
				settingErr = config.SetWebAdminSettings(settings)
			}
			if settingErr != nil {
				data.Error = settingErr.Error()
			} else {
				s.applyWebAdminSettings(settings)
				if s.auditService != nil {
					_ = s.auditService.LogAction(r.Context(), account.ID, account.Username, "admin.web_settings_updated", "server.web", 0, "web settings updated", true, nil)
				}
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/web?saved=1", http.StatusSeeOther)
				return
			}
			data.WebSettings = settings
		}
		w.WriteHeader(http.StatusBadRequest)
	} else if r.URL.Query().Get("saved") == "1" {
		data.Notice = "Web settings saved."
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func formCheckboxEnabled(r *http.Request, name string) bool {
	for _, value := range r.Form[name] {
		if value == "1" || value == "on" || strings.EqualFold(value, "true") {
			return true
		}
	}
	return false
}

func (s *Server) handleAdminWebSettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if r.Method == http.MethodPatch {
		var request struct {
			CORS                 *string  `json:"cors"`
			HonorSecGPC          *bool    `json:"honor_sec_gpc"`
			HonorDNT             *bool    `json:"honor_dnt"`
			ReportsSampleRate    *float64 `json:"reports_sample_rate"`
			ReportsRatePerMinute *int     `json:"rate_limit_per_minute"`
			ReportsIPBurst       *int     `json:"rate_limit_per_ip_burst"`
			Healthz              *struct {
				Root *struct {
					Enabled *bool `json:"enabled"`
				} `json:"root"`
			} `json:"healthz"`
		}
		if !decodeLifecycleJSON(w, r, &request) {
			return
		}
		settings := currentWebAdminSettings(s)
		if request.CORS != nil {
			settings.CORS = strings.TrimSpace(*request.CORS)
		}
		if request.HonorSecGPC != nil {
			settings.HonorSecGPC = *request.HonorSecGPC
		}
		if request.HonorDNT != nil {
			settings.HonorDNT = *request.HonorDNT
		}
		if request.ReportsSampleRate != nil {
			settings.ReportsSampleRate = *request.ReportsSampleRate
		}
		if request.ReportsRatePerMinute != nil {
			settings.ReportsRatePerMinute = *request.ReportsRatePerMinute
		}
		if request.ReportsIPBurst != nil {
			settings.ReportsIPBurst = *request.ReportsIPBurst
		}
		if request.Healthz != nil && request.Healthz.Root != nil && request.Healthz.Root.Enabled != nil {
			settings.HealthzRootEnabled = *request.Healthz.Root.Enabled
		}
		if err := config.SetWebAdminSettings(settings); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
			return
		}
		s.applyWebAdminSettings(settings)
		if s.auditService != nil {
			_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "admin.web_settings_updated", "server.web", 0, "web settings updated", true, nil)
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	apiresponse.Success(w, s.webAdminSettingsResponse())
}

func normalizeRobotsRules(rules []string) ([]string, error) {
	normalized := make([]string, 0, len(rules))
	for index, rule := range rules {
		rule = strings.TrimSpace(rule)
		if rule == "" {
			continue
		}
		if !strings.HasPrefix(rule, "/") || strings.ContainsAny(rule, "\r\n\t ") {
			return nil, fmt.Errorf("robots path %d must be absolute and contain no whitespace", index+1)
		}
		normalized = append(normalized, rule)
	}
	return normalized, nil
}

func robotsRulesText(rules []string) string {
	return strings.Join(rules, "\n")
}

func (s *Server) handleAdminRobotsPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	allow, deny := s.robotsRules()
	settings := config.WebRobotsConfig{Allow: allow, Deny: deny}
	data := AdminSectionPageData{
		PageData:      PageData{Title: "Robots Settings", Active: "web", User: account},
		Description:   "Configure crawler access paths and preview the generated robots.txt file.",
		RobotsSection: true, RobotsAllow: robotsRulesText(settings.Allow), RobotsDeny: robotsRulesText(settings.Deny),
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = "The submitted form could not be read."
		} else if s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = "The form expired. Reload the page and try again."
		} else {
			settings.Allow = parseRobotsRules(r.FormValue("allow"))
			settings.Deny = parseRobotsRules(r.FormValue("deny"))
			if err := config.SetRobotsConfig(settings); err != nil {
				data.Error = err.Error()
			} else {
				s.config.Server.Robots = settings
				if s.auditService != nil {
					_ = s.auditService.LogAction(r.Context(), account.ID, account.Username, "admin.web_robots_updated", "server.web.robots", 0, fmt.Sprintf("allow=%d deny=%d", len(settings.Allow), len(settings.Deny)), true, nil)
				}
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/web/robots?saved=1", http.StatusSeeOther)
				return
			}
		}
		data.RobotsAllow = r.FormValue("allow")
		data.RobotsDeny = r.FormValue("deny")
		w.WriteHeader(http.StatusBadRequest)
	} else if r.URL.Query().Get("saved") == "1" {
		data.Notice = "Robots settings saved."
	}
	data.RobotsPreview = robotsDocumentForRequest(s, r, s.BuildURL(r, "/sitemap.xml"), parseRobotsRules(data.RobotsAllow), parseRobotsRules(data.RobotsDeny))
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func securityExpiryDate(value string) string {
	if expiry, err := time.Parse(time.RFC3339, strings.TrimSpace(value)); err == nil {
		return expiry.UTC().Format("2006-01-02")
	}
	if expiry, err := time.Parse("2006-01-02", strings.TrimSpace(value)); err == nil {
		return expiry.Format("2006-01-02")
	}
	return ""
}

func (s *Server) securityContactProjection(r *http.Request) []string {
	contacts := make([]string, 0, 3)
	if reportURL := strings.TrimSpace(s.config.Server.Security.ReportURL); reportURL != "" {
		contacts = append(contacts, reportURL)
	}
	if formURL := s.securityReportURL(r); formURL != "" {
		contacts = append(contacts, formURL)
	}
	if email := s.securityContactEmail(r); email != "" {
		contacts = append(contacts, "mailto:"+email)
	}
	return contacts
}

func (s *Server) handleAdminSecurityTxtPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	data := AdminSectionPageData{
		PageData:           PageData{Title: "Security.txt Settings", Active: "web", User: account},
		Description:        "Manage the public vulnerability contact and expiry date published in security.txt.",
		SecurityTxtSection: true, SecurityTxtEmail: s.securityContactEmail(r),
		SecurityTxtKeyservers: strings.Join(s.config.Server.Security.Keyservers, "\n"),
		SecurityTxtExpires:    securityExpiryDate(s.config.Server.Security.Expires),
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = "The submitted form could not be read."
		} else if s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = "The form expired. Reload the page and try again."
		} else {
			email := strings.TrimSpace(r.FormValue("email"))
			expires := strings.TrimSpace(r.FormValue("expires"))
			keyservers, keyserverErr := config.ValidateAndNormalizeKeyserverHosts(append([]string{}, parseRobotsRules(r.FormValue("keyservers"))...))
			if keyserverErr != nil {
				data.Error = keyserverErr.Error()
			} else if err := config.SetSecurityTxtSettingsWithKeyservers(s.config.Server.Security.ReportURL, email, expires, keyservers); err != nil {
				data.Error = err.Error()
			} else {
				s.config.Server.Contact.Security.Email = email
				s.config.Server.Security.Keyservers = keyservers
				expiry, _ := time.Parse("2006-01-02", expires)
				s.config.Server.Security.Expires = expiry.UTC().Format(time.RFC3339)
				if s.auditService != nil {
					_ = s.auditService.LogAction(r.Context(), account.ID, account.Username, "admin.web_security_txt_updated", "server.web.security", 0, "security contact and expiry updated", true, nil)
				}
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/web/security?saved=1", http.StatusSeeOther)
				return
			}
		}
		data.SecurityTxtEmail = r.FormValue("email")
		data.SecurityTxtKeyservers = r.FormValue("keyservers")
		data.SecurityTxtExpires = r.FormValue("expires")
		w.WriteHeader(http.StatusBadRequest)
	} else if r.URL.Query().Get("saved") == "1" {
		data.Notice = "Security.txt settings saved."
	}
	data.SecurityTxtPreview = s.securityTxtDocument(r)
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) handleAdminRobotsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/web/robots"
	previewOnly := r.URL.Path == base+"/preview"
	if r.Method == http.MethodPatch {
		var request struct {
			Allow []string `json:"allow"`
			Deny  []string `json:"deny"`
		}
		if !decodeLifecycleJSON(w, r, &request) {
			return
		}
		allow, err := normalizeRobotsRules(request.Allow)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
			return
		}
		deny, err := normalizeRobotsRules(request.Deny)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
			return
		}
		settings := config.WebRobotsConfig{Allow: allow, Deny: deny}
		if err := config.SetRobotsConfig(settings); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
			return
		}
		s.config.Server.Robots = settings
		if s.auditService != nil {
			_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "admin.web_robots_updated", "server.web.robots", 0, fmt.Sprintf("allow=%d deny=%d", len(settings.Allow), len(settings.Deny)), true, nil)
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	allow, deny := s.robotsRules()
	preview := robotsDocumentForRequest(s, r, s.BuildURL(r, "/sitemap.xml"), allow, deny)
	if previewOnly {
		apiresponse.Success(w, map[string]string{"preview": preview})
		return
	}
	apiresponse.Success(w, map[string]any{
		"allow":   allow,
		"deny":    deny,
		"preview": preview,
	})
}

func (s *Server) handleAdminSecurityTxtAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/web/security"
	previewOnly := r.URL.Path == base+"/preview"
	if r.Method == http.MethodPatch {
		var request struct {
			Contact    *[]string `json:"contact"`
			Expires    *string   `json:"expires"`
			Keyservers *[]string `json:"keyservers"`
		}
		if !decodeLifecycleJSON(w, r, &request) {
			return
		}
		if request.Contact == nil && request.Expires == nil && request.Keyservers == nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "contact, expires, or keyservers must be provided")
			return
		}
		reportURL := s.config.Server.Security.ReportURL
		email := s.securityContactEmail(r)
		if request.Contact != nil {
			seenReport, seenForm, seenEmail := false, false, false
			for _, contact := range *request.Contact {
				contact = strings.TrimSpace(contact)
				switch {
				case strings.HasPrefix(contact, "mailto:"):
					if seenEmail {
						apiresponse.ErrorForStatus(w, http.StatusBadRequest, "duplicate mailto contact")
						return
					}
					seenEmail = true
					email = strings.TrimPrefix(contact, "mailto:")
				case strings.Contains(contact, "/server/contact?security_id="):
					if seenForm || contact != s.securityReportURL(r) {
						apiresponse.ErrorForStatus(w, http.StatusBadRequest, "the generated report form contact is read-only")
						return
					}
					seenForm = true
				default:
					if seenReport || contact == "" {
						apiresponse.ErrorForStatus(w, http.StatusBadRequest, "unknown or duplicate security contact")
						return
					}
					seenReport = true
					reportURL = contact
				}
			}
		}
		expires := s.config.Server.Security.Expires
		if request.Expires != nil {
			expires = strings.TrimSpace(*request.Expires)
		}
		keyservers := append([]string(nil), s.config.Server.Security.Keyservers...)
		if request.Keyservers != nil {
			var keyserverErr error
			keyservers, keyserverErr = config.ValidateAndNormalizeKeyserverHosts(*request.Keyservers)
			if keyserverErr != nil {
				apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, keyserverErr.Error())
				return
			}
		}
		var updateErr error
		if request.Keyservers != nil {
			updateErr = config.SetSecurityTxtSettingsWithKeyservers(reportURL, email, expires, keyservers)
		} else {
			updateErr = config.SetSecurityTxtSettings(reportURL, email, expires)
		}
		if updateErr != nil {
			apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, updateErr.Error())
			return
		}
		s.config.Server.Security.ReportURL = reportURL
		if request.Keyservers != nil {
			s.config.Server.Security.Keyservers = keyservers
		}
		s.config.Server.Contact.Security.Email = email
		parsedExpiry, parseErr := time.Parse(time.RFC3339, expires)
		if parseErr != nil {
			parsedExpiry, _ = time.Parse("2006-01-02", expires)
		}
		s.config.Server.Security.Expires = parsedExpiry.UTC().Format(time.RFC3339)
		if s.auditService != nil {
			_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "admin.web_security_txt_updated", "server.web.security", 0, "security contact and expiry updated", true, nil)
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	preview := s.securityTxtDocument(r)
	if previewOnly {
		apiresponse.Success(w, map[string]string{"preview": preview})
		return
	}
	apiresponse.Success(w, map[string]any{
		"contact":    s.securityContactProjection(r),
		"expires":    s.config.Server.Security.Expires,
		"keyservers": s.config.Server.Security.Keyservers,
		"preview":    preview,
	})
}

func (s *Server) handleAdminWellKnownAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if admin.FromContext(r.Context()) == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if name := r.PathValue("name"); name != "" {
		var recorder *httptest.ResponseRecorder
		switch name {
		case "security.txt":
			recorder = httptest.NewRecorder()
			s.handleSecurityTxt(recorder, r)
		case "llms.txt":
			recorder = httptest.NewRecorder()
			s.handleLLMsTxt(recorder, r)
		case "pgp-key.asc":
			recorder = httptest.NewRecorder()
			s.handlePGPPublicKey(recorder, r)
		case "change-password":
			if !s.config.Server.UsersEnabled {
				apiresponse.ErrorForStatus(w, http.StatusNotFound, "well-known entry not found")
				return
			}
			apiresponse.Success(w, map[string]string{
				"name":    name,
				"preview": "Authenticated: /users/security/password; unauthenticated: /server/auth/password/forgot",
			})
			return
		default:
			apiresponse.ErrorForStatus(w, http.StatusNotFound, "well-known entry not found")
			return
		}
		if recorder.Code >= http.StatusBadRequest {
			apiresponse.ErrorForStatus(w, recorder.Code, "well-known entry is unavailable")
			return
		}
		apiresponse.Success(w, map[string]string{"name": name, "preview": recorder.Body.String()})
		return
	}
	entries := s.wellKnownMetadata()
	apiresponse.Success(w, map[string]any{"entries": entries, "contact": s.securityContactProjection(r), "expires": s.config.Server.Security.Expires})
}

func (s *Server) wellKnownMetadata() []map[string]string {
	securitySource := "config"
	llmsSource := "config_and_routes"
	if _, ok := readWellKnownOverride("security.txt"); ok {
		securitySource = "operator_file"
	}
	if _, ok := readWellKnownOverride("llms.txt"); ok {
		llmsSource = "operator_file"
	}
	entries := []map[string]string{
		{"path": "/.well-known/security.txt", "source": securitySource, "status": "available"},
		{"path": "/.well-known/llms.txt", "source": llmsSource, "status": "available"},
	}
	if s.securityKeyManager != nil {
		if _, err := s.securityKeyManager.PublicKey(); err == nil {
			entries = append(entries, map[string]string{"path": "/.well-known/pgp-key.asc", "source": "stored_public_key", "status": "available"})
		}
	}
	if s.config.Server.TLSLetsEncrypt.Enabled && strings.EqualFold(s.config.Server.TLSLetsEncrypt.Challenge, "http-01") {
		entries = append(entries, map[string]string{"path": "/.well-known/acme-challenge/{token}", "source": "dynamic", "status": "available"})
	}
	if s.config.Server.UsersEnabled {
		entries = append(entries, map[string]string{"path": "/.well-known/change-password", "source": "dynamic", "status": "available"})
	}
	return entries
}

func robotsDocumentWithSitemapURL(sitemapURL string, allow, deny []string) string {
	var body strings.Builder
	body.WriteString("User-agent: *\n")
	for _, rule := range cleanRobotsRules(allow) {
		fmt.Fprintf(&body, "Allow: %s\n", rule)
	}
	for _, rule := range cleanRobotsRules(deny) {
		fmt.Fprintf(&body, "Disallow: %s\n", rule)
	}
	if sitemapURL != "" {
		fmt.Fprintf(&body, "Sitemap: %s\n", sitemapURL)
	}
	return body.String()
}
