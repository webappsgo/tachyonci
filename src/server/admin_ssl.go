package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/ssl"
)

type adminSSLSettings struct {
	Enabled           bool                 `json:"enabled"`
	LetsEncrypt       adminSSLACMESettings `json:"letsencrypt"`
	Domains           []string             `json:"domains"`
	CertificateSource string               `json:"certificate_source"`
	ExpiresAt         *string              `json:"expires_at"`
	LastAttemptAt     *string              `json:"last_attempt_at"`
	LastErrorCode     *string              `json:"last_error_code"`
}

type adminSSLACMESettings struct {
	Enabled     bool   `json:"enabled"`
	Email       string `json:"email"`
	Challenge   string `json:"challenge"`
	DNSProvider string `json:"dns_provider"`
}

type adminSSLRequest struct {
	Enabled     *bool     `json:"enabled"`
	Domains     *[]string `json:"domains"`
	LetsEncrypt *struct {
		Enabled     *bool   `json:"enabled"`
		Email       *string `json:"email"`
		Challenge   *string `json:"challenge"`
		DNSProvider *string `json:"dns_provider"`
	} `json:"letsencrypt"`
}

type dnsCredentialStatus struct {
	Name string `json:"name"`
	Set  bool   `json:"set"`
}

func (s *Server) handleAdminSSLDNSCredentialsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if r.Method == http.MethodGet {
		apiresponse.Success(w, s.dnsCredentialStatus(r.Context()))
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	var request struct {
		Credentials map[string]*string `json:"credentials"`
		Clear       bool               `json:"clear"`
		Password    string             `json:"current_password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid DNS credential request")
		return
	}
	if s.adminService == nil || request.Password == "" {
		apiresponse.ErrorWithStatus(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "current password is required")
		return
	}
	if _, err := s.adminService.VerifyCurrentPassword(r.Context(), account.ID, request.Password); err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusUnauthorized, "REAUTHENTICATION_FAILED", "current password could not be verified")
		return
	}
	provider := s.config.Server.TLSLetsEncrypt.DNSProvider
	credentials := mergeDNSCredentialPatch(s.config.Server.TLSLetsEncrypt.DNSCredentials, request.Credentials, request.Clear)
	if !request.Clear {
		if !request.Clear {
			for name, value := range request.Credentials {
				name = strings.TrimSpace(name)
				if !dnsCredentialNameAllowed(provider, name, s.config.Server.TLSLetsEncrypt.DNSCredentials) {
					apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "a DNS credential name is not used by the configured provider")
					return
				}
				if value == nil {
					delete(credentials, name)
					continue
				}
				if len(*value) > 4096 || strings.ContainsRune(*value, '\x00') {
					apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "DNS credential values must be at most 4096 characters")
					return
				}
				credentials[name] = *value
			}
		}
	}
	settings := s.config.Server.TLSLetsEncrypt
	if settings.DNSProvider == "" {
		apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "a DNS provider must be configured first")
		return
	}
	if err := ssl.ValidateDNSProvider(settings.DNSProvider, credentials); err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "DNS credentials are invalid for the configured provider")
		return
	}
	if err := config.SaveTLSLetsEncryptCredentials(credentials, s.config.EncryptionKey); err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "DNS credentials could not be saved")
		return
	}
	changedNames := changedDNSCredentialNames(s.config.Server.TLSLetsEncrypt.DNSCredentials, credentials)
	if s.db != nil {
		if err := s.db.DeleteAppSecretValue(r.Context(), "dns_validated_at"); err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusInternalServerError, "STATUS_SAVE_FAILED", "credentials saved but validation status could not be cleared")
			return
		}
	}
	s.config.Server.TLSLetsEncrypt.DNSCredentials = credentials
	if s.auditService != nil && len(changedNames) > 0 {
		_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "config.updated", "server_ssl_dns_credentials", 0, "variables="+strings.Join(changedNames, ","), true, nil)
	}
	apiresponse.Success(w, map[string]any{"saved": true, "variables": dnsCredentialVariables(settings.DNSProvider, credentials)})
}

func changedDNSCredentialNames(before, after map[string]string) []string {
	set := make(map[string]struct{}, len(before)+len(after))
	for name, value := range before {
		if next, found := after[name]; !found || next != value {
			set[name] = struct{}{}
		}
	}
	for name, value := range after {
		if previous, found := before[name]; !found || previous != value {
			set[name] = struct{}{}
		}
	}
	result := make([]string, 0, len(set))
	for name := range set {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

func mergeDNSCredentialPatch(existing map[string]string, patch map[string]*string, clear bool) map[string]string {
	result := make(map[string]string, len(existing)+len(patch))
	if clear {
		return result
	}
	for name, value := range existing {
		result[name] = value
	}
	for name, value := range patch {
		if value == nil {
			delete(result, name)
		} else {
			result[name] = *value
		}
	}
	return result
}

func (s *Server) dnsCredentialStatus(ctx context.Context) map[string]any {
	settings := s.config.Server.TLSLetsEncrypt
	validatedAt := any(nil)
	if s.db != nil {
		if value, found, err := s.db.GetAppSecretValue(ctx, "dns_validated_at"); err == nil && found {
			validatedAt = value
		}
	}
	return map[string]any{"provider": settings.DNSProvider, "variables": dnsCredentialVariables(settings.DNSProvider, settings.DNSCredentials), "validated_at": validatedAt}
}

func dnsCredentialVariables(provider string, credentials map[string]string) []dnsCredentialStatus {
	names := dnsCredentialNames(provider, credentials)
	variables := make([]dnsCredentialStatus, 0, len(names))
	for _, name := range names {
		_, set := credentials[name]
		variables = append(variables, dnsCredentialStatus{Name: name, Set: set})
	}
	return variables
}

func dnsCredentialNames(provider string, configured map[string]string) []string {
	known := map[string][]string{
		"cloudflare":   {"CF_DNS_API_TOKEN", "CF_API_EMAIL", "CF_API_KEY"},
		"route53":      {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"},
		"digitalocean": {"DO_AUTH_TOKEN"},
		"godaddy":      {"GODADDY_API_KEY", "GODADDY_API_SECRET"},
		"namecheap":    {"NAMECHEAP_API_USER", "NAMECHEAP_API_KEY"},
		"rfc2136":      {"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"},
		"dnsupdate":    {"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"},
	}
	set := make(map[string]struct{})
	for _, name := range known[strings.ToLower(strings.TrimSpace(provider))] {
		set[name] = struct{}{}
	}
	for name := range configured {
		set[name] = struct{}{}
	}
	result := make([]string, 0, len(set))
	for name := range set {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

func dnsCredentialNameAllowed(provider, name string, configured map[string]string) bool {
	for _, candidate := range dnsCredentialNames(provider, configured) {
		if name == candidate {
			return true
		}
	}
	return !commonDNSProvider(strings.ToLower(strings.TrimSpace(provider))) && regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`).MatchString(name)
}

func commonDNSProvider(provider string) bool {
	switch provider {
	case "cloudflare", "route53", "digitalocean", "godaddy", "namecheap", "rfc2136", "dnsupdate":
		return true
	default:
		return false
	}
}

type adminSSLPageData struct {
	PageData
	Settings        adminSSLSettings
	Providers       []string
	CredentialNames []string
	CommonProvider  bool
	ProviderDocsURL string
	Error           string
	Notice          string
}

func (s *Server) handleAdminSSLPage(w http.ResponseWriter, r *http.Request) {
	lang := requestPageLanguage(r)
	translate := func(key string) string { return i18n.T(lang, "admin.ssl."+key) }
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, translate("error_method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	provider := strings.ToLower(strings.TrimSpace(s.config.Server.TLSLetsEncrypt.DNSProvider))
	page := adminSSLPageData{PageData: PageData{Title: translate("title"), Active: "ssl", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}}, Settings: s.adminSSLSettings(r.Context()), Providers: ssl.DNSProviders(), CredentialNames: dnsCredentialNames(provider, s.config.Server.TLSLetsEncrypt.DNSCredentials), CommonProvider: commonDNSProvider(provider), ProviderDocsURL: "https://go-acme.github.io/lego/dns/providers/" + url.PathEscape(provider)}
	s.populatePageData(&page.PageData, r)
	page.NoIndex = true
	token := s.GetCSRFToken(r)
	s.SetCSRFCookie(w, token, r)
	page.CSRFToken = token
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			page.Error = translate("error_form_read")
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.rejectCSRF(w, r)
			return
		} else if r.FormValue("action") == "save_credentials" {
			if err := s.saveDNSCredentialsForm(r, account); err != nil {
				page.Error = translate("error_dns_credentials_save")
			} else {
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/ssl?saved_credentials=1", http.StatusSeeOther)
				return
			}
		} else if r.URL.Path == "/server/"+s.config.Server.AdminPath+"/ssl/renew" || r.FormValue("action") == "renew" {
			if err := s.renewSSL(r); err != nil {
				page.Error = translate("error_certificate_renewal")
			} else {
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/ssl?renewed=1", http.StatusSeeOther)
				return
			}
		} else if _, err := s.saveSSLForm(r); err != nil {
			page.Error = translate("error_settings_save")
		} else {
			http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/ssl?saved=1", http.StatusSeeOther)
			return
		}
	}
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = translate("notice_settings_saved")
	}
	if r.URL.Query().Get("saved_credentials") == "1" {
		page.Notice = translate("notice_dns_credentials_saved")
	}
	if r.URL.Query().Get("renewed") == "1" {
		page.Notice = translate("notice_certificate_renewed")
	}
	page.Settings = s.adminSSLSettings(r.Context())
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/ssl.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, translate("error_render"), err)
	}
}

func (s *Server) saveDNSCredentialsForm(r *http.Request, account *admin.Account) error {
	if s.adminService == nil {
		return http.ErrNotSupported
	}
	if _, err := s.adminService.VerifyCurrentPassword(r.Context(), account.ID, r.FormValue("current_password")); err != nil {
		return err
	}
	credentials := make(map[string]string, len(s.config.Server.TLSLetsEncrypt.DNSCredentials))
	if r.FormValue("clear") != "on" {
		for name, value := range s.config.Server.TLSLetsEncrypt.DNSCredentials {
			credentials[name] = value
		}
	}
	if r.FormValue("clear") != "on" {
		for _, name := range dnsCredentialNames(s.config.Server.TLSLetsEncrypt.DNSProvider, s.config.Server.TLSLetsEncrypt.DNSCredentials) {
			value := strings.TrimSpace(r.FormValue("credential_" + name))
			if value == "" {
				continue
			}
			if len(value) > 4096 || strings.ContainsRune(value, '\x00') {
				return http.ErrNotSupported
			}
			credentials[name] = value
		}
		for _, line := range strings.Split(r.FormValue("additional_credentials"), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			name, value, found := strings.Cut(line, "=")
			name, value = strings.TrimSpace(name), strings.TrimSpace(value)
			if !found || !dnsCredentialNameAllowed(s.config.Server.TLSLetsEncrypt.DNSProvider, name, credentials) || len(value) > 4096 || strings.ContainsRune(value, '\x00') {
				return http.ErrNotSupported
			}
			credentials[name] = value
		}
	}
	provider := s.config.Server.TLSLetsEncrypt.DNSProvider
	if provider == "" {
		return http.ErrNotSupported
	}
	if err := ssl.ValidateDNSProvider(provider, credentials); err != nil {
		return err
	}
	if err := config.SaveTLSLetsEncryptCredentials(credentials, s.config.EncryptionKey); err != nil {
		return err
	}
	changedNames := changedDNSCredentialNames(s.config.Server.TLSLetsEncrypt.DNSCredentials, credentials)
	if s.db != nil {
		if err := s.db.DeleteAppSecretValue(r.Context(), "dns_validated_at"); err != nil {
			return err
		}
	}
	s.config.Server.TLSLetsEncrypt.DNSCredentials = credentials
	if s.auditService != nil && len(changedNames) > 0 {
		_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "config.updated", "server_ssl_dns_credentials", 0, "variables="+strings.Join(changedNames, ","), true, nil)
	}
	return nil
}

func (s *Server) renewSSL(r *http.Request) error {
	manager := s.config.Server.TLSLetsEncrypt.Manager
	if manager == nil || !s.config.Server.TLSLetsEncrypt.Enabled {
		return http.ErrNotSupported
	}
	active, _, err := ssl.Resolve(paths.ConfigDir(), firstSSLDomain(s.config.Server.Domain), time.Now())
	if err != nil || active.Source != ssl.SourceLetsEncrypt {
		return http.ErrNotSupported
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	certificate, err := manager.Issue(ctx)
	if err != nil {
		s.recordSSLAttempt(r.Context(), false, err)
		return err
	}
	s.recordSSLAttempt(r.Context(), true, nil)
	if s.config.Server.TLSLetsEncrypt.Challenge == ssl.ChallengeDNS01 && s.db != nil {
		if err := s.db.SetAppSecretValue(r.Context(), "dns_validated_at", time.Now().UTC().Format(time.RFC3339)); err != nil {
			return err
		}
	}
	_ = certificate
	return nil
}

func (s *Server) saveSSLForm(r *http.Request) (int, error) {
	settings := s.config.Server.TLSLetsEncrypt
	settings.Enabled = r.FormValue("letsencrypt_enabled") == "on"
	settings.Email = strings.TrimSpace(r.FormValue("email"))
	settings.Challenge = strings.TrimSpace(r.FormValue("challenge"))
	settings.DNSProvider = strings.TrimSpace(r.FormValue("dns_provider"))
	domains := normalizeSSLDomains(strings.Split(r.FormValue("domains"), ","))
	enabled := r.FormValue("enabled") == "on"
	if settings.Enabled {
		if settings.Challenges == nil {
			settings.Challenges = ssl.NewChallengeResponders()
		}
		manager, err := ssl.NewManager(ssl.ACMEConfig{ConfigDir: paths.ConfigDir(), Email: settings.Email, Domains: domains, Challenge: settings.Challenge, DNSProvider: settings.DNSProvider, Credentials: settings.DNSCredentials, HTTP01Provider: settings.Challenges.HTTP01Provider(), TLSALPN01Provider: settings.Challenges.TLSALPN01Provider()})
		if err != nil {
			return http.StatusUnprocessableEntity, err
		}
		settings.Manager = manager
	}
	if err := config.SaveServerSSLSettings(enabled, domains, settings, s.config.EncryptionKey); err != nil {
		return http.StatusInternalServerError, err
	}
	s.config.Server.Domain = strings.Join(domains, ",")
	s.config.Server.TLSEnabled = enabled
	s.config.Server.TLSLetsEncrypt = settings
	return http.StatusOK, nil
}

func (s *Server) handleAdminSSLAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if admin.FromContext(r.Context()) == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/ssl"
	if r.URL.Path == base+"/renew" {
		s.handleAdminSSLRenewAPI(w, r)
		return
	}
	if r.URL.Path != base {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		apiresponse.Success(w, s.adminSSLSettings(r.Context()))
	case http.MethodPatch:
		s.handleAdminSSLSettingsPatch(w, r)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleAdminSSLSettingsPatch(w http.ResponseWriter, r *http.Request) {
	var request adminSSLRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid SSL settings request")
		return
	}
	oldDomain := s.config.Server.Domain
	oldTLS := s.config.Server.TLSEnabled
	letsEncrypt := s.config.Server.TLSLetsEncrypt
	domains := splitSSLDomains(oldDomain)
	enabled := oldTLS
	if request.Enabled != nil {
		enabled = *request.Enabled
	}
	if request.Domains != nil {
		domains = normalizeSSLDomains(*request.Domains)
		if len(domains) == 0 {
			apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "at least one server domain is required")
			return
		}
	}
	if request.LetsEncrypt != nil {
		if request.LetsEncrypt.Enabled != nil {
			letsEncrypt.Enabled = *request.LetsEncrypt.Enabled
		}
		if request.LetsEncrypt.Email != nil {
			letsEncrypt.Email = strings.TrimSpace(*request.LetsEncrypt.Email)
		}
		if request.LetsEncrypt.Challenge != nil {
			letsEncrypt.Challenge = strings.ToLower(strings.TrimSpace(*request.LetsEncrypt.Challenge))
		}
		if request.LetsEncrypt.DNSProvider != nil {
			letsEncrypt.DNSProvider = strings.ToLower(strings.TrimSpace(*request.LetsEncrypt.DNSProvider))
		}
	}
	if letsEncrypt.Enabled {
		if len(domains) == 0 || strings.TrimSpace(letsEncrypt.Email) == "" {
			apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Let's Encrypt requires a server domain and account email")
			return
		}
		if letsEncrypt.Challenges == nil {
			letsEncrypt.Challenges = ssl.NewChallengeResponders()
		}
		manager, err := ssl.NewManager(ssl.ACMEConfig{
			ConfigDir: paths.ConfigDir(), Email: letsEncrypt.Email, Domains: domains,
			Challenge: letsEncrypt.Challenge, DNSProvider: letsEncrypt.DNSProvider, Credentials: letsEncrypt.DNSCredentials,
			HTTP01Provider: letsEncrypt.Challenges.HTTP01Provider(), TLSALPN01Provider: letsEncrypt.Challenges.TLSALPN01Provider(),
		})
		if err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Let's Encrypt settings are invalid")
			return
		}
		letsEncrypt.Manager = manager
	} else {
		letsEncrypt.Manager = nil
	}
	if err := config.SaveServerSSLSettings(enabled, domains, letsEncrypt, s.config.EncryptionKey); err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "SSL settings could not be saved")
		return
	}
	if s.db != nil && (letsEncrypt.DNSProvider != s.config.Server.TLSLetsEncrypt.DNSProvider || !reflect.DeepEqual(letsEncrypt.DNSCredentials, s.config.Server.TLSLetsEncrypt.DNSCredentials)) {
		if err := s.db.DeleteAppSecretValue(r.Context(), "dns_validated_at"); err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "SSL settings were saved but DNS validation status could not be cleared")
			return
		}
	}
	s.config.Server.TLSLetsEncrypt = letsEncrypt
	s.config.Server.Domain = strings.Join(domains, ",")
	s.config.Server.TLSEnabled = enabled
	if enabled != oldTLS {
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]bool{"saved": true, "restart_required": true}})
		return
	}
	apiresponse.Success(w, map[string]bool{"saved": true, "restart_required": false})
}

func (s *Server) handleAdminSSLRenewAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	manager := s.config.Server.TLSLetsEncrypt.Manager
	if manager == nil || !s.config.Server.TLSLetsEncrypt.Enabled {
		apiresponse.ErrorWithStatus(w, http.StatusConflict, "CONFLICT", "Let's Encrypt is not enabled")
		return
	}
	active, _, err := ssl.Resolve(paths.ConfigDir(), firstSSLDomain(s.config.Server.Domain), time.Now())
	if err != nil || active.Source != ssl.SourceLetsEncrypt {
		source := "none"
		if err == nil {
			source = tlsAPISource(active.Source)
		}
		apiresponse.ErrorWithStatus(w, http.StatusConflict, "CONFLICT", "the active certificate is managed by "+source)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	certificate, err := manager.Issue(ctx)
	if err != nil {
		s.recordSSLAttempt(r.Context(), false, err)
		apiresponse.Write(w, http.StatusBadGateway, map[string]any{"ok": false, "error": map[string]string{"code": "RENEWAL_FAILED", "message": sslErrorClass(err)}})
		return
	}
	s.recordSSLAttempt(r.Context(), true, nil)
	if s.config.Server.TLSLetsEncrypt.Challenge == ssl.ChallengeDNS01 && s.db != nil {
		if err := s.db.SetAppSecretValue(r.Context(), "dns_validated_at", time.Now().UTC().Format(time.RFC3339)); err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusInternalServerError, "RENEWAL_STATUS_FAILED", "certificate renewed but status could not be saved")
			return
		}
	}
	apiresponse.Success(w, map[string]any{"renewed": true, "expires_at": certificate.Pair.Leaf.NotAfter.UTC().Format(time.RFC3339)})
}

func (s *Server) recordSSLAttempt(ctx context.Context, succeeded bool, err error) {
	if s.db == nil {
		return
	}
	_ = s.db.SetAppSecretValue(ctx, "ssl_last_attempt_at", time.Now().UTC().Format(time.RFC3339))
	if succeeded {
		_ = s.db.DeleteAppSecretValue(ctx, "ssl_last_error_code")
		return
	}
	_ = s.db.SetAppSecretValue(ctx, "ssl_last_error_code", sslErrorClass(err))
}

func sslErrorClass(err error) string {
	if err == nil {
		return ""
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "timeout") || strings.Contains(message, "deadline"):
		return "timeout"
	case strings.Contains(message, "dns") || strings.Contains(message, "challenge"):
		return "challenge_failed"
	default:
		return "acme_error"
	}
}

func (s *Server) adminSSLSettings(ctx context.Context) adminSSLSettings {
	settings := s.config.Server.TLSLetsEncrypt
	result := adminSSLSettings{
		Enabled:     s.config.Server.TLSEnabled,
		LetsEncrypt: adminSSLACMESettings{Enabled: settings.Enabled, Email: settings.Email, Challenge: settings.Challenge, DNSProvider: settings.DNSProvider},
		Domains:     splitSSLDomains(s.config.Server.Domain), CertificateSource: "none",
	}
	if certificate, _, err := ssl.Resolve(paths.ConfigDir(), firstSSLDomain(s.config.Server.Domain), time.Now()); err == nil {
		result.CertificateSource = tlsAPISource(certificate.Source)
		if certificate.Pair.Leaf != nil {
			expires := certificate.Pair.Leaf.NotAfter.UTC().Format(time.RFC3339)
			result.ExpiresAt = &expires
		}
	} else if configured, err := ssl.LoadConfigured(s.config.Server.TLSCertPath, s.config.Server.TLSKeyPath, firstSSLDomain(s.config.Server.Domain), time.Now()); err == nil {
		result.CertificateSource = "user"
		if configured.Pair.Leaf != nil {
			expires := configured.Pair.Leaf.NotAfter.UTC().Format(time.RFC3339)
			result.ExpiresAt = &expires
		}
	}
	if s.db != nil {
		if value, found, err := s.db.GetAppSecretValue(ctx, "ssl_last_attempt_at"); err == nil && found {
			result.LastAttemptAt = &value
		}
		if value, found, err := s.db.GetAppSecretValue(ctx, "ssl_last_error_code"); err == nil && found {
			result.LastErrorCode = &value
		}
	}
	return result
}

func tlsAPISource(source ssl.Source) string {
	switch source {
	case ssl.SourceSystem:
		return "system"
	case ssl.SourceLetsEncrypt:
		return "app"
	case ssl.SourceLocal:
		return "user"
	default:
		return "none"
	}
}

func splitSSLDomains(value string) []string {
	return normalizeSSLDomains(strings.Split(value, ","))
}

func normalizeSSLDomains(values []string) []string {
	result := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		domain := strings.TrimSpace(value)
		if domain == "" || seen[strings.ToLower(domain)] {
			continue
		}
		seen[strings.ToLower(domain)] = true
		result = append(result, domain)
	}
	return result
}

func firstSSLDomain(value string) string {
	domains := splitSSLDomains(value)
	if len(domains) == 0 {
		return ""
	}
	return domains[0]
}
