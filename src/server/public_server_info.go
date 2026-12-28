package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
)

type publicPageSection struct {
	Title   string   `json:"title"`
	Content []string `json:"content,omitempty"`
	Items   []string `json:"items,omitempty"`
}

type publicTextDocument struct {
	Title   string `json:"title"`
	Content string `json:"content"`
	Format  string `json:"format"`
}

type publicDPOContact struct {
	Name       string  `json:"name"`
	Email      string  `json:"email"`
	PrivacyURL *string `json:"privacy_url"`
}

func (s *Server) handleServerAboutAPI(w http.ResponseWriter, r *http.Request) {
	if !publicInfoGET(w, r) {
		return
	}
	lang := requestPageLanguage(r)
	title := s.config.Server.ApplicationName
	tagline := resolveBrandingText(s.config.Server.Tagline, s.config.Server.TaglineTranslations, lang)
	if tagline == "" {
		tagline = i18n.T(lang, "about.tagline")
	}
	description := resolveBrandingText(s.config.Server.BrandingDescription, s.config.Server.BrandingDescriptionTranslations, lang)
	if description == "" {
		description = i18n.T(lang, "about.description")
	}
	content := strings.Join([]string{
		"# " + title,
		"",
		tagline,
		"",
		description,
		"",
		"## " + i18n.T(lang, "about.features_title"),
		"",
		"- " + i18n.T(lang, "about.feature_projects"),
		"- " + i18n.T(lang, "about.feature_builds"),
		"- " + i18n.T(lang, "about.feature_security"),
		"",
		"## " + i18n.T(lang, "about.version_title"),
		"",
		config.Version(),
		"",
		"## " + i18n.T(lang, "about.links_title"),
		"",
		"- [" + i18n.T(lang, "about.source_link") + "](https://github.com/webappsgo/tachyonci)",
		"- [" + i18n.T(lang, "about.help_link") + "](/server/help)",
		"",
		"## " + i18n.T(lang, "about.attribution_title"),
		"",
		"- [IP Geolocation by DB-IP](https://db-ip.com/)",
	}, "\n")
	if website := config.OfficialSite(); website != "" {
		content += "\n- [" + i18n.T(lang, "about.website_link") + "](" + website + ")"
	}
	format := "markdown"
	if body, sourceFormat, ok := s.operatorSource(r, "about"); ok {
		content = body
		format = sourceFormat
	}
	apiresponse.Success(w, publicTextDocument{
		Title: i18n.TranslateFormat(lang, "about.full_title", map[string]string{"name": title}), Content: content, Format: format,
	})
}

func (s *Server) handleServerPrivacyAPI(w http.ResponseWriter, r *http.Request) {
	if !publicInfoGET(w, r) {
		return
	}
	lang := requestPageLanguage(r)
	zone := s.requestTimeZone(r)
	privacy := s.config.Privacy
	cookies := []string{privacy.CookieEssential.Description}
	if privacy.CookiePreferences.Enabled {
		cookies = append(cookies, privacy.CookiePreferences.Description)
	}
	if privacy.CookieAnalytics.Enabled {
		description := privacy.CookieAnalytics.Description
		if privacy.DataSold {
			description += " " + privacy.CookieAnalytics.DescriptionSuffixSold
		} else {
			description += " " + privacy.CookieAnalytics.DescriptionSuffixNotSold
		}
		cookies = append(cookies, description)
	}
	retention := []string{privacy.RetentionPeriod}
	if privacy.RetentionExportAvailable {
		retention = append(retention, "Data export is available from account settings.")
	}
	if privacy.RetentionDeletionAvailable {
		retention = append(retention, "Account deletion is available from account settings.")
	}
	retention = append(retention, "Contact the instance operator to ask about access, correction, export, deletion, or retention of your data.")
	apiresponse.Success(w, map[string]any{
		"title": "Privacy",
		"summary": []string{
			"TachyonCI processes information needed to manage accounts, projects, infrastructure connections, builds, logs, artifacts, security results, and audit records. The operator of this instance controls its deployment and retention settings.",
			"TachyonCI does not aggregate or bill for the infrastructure costs in your own provider accounts.",
		},
		"information_handled": []string{
			"Account identifiers and authentication data.",
			"Project source locations, pipeline definitions, build output, logs, and artifacts.",
			"Infrastructure connection metadata and credentials supplied by project owners.",
			"Build scan results, security events, and audit evidence.",
			"Operational data required to keep the server and build nodes available.",
		},
		"build_inputs_notice":    "Build inputs and pipeline scripts are untrusted. TachyonCI is designed to isolate builds and protect credentials, but each instance operator is responsible for deployment security and configured retention.",
		"data_sold":              privacy.DataSold,
		"data_stored_on_server":  privacy.DataStoredOnServer,
		"data_sharing":           privacy.DataSharing,
		"third_party_services":   privacy.ThirdPartyServices,
		"cookies":                cookies,
		"retention_and_requests": retention,
		"preferences_url":        "/server/preferences",
		"security_url":           "/server/security",
		"extension":              string(s.operatorHTML(r, "privacy", lang, zone)),
	})
}

func (s *Server) handleServerTermsAPI(w http.ResponseWriter, r *http.Request) {
	if !publicInfoGET(w, r) {
		return
	}
	sections := []publicPageSection{
		{Title: "Acceptance", Content: []string{"Using " + s.config.Server.ApplicationName + " means accepting these terms. Stop using the service if you do not agree."}},
		{Title: "Acceptable use", Content: []string{"Do not use the service unlawfully, abuse other people, or attempt to bypass rate limits or access controls. Security testing must follow the security policy."}},
		{Title: "Content and accounts", Content: []string{"You are responsible for the projects, source code, pipeline definitions, credentials, and other content you submit, and for keeping your account credentials secure."}},
		{Title: "Suspension and termination", Content: []string{"The instance operator may suspend access when needed to protect the service, its users, or comply with law."}},
		{Title: "Liability", Content: []string{"The service is provided as is, without warranty of any kind. To the extent the law allows, the operator is not liable for loss arising from its use."}},
		{Title: "Changes and governing law", Content: []string{"These terms may change. The terms displayed on this page apply from the moment they are published.", "Unless the operator publishes different terms, the laws of the United States apply without regard to conflict-of-law rules."}},
	}
	var content strings.Builder
	content.WriteString("# Terms of Service\n\n")
	for _, section := range sections {
		content.WriteString("## " + section.Title + "\n\n")
		for _, paragraph := range section.Content {
			content.WriteString(paragraph + "\n\n")
		}
	}
	format := "markdown"
	if body, sourceFormat, ok := s.operatorSource(r, "terms"); ok {
		content.Reset()
		content.WriteString(body)
		format = sourceFormat
	}
	apiresponse.Success(w, publicTextDocument{Title: "Terms of Service", Content: strings.TrimSpace(content.String()), Format: format})
}

func (s *Server) handleServerDPOAPI(w http.ResponseWriter, r *http.Request) {
	if !publicInfoGET(w, r) {
		return
	}
	privacyURL, available := s.BuildAbsoluteURL(r, "/server/privacy")
	var resolvedPrivacyURL *string
	if available {
		resolvedPrivacyURL = &privacyURL
	}
	apiresponse.Success(w, publicDPOContact{
		Name: s.config.Server.Contact.DPO.Name, Email: s.publicDPOEmail(), PrivacyURL: resolvedPrivacyURL,
	})
}

func (s *Server) handleServerContactAPI(w http.ResponseWriter, r *http.Request) {
	if !s.contactPageEnabled() {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
		return
	}
	if r.Method == http.MethodPost {
		s.handleServerContactSubmitAPI(w, r)
		return
	}
	if !publicInfoGET(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	captchaDescriptor, err := s.contactCaptchaDescriptor(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
		return
	}
	formToken, err := s.issuePublicFormToken(r, time.Now().UTC())
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "contact form could not be initialized")
		return
	}
	fields := []map[string]any{
		{"name": "name", "type": "text", "required": true, "max_length": 100, "required_when": nil, "max_length_when": nil},
		{"name": "email", "type": "email", "required": true, "max_length": 254, "required_when": nil, "max_length_when": nil},
		{"name": "subject", "type": "text", "required": true, "max_length": 200, "required_when": nil, "max_length_when": nil},
		{"name": "message", "type": "textarea", "required": true, "max_length": 5000, "required_when": nil, "max_length_when": nil},
		{"name": "type", "type": "enum", "required": true, "max_length": nil, "required_when": nil, "max_length_when": nil},
		{"name": "reported_url", "type": "url", "required": false, "max_length": 2048, "required_when": map[string]any{"field": "type", "in": []string{"abuse", "dmca"}}, "max_length_when": nil},
		{"name": "reason", "type": "enum", "required": false, "max_length": nil, "required_when": map[string]any{"field": "type", "equals": "abuse"}, "max_length_when": nil},
		{"name": "copyrighted_work", "type": "textarea", "required": false, "max_length": 2000, "required_when": map[string]any{"field": "type", "equals": "dmca"}, "max_length_when": nil},
		{"name": "good_faith_statement", "type": "checkbox", "required": false, "max_length": nil, "required_when": map[string]any{"field": "type", "equals": "dmca"}, "max_length_when": nil},
		{"name": "accuracy_statement", "type": "checkbox", "required": false, "max_length": nil, "required_when": map[string]any{"field": "type", "equals": "dmca"}, "max_length_when": nil},
		{"name": "signature", "type": "text", "required": false, "max_length": 100, "required_when": map[string]any{"field": "type", "equals": "dmca"}, "max_length_when": nil},
		{"name": "request_kind", "type": "enum", "required": false, "max_length": nil, "required_when": map[string]any{"field": "type", "equals": "privacy"}, "max_length_when": nil},
		{"name": "captcha", "type": "captcha", "required": true, "max_length": nil, "required_when": nil, "max_length_when": nil},
		{"name": "website", "type": "text", "required": false, "max_length": 200, "required_when": nil, "max_length_when": nil},
		{"name": "form_token", "type": "hidden", "required": true, "max_length": 128, "required_when": nil, "max_length_when": nil},
	}
	apiresponse.Success(w, map[string]any{
		"fields":       fields,
		"captcha":      captchaDescriptor,
		"form_token":   formToken,
		"types":        []string{"abuse", "dmca", "privacy"},
		"security_url": s.BuildURL(r, "/server/security"),
		"abuse_email":  s.publicAbuseEmail(),
	})
}

func (s *Server) contactCaptchaDescriptor(r *http.Request) (map[string]any, error) {
	challenge, err := s.captchaService.Issue(r.Context(), time.Now().UTC())
	if err != nil {
		return nil, err
	}
	provider := s.contactCaptchaProvider(r)
	if provider == "simple" {
		return map[string]any{"provider": "simple", "captcha_id": challenge.ID, "question": challenge.Question}, nil
	}
	return map[string]any{"provider": provider, "site_key": s.config.Server.ContactPage.CaptchaSiteKey, "fallback": map[string]string{"provider": "simple", "captcha_id": challenge.ID, "question": challenge.Question}}, nil
}

type publicContactSubmission struct {
	Name               string `json:"name"`
	Email              string `json:"email"`
	Subject            string `json:"subject"`
	Message            string `json:"message"`
	Type               string `json:"type"`
	ReportedURL        string `json:"reported_url"`
	Reason             string `json:"reason"`
	CopyrightedWork    string `json:"copyrighted_work"`
	GoodFaithStatement bool   `json:"good_faith_statement"`
	AccuracyStatement  bool   `json:"accuracy_statement"`
	Signature          string `json:"signature"`
	RequestKind        string `json:"request_kind"`
	CaptchaID          string `json:"captcha_id"`
	CaptchaAnswer      string `json:"captcha_answer"`
	CaptchaResponse    string `json:"captcha_response"`
	Website            string `json:"website"`
	FormToken          string `json:"form_token"`
	Step               string `json:"step"`
	ReviewToken        string `json:"review_token"`
	Confirmed          bool   `json:"confirmed"`
	SecurityID         string `json:"security_id"`
	ResearcherGPG      string `json:"researcher_gpg"`
	Component          string `json:"component"`
	Endpoint           string `json:"endpoint"`
	Severity           string `json:"severity"`
	Summary            string `json:"summary"`
	Reproduction       string `json:"reproduction"`
	Impact             string `json:"impact"`
	SuggestedFix       string `json:"suggested_fix"`
	CVERequested       bool   `json:"cve_requested"`
	DisclosureDays     int    `json:"disclosure_days"`
	CreditPreference   string `json:"credit_preference"`
	CreditHandle       string `json:"credit_handle"`
	DisclosureAgreed   bool   `json:"disclosure_agreed"`
}

var (
	contactLinkPattern   = regexp.MustCompile(`(?i)(?:https?://[^\s<>"']+|www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.[a-z]{2,}(?:/[^\s<>"']*)?)`)
	contactEmailPattern  = regexp.MustCompile(`(?i)[a-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+`)
	contactMarkupPattern = regexp.MustCompile(`(?is)<\s*(?:[a-z!/?])|\[(?:/?(?:url|img|b)(?:\s|=|\]))`)
)

func (s *Server) handleServerContactSubmitAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	defer func() { _ = r.Body.Close() }()
	var submission publicContactSubmission
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&submission); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.contact_submission_invalid")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.contact_submission_invalid")
		return
	}
	if submission.SecurityID != "" {
		window, valid := s.validateSecurityID(submission.SecurityID, time.Now())
		if valid {
			s.handleSecurityContactSubmitAPI(w, r, submission, window)
			return
		}
		s.logInvalidSecurityID(r, submission.SecurityID)
		if submission.Type == "security" || submission.Step != "" && submission.Subject == "" && submission.Message == "" {
			apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "security report authorization is invalid", map[string]any{"field": "security_id"})
			return
		}
	}
	submission = normalizePublicContactSubmission(submission)
	if field := s.validatePublicContactSubmission(submission); field != "" {
		s.logContactSpam(r, "shape", false)
		if field == "content" {
			apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "Your message could not be sent", map[string]any{"field": "message"})
			return
		}
		apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "contact fields are invalid", map[string]any{"field": field})
		return
	}
	switch submission.Step {
	case "", "submit":
		honeypot := submission.Website != ""
		if !honeypot {
			if tokenReason := s.consumePublicFormTokenReason(submission.FormToken, time.Now().UTC()); tokenReason != "" {
				s.logContactSpam(r, tokenReason, tokenReason == "replay")
				fresh, tokenErr := s.issuePublicFormToken(r, time.Now().UTC())
				if tokenErr != nil {
					apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
					return
				}
				apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "Please wait a moment and submit again", map[string]any{"field": "form_token", "form_token": fresh})
				return
			}
			validCaptcha, err := s.verifyContactCaptcha(r, submission.CaptchaID, submission.CaptchaAnswer, submission.CaptchaResponse, "", "")
			if err != nil || !validCaptcha {
				s.logContactSpam(r, "captcha", true)
				fresh, challengeErr := s.contactCaptchaDescriptor(r)
				if challengeErr != nil {
					apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
					return
				}
				formToken, tokenErr := s.issuePublicFormToken(r, time.Now().UTC())
				if tokenErr != nil {
					apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
					return
				}
				apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "contact security check failed", map[string]any{"field": "captcha", "captcha": fresh, "form_token": formToken})
				return
			}
		}
		if reason := s.contactRateCheck(r, submission, false); reason != "" {
			s.writeContactRateAPI(w, r, submission, reason)
			return
		}
		if reason := s.validatePublicContactContent(r, submission); reason != "" {
			s.logContactSpam(r, contactContentReason(reason), true)
			formToken, tokenErr := s.issuePublicFormToken(r, time.Now().UTC())
			if tokenErr != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
				return
			}
			apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "Your message could not be sent", map[string]any{"field": "message", "form_token": formToken})
			return
		}
		reviewToken, err := s.createPublicContactReviewToken(submission, honeypot, time.Now().UTC())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
			return
		}
		formToken, err := s.issuePublicFormToken(r, time.Now().UTC())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
			return
		}
		apiresponse.Success(w, map[string]any{"review": map[string]string{"type": submission.Type, "email": submission.Email, "subject": submission.Subject}, "review_token": reviewToken, "form_token": formToken, "confirm_after_seconds": s.contactReviewMinSeconds()})
		return
	case "edit":
		fresh, err := s.issuePublicFormToken(r, time.Now().UTC())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
			return
		}
		challenge, err := s.contactCaptchaDescriptor(r)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
			return
		}
		apiresponse.Success(w, map[string]any{"form_token": fresh, "captcha": challenge, "fields": submission})
		return
	case "confirm":
		valid, silentlyDropped := s.consumePublicContactReviewToken(submission.ReviewToken, submission, submission.Confirmed, time.Now().UTC())
		if !valid {
			s.logContactSpam(r, "review", false)
			freshReview, err := s.createPublicContactReviewToken(submission, silentlyDropped, time.Now().UTC())
			if err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
				return
			}
			apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "Please read the details and confirm", map[string]any{
				"field": "review_token", "review": map[string]string{"type": submission.Type, "email": submission.Email, "subject": submission.Subject},
				"review_token": freshReview, "confirm_after_seconds": s.contactReviewMinSeconds(),
			})
			return
		}
		if silentlyDropped {
			s.logContactSpam(r, "honeypot", true)
			apiresponse.Success(w, map[string]bool{"accepted": true})
			return
		}
		if reason := s.contactRateCheck(r, submission, true); reason != "" {
			s.writeContactRateAPI(w, r, submission, reason)
			return
		}
		if s.contactSpam.duplicate(submission.Email, submission.Subject, submission.Message, time.Duration(s.config.Server.ContactPage.Antispam.DuplicateWindowHours)*time.Hour, time.Now().UTC()) {
			s.logContactSpam(r, "duplicate", true)
			apiresponse.Success(w, map[string]bool{"accepted": true})
			return
		}
		if err := s.deliverPublicContactSubmission(r.Context(), submission); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "contact delivery is temporarily unavailable")
			return
		}
		apiresponse.Success(w, map[string]bool{"accepted": true})
		return
	default:
		apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "contact fields are invalid", map[string]any{"field": "step"})
		return
	}
}

func (s *Server) validatePublicContactSubmission(submission publicContactSubmission) string {
	if len(submission.Name) < 1 || len(submission.Name) > 100 {
		return "name"
	}
	if len(submission.Email) < 1 || len(submission.Email) > 254 {
		return "email"
	}
	if address, err := mail.ParseAddress(submission.Email); err != nil || address.Address != submission.Email || strings.ContainsAny(submission.Email, ",;<>\r\n") {
		return "email"
	}
	if len(submission.Subject) < 1 || len(submission.Subject) > 200 {
		return "subject"
	}
	if len(submission.Message) < 1 || len(submission.Message) > 5000 {
		return "message"
	}
	fields := map[string]string{
		"name": submission.Name, "email": submission.Email, "subject": submission.Subject, "message": submission.Message,
		"reported_url": submission.ReportedURL, "reason": submission.Reason, "copyrighted_work": submission.CopyrightedWork,
		"signature": submission.Signature, "request_kind": submission.RequestKind,
	}
	for name, value := range fields {
		if !utf8.ValidString(value) || containsContactBidiOrZeroWidth(value) {
			return "shape"
		}
		if (name == "name" || name == "email" || name == "subject") && strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return name
		}
	}
	switch submission.Type {
	case "abuse":
		if submission.ReportedURL == "" || len(submission.ReportedURL) > 2048 || !oneOf(submission.Reason, "illegal_content", "terms_violation", "harassment", "malware_phishing", "other") {
			return "reported_url"
		}
		parsed, err := url.ParseRequestURI(submission.ReportedURL)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			return "reported_url"
		}
	case "dmca":
		if submission.ReportedURL == "" || len(submission.ReportedURL) > 2048 || len(submission.CopyrightedWork) < 1 || len(submission.CopyrightedWork) > 2000 || !submission.GoodFaithStatement || !submission.AccuracyStatement || len(submission.Signature) < 1 || len(submission.Signature) > 100 {
			return "reported_url"
		}
		parsed, err := url.ParseRequestURI(submission.ReportedURL)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			return "reported_url"
		}
	case "privacy":
		if !oneOf(submission.RequestKind, "access", "export", "deletion", "correction", "opt_out", "other") {
			return "request_kind"
		}
	default:
		return "type"
	}
	return ""
}

func (s *Server) handleSecurityContactSubmitAPI(w http.ResponseWriter, r *http.Request, input publicContactSubmission, idWindow int64) {
	form := securityreports.Submission{
		Name: input.Name, Email: input.Email, ResearcherGPG: input.ResearcherGPG,
		Component: input.Component, Endpoint: input.Endpoint, Severity: input.Severity,
		Summary: input.Summary, Reproduction: input.Reproduction, Impact: input.Impact,
		SuggestedFix: input.SuggestedFix, CVERequested: input.CVERequested,
		DisclosureDays: input.DisclosureDays, CreditPreference: input.CreditPreference,
		CreditHandle: input.CreditHandle, DisclosureAgreed: input.DisclosureAgreed,
	}
	if !validSecurityContactText(form) {
		apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "security report fields are invalid", map[string]any{"field": "shape"})
		return
	}
	cleaned, err := securityreports.ValidateSubmission(form)
	if err != nil {
		field := "security_report"
		if strings.Contains(err.Error(), "coordinated disclosure") {
			field = "disclosure_agreed"
		}
		if name, _, found := strings.Cut(err.Error(), " "); found && oneOf(name, "name", "email", "researcher_gpg", "component", "endpoint", "severity", "summary", "reproduction", "impact", "suggested_fix", "disclosure_days", "credit_preference", "credit_handle") {
			field = name
		}
		apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "security report fields are invalid", map[string]any{"field": field})
		return
	}
	input.Email = cleaned.Email
	input.Name = cleaned.Name
	switch input.Step {
	case "", "submit":
		honeypot := input.Website != ""
		if !honeypot {
			if reason := s.consumePublicFormTokenReason(input.FormToken, time.Now().UTC()); reason != "" {
				s.logContactSpam(r, reason, reason == "replay")
				fresh, tokenErr := s.issuePublicFormToken(r, time.Now().UTC())
				if tokenErr != nil {
					apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
					return
				}
				apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "Please wait a moment and submit again", map[string]any{"field": "form_token", "form_token": fresh})
				return
			}
			valid, captchaErr := s.verifyContactCaptcha(r, input.CaptchaID, input.CaptchaAnswer, input.CaptchaResponse, "", "")
			if captchaErr != nil || !valid {
				s.logContactSpam(r, "captcha", true)
				challenge, challengeErr := s.contactCaptchaDescriptor(r)
				fresh, tokenErr := s.issuePublicFormToken(r, time.Now().UTC())
				if challengeErr != nil || tokenErr != nil {
					apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
					return
				}
				apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "contact security check failed", map[string]any{"field": "captcha", "captcha": challenge, "form_token": fresh})
				return
			}
		}
		if reason := s.contactRateCheck(r, publicContactSubmission{Email: input.Email}, false); reason != "" {
			s.writeContactRateAPI(w, r, publicContactSubmission{Email: input.Email}, reason)
			return
		}
		token, tokenErr := s.createSecurityReviewToken(cleaned, idWindow, honeypot, time.Now())
		fresh, formErr := s.issuePublicFormToken(r, time.Now().UTC())
		if tokenErr != nil || formErr != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
			return
		}
		apiresponse.Success(w, map[string]any{"review": map[string]string{"email": cleaned.Email, "component": cleaned.Component, "severity": cleaned.Severity, "summary": cleaned.Summary}, "review_token": token, "form_token": fresh, "confirm_after_seconds": 2})
	case "edit":
		fresh, tokenErr := s.issuePublicFormToken(r, time.Now().UTC())
		challenge, challengeErr := s.contactCaptchaDescriptor(r)
		if tokenErr != nil || challengeErr != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.contact_security_unavailable")
			return
		}
		apiresponse.Success(w, map[string]any{"form_token": fresh, "captcha": challenge, "fields": cleaned})
	case "confirm":
		window, validID := s.validateSecurityID(input.SecurityID, time.Now())
		if !validID || window != idWindow {
			apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "security report authorization is invalid", map[string]any{"field": "security_id"})
			return
		}
		valid, dropped := s.validateSecurityReviewToken(input.ReviewToken, cleaned, idWindow, input.Confirmed, time.Now())
		if !valid || !input.Confirmed {
			s.logContactSpam(r, "review", false)
			apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "Please read the details and confirm", map[string]any{"field": "review_token"})
			return
		}
		if dropped {
			s.logContactSpam(r, "honeypot", true)
			apiresponse.Success(w, map[string]bool{"accepted": true})
			return
		}
		if reason := s.contactRateCheck(r, publicContactSubmission{Email: cleaned.Email}, true); reason != "" {
			s.writeContactRateAPI(w, r, publicContactSubmission{Email: cleaned.Email}, reason)
			return
		}
		trackingID, statusToken, submitErr := s.securityReportService.Submit(r.Context(), idWindow, cleaned, securityreports.RequestMetadata{UserAgent: r.UserAgent(), Language: requestPageLanguage(r), Version: config.Version(), CommitID: config.CommitID(), Timestamp: time.Now().UTC()})
		if submitErr != nil {
			apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "security report could not be stored securely")
			return
		}
		s.sendResearcherAcknowledgment(r, trackingID, statusToken, cleaned.Email, cleaned.ResearcherGPG)
		notified := s.sendSecurityReportNotification(r.Context(), trackingID)
		_ = s.requestLogger.writeSecurity(fmt.Sprintf("security.report_received tracking_id=%s notified=%t severity=%s component=%q", trackingID, notified, cleaned.Severity, cleaned.Component))
		apiresponse.Success(w, map[string]string{"tracking_id": trackingID})
	default:
		apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "security report fields are invalid", map[string]any{"field": "step"})
	}
}

func (s *Server) validatePublicContactContent(r *http.Request, submission publicContactSubmission) string {
	antiSpam := s.config.Server.ContactPage.Antispam
	textValues := []string{submission.Name, submission.Subject, submission.Message, submission.ReportedURL, submission.Reason, submission.CopyrightedWork, submission.Signature, submission.RequestKind}
	if antiSpam.RejectMarkup {
		for _, value := range textValues {
			decoded := html.UnescapeString(value)
			entityDecodedAngle := decoded != value && strings.ContainsAny(decoded, "<>")
			if contactMarkupPattern.MatchString(value) || contactMarkupPattern.MatchString(decoded) || entityDecodedAngle {
				return "markup"
			}
		}
	}
	for _, blocked := range antiSpam.BlockedWords {
		blocked = strings.ToLower(strings.TrimSpace(blocked))
		if blocked == "" {
			continue
		}
		for _, value := range textValues[:3] {
			if strings.Contains(strings.ToLower(value), blocked) {
				return "content"
			}
		}
	}
	if at := strings.LastIndexByte(submission.Email, '@'); at >= 0 {
		domain := strings.ToLower(strings.TrimSuffix(submission.Email[at+1:], "."))
		for _, blocked := range antiSpam.BlockedEmailDomains {
			if domain == strings.ToLower(strings.TrimSpace(strings.TrimPrefix(blocked, "@"))) {
				return "content"
			}
		}
	}
	if s.publicContactLinksValid(r, submission) != "" {
		return "content"
	}
	if submission.Type == "abuse" || submission.Type == "dmca" {
		parsed, err := url.ParseRequestURI(submission.ReportedURL)
		if err != nil || !s.reportedURLMatchesRoute(parsed) {
			return "content"
		}
	}
	return ""
}

func containsContactBidiOrZeroWidth(value string) bool {
	for _, character := range value {
		switch character {
		case '\u200b', '\u200c', '\u200d', '\u2060', '\ufeff',
			'\u202a', '\u202b', '\u202c', '\u202d', '\u202e', '\u2066', '\u2067', '\u2068', '\u2069':
			return true
		}
	}
	return false
}

func (s *Server) publicContactLinksValid(r *http.Request, submission publicContactSubmission) string {
	if submission.Type == "security" {
		return ""
	}
	allHosts := map[string]bool{contactHostname(s.requestHost(r)): true}
	for _, value := range s.resolvedURLSettings().URLDomains {
		allHosts[contactHostname(value)] = true
	}
	maxLinks := s.config.Server.ContactPage.Antispam.MaxLinks
	links := 0
	for _, value := range []string{submission.Name, submission.Email, submission.Subject, submission.Message, submission.ReportedURL, submission.CopyrightedWork, submission.Signature} {
		withoutEmails := contactEmailPattern.ReplaceAllString(value, " ")
		matches := contactLinkPattern.FindAllString(withoutEmails, -1)
		if (value == submission.Name || value == submission.Subject) && len(matches) > 0 {
			return "content"
		}
		for _, match := range matches {
			links++
			if maxLinks > 0 && links > maxLinks {
				return "content"
			}
			link := match
			if strings.HasPrefix(strings.ToLower(link), "www.") || !strings.Contains(link, "://") {
				link = "https://" + link
			}
			parsed, err := url.Parse(link)
			if err != nil || parsed.Host == "" || !allHosts[contactHostname(parsed.Host)] {
				return "content"
			}
		}
	}
	return ""
}

func contactHostname(value string) string {
	host := strings.ToLower(strings.TrimSpace(value))
	if parsed, err := url.Parse("//" + host); err == nil && parsed.Hostname() != "" {
		host = parsed.Hostname()
	} else {
		host, _, _ = net.SplitHostPort(host)
	}
	return strings.TrimSuffix(strings.Trim(host, "[]"), ".")
}

func (s *Server) reportedURLMatchesRoute(parsed *url.URL) bool {
	path := parsed.Path
	if path == "" || path == "/" || path == "/server/contact" || strings.HasPrefix(path, "/api/") {
		return false
	}
	adminPath := "/server/" + strings.Trim(s.config.Server.AdminPath, "/")
	if path == adminPath || strings.HasPrefix(path, adminPath+"/") {
		return false
	}
	if s.router == nil {
		return true
	}
	request := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: path}, Host: parsed.Host}
	router, ok := s.router.(interface {
		Handler(*http.Request) (http.Handler, string)
	})
	if !ok {
		return false
	}
	_, pattern := router.Handler(request)
	return pattern != "" && pattern != "/"
}

func (s *Server) contactReviewMinSeconds() int {
	minimum, _ := s.contactReviewTokenAges()
	return int(minimum / time.Second)
}

func (s *Server) deliverPublicContactSubmission(ctx context.Context, submission publicContactSubmission) error {
	if s.emailMailer == nil || !s.emailMailer.Configured() {
		return fmt.Errorf("contact delivery requires configured SMTP")
	}
	contact := s.config.Server.Contact
	recipient := ""
	if submission.Type == "privacy" {
		recipient = firstConfiguredEmail(contact.DPO.Email, contact.General.Email, contact.Admin.Email)
	} else {
		recipient = firstConfiguredEmail(contact.Abuse.Email, contact.General.Email, contact.Admin.Email)
	}
	if recipient == "" {
		return fmt.Errorf("contact recipient is not configured")
	}
	var body strings.Builder
	fmt.Fprintf(&body, "Type: %s\nName: %s\nEmail: %s\n", submission.Type, submission.Name, submission.Email)
	if submission.ReportedURL != "" {
		fmt.Fprintf(&body, "Reported URL: %s\n", submission.ReportedURL)
	}
	if submission.Reason != "" {
		fmt.Fprintf(&body, "Reason: %s\n", submission.Reason)
	}
	if submission.CopyrightedWork != "" {
		fmt.Fprintf(&body, "Copyrighted work: %s\nGood-faith statement: %t\nAccuracy statement: %t\nSignature: %s\n", submission.CopyrightedWork, submission.GoodFaithStatement, submission.AccuracyStatement, submission.Signature)
	}
	if submission.RequestKind != "" {
		fmt.Fprintf(&body, "Privacy request: %s\n", submission.RequestKind)
	}
	fmt.Fprintf(&body, "\nSubject: %s\n\n%s\n", submission.Subject, submission.Message)
	return s.emailMailer.Send(ctx, EmailMessage{To: recipient, ReplyTo: submission.Email, Subject: fmt.Sprintf("[%s contact] %s", s.config.Server.ApplicationName, submission.Subject), Text: body.String()})
}

func firstConfiguredEmail(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func oneOf(value string, allowed ...string) bool {
	for _, option := range allowed {
		if value == option {
			return true
		}
	}
	return false
}

func publicInfoGET(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet {
		return true
	}
	w.Header().Set("Allow", http.MethodGet)
	apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	return false
}

func (s *Server) issuePublicFormToken(_ *http.Request, now time.Time) (string, error) {
	secret := s.currentInstallationSecret()
	if len(secret) != 32 {
		return "", fmt.Errorf("installation secret is unavailable")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	claims := fmt.Sprintf("contact-form|%d|%s", now.Unix(), hex.EncodeToString(nonce))
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(claims))
	token := fmt.Sprintf("%d.%s.%s", now.Unix(), hex.EncodeToString(nonce), hex.EncodeToString(mac.Sum(nil)))
	if len(token) > 128 {
		return "", fmt.Errorf("contact form token exceeds its published length")
	}
	return token, nil
}

func (s *Server) createPublicContactReviewToken(submission publicContactSubmission, honeypot bool, now time.Time) (string, error) {
	secret := s.currentInstallationSecret()
	if len(secret) != 32 {
		return "", fmt.Errorf("installation secret is unavailable")
	}
	submission = normalizePublicContactSubmission(submission)
	submission.CaptchaID, submission.CaptchaAnswer, submission.CaptchaResponse = "", "", ""
	submission.Website, submission.FormToken, submission.Step, submission.ReviewToken = "", "", "", ""
	submission.Confirmed = false
	encoded, err := json.Marshal(submission)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	flags := ""
	if honeypot {
		flags = "d"
	}
	issuedAt := now.Unix()
	nonceHex, digestHex := hex.EncodeToString(nonce), hex.EncodeToString(digest[:])
	mac := hmac.New(sha256.New, secret)
	_, _ = fmt.Fprintf(mac, "contact-review|%d|%s|%s|%s", issuedAt, nonceHex, flags, digestHex)
	return fmt.Sprintf("%d.%s.%s.%s", issuedAt, nonceHex, flags, hex.EncodeToString(mac.Sum(nil))), nil
}

func (s *Server) consumePublicContactReviewToken(token string, submission publicContactSubmission, confirmed bool, now time.Time) (bool, bool) {
	secret := s.currentInstallationSecret()
	if len(secret) != 32 || len(token) == 0 || len(token) > 300 {
		return false, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 4 {
		return false, false
	}
	issuedAt, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false, false
	}
	nonce, flags, providedMAC := parts[1], parts[2], parts[3]
	if len(nonce) != 32 || len(providedMAC) != 64 || (flags != "" && flags != "d") {
		return false, false
	}
	if _, err := hex.DecodeString(nonce); err != nil {
		return false, false
	}
	providedMACBytes, err := hex.DecodeString(providedMAC)
	if err != nil {
		return false, false
	}
	fields := normalizePublicContactSubmission(submission)
	fields.CaptchaID, fields.CaptchaAnswer, fields.CaptchaResponse = "", "", ""
	fields.Website, fields.FormToken, fields.Step, fields.ReviewToken = "", "", "", ""
	fields.Confirmed = false
	encoded, err := json.Marshal(fields)
	if err != nil {
		return false, false
	}
	digest := sha256.Sum256(encoded)
	digestHex := hex.EncodeToString(digest[:])
	mac := hmac.New(sha256.New, secret)
	_, _ = fmt.Fprintf(mac, "contact-review|%d|%s|%s|%s", issuedAt, nonce, flags, digestHex)
	if !hmac.Equal(providedMACBytes, mac.Sum(nil)) {
		return false, false
	}
	minAge, maxAge := s.contactReviewTokenAges()
	age := now.Sub(time.Unix(issuedAt, 0))
	if age < minAge || maxAge > 0 && age > maxAge {
		return false, false
	}
	expiresAt := time.Unix(issuedAt, 0).Add(maxAge)
	if maxAge <= 0 {
		expiresAt = time.Unix(issuedAt, 0).Add(15 * time.Minute)
	}
	if !s.securityReviewTokens.consume("contact-review:"+nonce, expiresAt, now) {
		return false, false
	}
	if !confirmed {
		return false, flags == "d"
	}
	return true, flags == "d"
}

func (s *Server) contactReviewTokenAges() (time.Duration, time.Duration) {
	minimum, maximum := 2*time.Second, 15*time.Minute
	if s == nil || s.config == nil {
		return minimum, maximum
	}
	antiSpam := s.config.Server.ContactPage.Antispam
	minimum = time.Duration(antiSpam.ReviewMinSeconds) * time.Second
	maximum = time.Duration(antiSpam.ReviewMaxSeconds) * time.Second
	return minimum, maximum
}

func normalizePublicContactSubmission(submission publicContactSubmission) publicContactSubmission {
	submission.Name = strings.TrimSpace(submission.Name)
	submission.Email = strings.ToLower(strings.TrimSpace(submission.Email))
	submission.Subject = strings.TrimSpace(submission.Subject)
	submission.Message = strings.TrimSpace(submission.Message)
	submission.ReportedURL = strings.TrimSpace(submission.ReportedURL)
	submission.Reason = strings.TrimSpace(submission.Reason)
	submission.CopyrightedWork = strings.TrimSpace(submission.CopyrightedWork)
	submission.Signature = strings.TrimSpace(submission.Signature)
	submission.RequestKind = strings.TrimSpace(submission.RequestKind)
	return submission
}

func (s *Server) consumePublicFormToken(_ *http.Request, token string, now time.Time) bool {
	return s.consumePublicFormTokenReason(token, now) == ""
}

func (s *Server) consumePublicFormTokenReason(token string, now time.Time) string {
	secret := s.currentInstallationSecret()
	if len(secret) != 32 || len(token) == 0 || len(token) > 128 {
		return "fill_time"
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "fill_time"
	}
	issuedAt, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return "fill_time"
	}
	nonce, err := hex.DecodeString(parts[1])
	if err != nil || len(nonce) != 16 {
		return "fill_time"
	}
	providedMAC, err := hex.DecodeString(parts[2])
	if err != nil {
		return "fill_time"
	}
	claims := fmt.Sprintf("contact-form|%s|%s", parts[0], parts[1])
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(claims))
	if !hmac.Equal(providedMAC, mac.Sum(nil)) {
		return "fill_time"
	}
	issued := time.Unix(issuedAt, 0)
	minFill, maxAge := s.contactFormTokenAges()
	age := now.Sub(issued)
	if age < minFill || maxAge > 0 && age > maxAge {
		return "fill_time"
	}
	expiresAt := issued.Add(maxAge)
	if maxAge <= 0 {
		expiresAt = issued.Add(12 * time.Hour)
	}
	if !s.securityReviewTokens.consume("contact:"+parts[1], expiresAt, now) {
		return "replay"
	}
	return ""
}

func (s *Server) contactFormTokenAges() (time.Duration, time.Duration) {
	minFill, maxAge := 3*time.Second, 12*time.Hour
	if s == nil || s.config == nil {
		return minFill, maxAge
	}
	antiSpam := s.config.Server.ContactPage.Antispam
	minFill = time.Duration(antiSpam.MinFillSeconds) * time.Second
	maxAge = time.Duration(antiSpam.MaxAgeSeconds) * time.Second
	return minFill, maxAge
}
