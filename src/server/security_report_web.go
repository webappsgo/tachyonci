package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/webappsgo/tachyonci/src/captcha"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
)

type ContactPageData struct {
	PageData
	Success            bool
	AcknowledgmentSent bool
	Error              string
	Type               string
	RequestFQDN        string
	AbuseEmail         string
	SecurityMode       bool
	Reviewing          bool
	SecurityID         string
	CaptchaID          string
	CaptchaQuestion    string
	CaptchaProvider    string
	CaptchaSiteKey     string
	FormToken          string
	ReviewToken        string
	Submission         publicContactSubmission
	TrackingID         string
	SecurityForm       securityreports.Submission
}

type securityReviewClaims struct {
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"`
	IDWindow  int64  `json:"id_window"`
	Digest    string `json:"digest"`
	Nonce     string `json:"nonce"`
	Drop      bool   `json:"drop,omitempty"`
}

func (s *Server) handleServerSecurityContact(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Query().Has("security_id") && !s.contactPageEnabled() {
		s.handle404(w, r)
		return true
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		if r.URL.Query().Has("security_id") {
			w.Header().Set("Allow", "GET, POST")
			localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return true
		}
		return false
	}
	var data ContactPageData
	securityID := r.URL.Query().Get("security_id")
	if securityID == "" {
		return false
	}
	idWindow, valid := s.validateSecurityID(securityID, time.Now())
	if !valid {
		s.logInvalidSecurityID(r, securityID)
		return false
	}
	data.SecurityMode = true
	data.SecurityID = securityID
	csrfToken := s.GetCSRFToken(r)
	s.SetCSRFCookie(w, csrfToken, r)
	data.PageData = PageData{Title: i18n.T(requestPageLanguage(r), "contact_security_page.title_security"), CSRFToken: csrfToken}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")

	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
		if err := r.ParseForm(); err != nil {
			s.logContactSpam(r, "shape", false)
			data.Error = i18n.T(data.Lang, "contact_form_page.error_submitted_form")
		} else if !securityContactFormShapeValid(r.PostForm) {
			s.logContactSpam(r, "shape", false)
			data.Error = i18n.T(data.Lang, "contact_form_page.error_submitted_form")
		} else if r.FormValue("security_id") != securityID {
			data.Error = i18n.T(data.Lang, "contact_form_page.error_security_token")
			s.logContactSpam(r, "shape", false)
		} else if !s.validContactOrigin(r) {
			data.Error = i18n.T(data.Lang, "contact_form_page.error_origin")
			s.logContactSpam(r, "origin", true)
		} else {
			data.SecurityForm = securityreports.Submission{
				Name: r.FormValue("name"), Email: r.FormValue("email"), ResearcherGPG: r.FormValue("researcher_gpg"),
				Component: r.FormValue("component"), Endpoint: r.FormValue("endpoint"), Severity: r.FormValue("severity"),
				Summary: r.FormValue("summary"), Reproduction: r.FormValue("reproduction"), Impact: r.FormValue("impact"),
				SuggestedFix: r.FormValue("suggested_fix"), CVERequested: r.FormValue("cve_requested") == "yes",
				DisclosureDays: parseDisclosureDays(r.FormValue("disclosure_days")), CreditPreference: r.FormValue("credit_preference"),
				CreditHandle: r.FormValue("credit_handle"), DisclosureAgreed: r.FormValue("disclosure_agreed") == "yes",
			}
			if !validSecurityContactText(data.SecurityForm) {
				data.Error = i18n.T(data.Lang, "contact_form_page.error_submitted_form")
				s.logContactSpam(r, "shape", false)
			}
			switch {
			case data.Error != "":
				break
			case !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")):
				data.Error = i18n.T(data.Lang, "contact_form_page.error_form_expired")
				s.logContactSpam(r, "shape", false)
			default:
				step := r.FormValue("step")
				if step == "" {
					step = "submit"
				}
				if step == "edit" {
					break
				}
				if step != "submit" && step != "confirm" {
					data.Error = i18n.T(data.Lang, "contact_form_page.error_submitted_form")
					s.logContactSpam(r, "shape", false)
					break
				}
				reviewToken := r.FormValue("review_token")
				honeypot := r.FormValue("website") != ""
				if step == "submit" {
					if !honeypot {
						if tokenReason := s.consumePublicFormTokenReason(r.FormValue("form_token"), time.Now().UTC()); tokenReason != "" {
							s.logContactSpam(r, tokenReason, tokenReason == "replay")
							data.Error = i18n.T(data.Lang, "contact_form_page.error_wait")
						} else {
							validCaptcha, captchaErr := s.verifyContactCaptcha(r, r.FormValue("captcha_id"), r.FormValue("captcha_answer"), r.FormValue("captcha_response"), r.FormValue("g-recaptcha-response"), r.FormValue("h-captcha-response"))
							if captchaErr != nil || !validCaptcha {
								s.logContactSpam(r, "captcha", true)
								data.Error = i18n.T(data.Lang, "contact_form_page.error_captcha")
							}
						}
					}
				}
				if data.Error == "" {
					cleaned, err := securityreports.ValidateSubmission(data.SecurityForm)
					if err != nil {
						data.Error = i18n.T(data.Lang, "contact_form_page.error_submission")
						s.logContactSpam(r, "shape", false)
					} else if step == "submit" {
						if reason := s.contactRateCheck(r, publicContactSubmission{Email: cleaned.Email}, false); reason != "" {
							s.rejectContactRate(w, r, publicContactSubmission{Email: cleaned.Email}, reason)
							return true
						} else {
							data.SecurityForm = cleaned
							data.Reviewing = true
							data.ReviewToken, err = s.createSecurityReviewToken(cleaned, idWindow, honeypot, time.Now())
							if err != nil {
								data.Error = i18n.T(data.Lang, "contact_form_page.error_review")
								data.Reviewing = false
							}
						}
					} else {
						validReview, silentlyDropped := s.validateSecurityReviewToken(reviewToken, cleaned, idWindow, r.FormValue("confirmed") == "true", time.Now())
						if !validReview || r.FormValue("confirmed") != "true" {
							s.logContactSpam(r, "review", false)
							data.Error = i18n.T(data.Lang, "contact_form_page.error_confirmation")
							data.SecurityForm = cleaned
							data.Reviewing = true
							data.ReviewToken, err = s.createSecurityReviewToken(cleaned, idWindow, silentlyDropped, time.Now())
							if err != nil {
								data.Error = i18n.T(data.Lang, "contact_form_page.error_review")
								data.Reviewing = false
							}
						} else if silentlyDropped {
							s.logContactSpam(r, "honeypot", true)
							data.Success = true
						} else if reason := s.contactRateCheck(r, publicContactSubmission{Email: cleaned.Email}, true); reason != "" {
							s.rejectContactRate(w, r, publicContactSubmission{Email: cleaned.Email}, reason)
							return true
						} else {
							trackingID, statusToken, submitErr := s.securityReportService.Submit(r.Context(), idWindow, cleaned, securityreports.RequestMetadata{
								UserAgent: r.UserAgent(), Language: requestPageLanguage(r), Version: config.Version(), CommitID: config.CommitID(), Timestamp: time.Now().UTC(),
							})
							if submitErr != nil {
								data.Error = i18n.T(data.Lang, "contact_form_page.error_secure_storage")
							} else {
								data.Success = true
								data.TrackingID = trackingID
								data.AcknowledgmentSent = s.sendResearcherAcknowledgment(r, trackingID, statusToken, cleaned.Email, cleaned.ResearcherGPG)
								notified := s.sendSecurityReportNotification(r.Context(), trackingID)
								_ = s.requestLogger.writeSecurity(fmt.Sprintf("security.report_received tracking_id=%s notified=%t severity=%s component=%q", trackingID, notified, cleaned.Severity, cleaned.Component))
							}
						}
					}
				}
			}
		}
	}
	if !data.Success {
		var err error
		data.FormToken, err = s.issuePublicFormToken(r, time.Now().UTC())
		if err != nil {
			s.handleError(w, r, http.StatusServiceUnavailable, "Security checks are temporarily unavailable.", err)
			return true
		}
	}
	if !data.Success && !data.Reviewing {
		challenge, err := s.captchaService.Issue(r.Context(), time.Now().UTC())
		if err != nil {
			s.handleError(w, r, http.StatusServiceUnavailable, "Security checks are temporarily unavailable.", err)
			return true
		}
		data.CaptchaID, data.CaptchaQuestion = challenge.ID, challenge.Question
		data.CaptchaProvider, data.CaptchaSiteKey = s.contactCaptchaProvider(r), s.config.Server.ContactPage.CaptchaSiteKey
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/contact.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
	return true
}

func securityContactFormShapeValid(values map[string][]string) bool {
	allowed := map[string]bool{
		"csrf_token": true, "form_token": true, "security_id": true, "step": true, "review_token": true,
		"confirmed": true, "name": true, "email": true, "researcher_gpg": true, "component": true,
		"endpoint": true, "severity": true, "summary": true, "reproduction": true, "impact": true,
		"suggested_fix": true, "cve_requested": true, "disclosure_days": true, "credit_preference": true,
		"credit_handle": true, "disclosure_agreed": true, "website": true, "captcha_id": true,
		"captcha_answer": true, "captcha_response": true, "g-recaptcha-response": true, "h-captcha-response": true,
	}
	for key, entries := range values {
		if !allowed[key] || len(entries) != 1 {
			return false
		}
	}
	return true
}

func validSecurityContactText(submission securityreports.Submission) bool {
	values := []string{submission.Name, submission.Email, submission.ResearcherGPG, submission.Component, submission.Endpoint, submission.Severity, submission.Summary, submission.Reproduction, submission.Impact, submission.SuggestedFix, submission.CreditPreference, submission.CreditHandle}
	for _, value := range values {
		if !utf8.ValidString(value) || containsContactBidiOrZeroWidth(value) {
			return false
		}
	}
	for _, value := range []string{submission.Name, submission.Email, submission.Summary} {
		if strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

func (s *Server) contactCaptchaProvider(r *http.Request) string {
	provider := s.config.Server.ContactPage.Captcha
	host := strings.ToLower(strings.TrimSpace(r.Host))
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	if strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") {
		return "simple"
	}
	if (provider == "recaptcha" || provider == "hcaptcha") && (s.config.Server.ContactPage.CaptchaSiteKey == "" || s.config.Server.ContactPage.CaptchaSecretKey == "") {
		return "simple"
	}
	if provider != "recaptcha" && provider != "hcaptcha" {
		return "simple"
	}
	return provider
}

func (s *Server) verifyContactCaptcha(r *http.Request, id, answer, generic, recaptcha, hcaptcha string) (bool, error) {
	provider := s.contactCaptchaProvider(r)
	if provider == "simple" {
		return s.captchaService.Verify(r.Context(), id, answer, time.Now().UTC())
	}
	token := generic
	if token == "" {
		token = recaptcha
	}
	if token == "" {
		token = hcaptcha
	}
	if token != "" {
		return captcha.VerifyProvider(r.Context(), provider, s.config.Server.ContactPage.CaptchaSecretKey, token, captchaRemoteIP(r.RemoteAddr))
	}
	return s.captchaService.Verify(r.Context(), id, answer, time.Now().UTC())
}

func captchaRemoteIP(remote string) string {
	return remoteIP(remote)
}

func (s *Server) createSecurityReviewToken(submission securityreports.Submission, idWindow int64, honeypot bool, now time.Time) (string, error) {
	secret := s.currentInstallationSecret()
	if len(secret) != 32 {
		return "", fmt.Errorf("installation secret is unavailable")
	}
	encoded, err := json.Marshal(submission)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	claims, err := json.Marshal(securityReviewClaims{
		IssuedAt: now.Unix(), ExpiresAt: now.Add(15 * time.Minute).Unix(), IDWindow: idWindow,
		Digest: hex.EncodeToString(digest[:]), Nonce: hex.EncodeToString(nonce), Drop: honeypot,
	})
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(claims)
	return base64.RawURLEncoding.EncodeToString(claims) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (s *Server) validateSecurityReviewToken(token string, submission securityreports.Submission, idWindow int64, confirmed bool, now time.Time) (bool, bool) {
	secret := s.currentInstallationSecret()
	if len(secret) != 32 {
		return false, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return false, false
	}
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false, false
	}
	providedMAC, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false, false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(claimsJSON)
	if subtle.ConstantTimeCompare(providedMAC, mac.Sum(nil)) != 1 {
		return false, false
	}
	var claims securityReviewClaims
	if err := json.Unmarshal(claimsJSON, &claims); err != nil || claims.ExpiresAt < now.Unix() || claims.IDWindow != idWindow {
		return false, false
	}
	issuedAt := time.Unix(claims.IssuedAt, 0)
	if claims.IssuedAt <= 0 || now.Sub(issuedAt) < 2*time.Second || now.Sub(issuedAt) > 15*time.Minute || claims.Nonce == "" {
		return false, false
	}
	encoded, err := json.Marshal(submission)
	if err != nil {
		return false, false
	}
	digest := sha256.Sum256(encoded)
	if subtle.ConstantTimeCompare([]byte(claims.Digest), []byte(hex.EncodeToString(digest[:]))) != 1 {
		return false, false
	}
	if !s.securityReviewTokens.consume("security-review:"+claims.Nonce, time.Unix(claims.ExpiresAt, 0), now) {
		return false, false
	}
	if !confirmed {
		return false, claims.Drop
	}
	return true, claims.Drop
}

func (s *Server) logInvalidSecurityID(r *http.Request, value string) {
	digest := sha256.Sum256([]byte(value))
	remoteIP := remoteIP(r.RemoteAddr)
	message := fmt.Sprintf("security.security_id_invalid ip=%s user_agent=%q supplied_sha256=%s", remoteIP, r.UserAgent(), hex.EncodeToString(digest[:])[:8])
	_ = s.requestLogger.writeSecurity(message)
}

func parseDisclosureDays(value string) int {
	days, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0
	}
	return days
}
