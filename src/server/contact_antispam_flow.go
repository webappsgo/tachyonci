package server

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
)

func (s *Server) contactIPExempt(r *http.Request) bool {
	if s.isAllowlistedRequest(r) {
		return true
	}
	host := strings.ToLower(strings.TrimSuffix(s.requestHost(r), "."))
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
}

func (s *Server) contactRateCheck(r *http.Request, submission publicContactSubmission, count bool) string {
	decision := s.contactSpam.check(captchaRemoteIP(r.RemoteAddr), submission.Email, s.config.Server.ContactPage.Antispam, count, s.contactIPExempt(r), time.Now().UTC())
	return decision.Reason
}

func (s *Server) logContactSpam(r *http.Request, reason string, strike bool) {
	ip := captchaRemoteIP(r.RemoteAddr)
	if strike {
		banned, _ := s.contactSpam.strike(ip, s.config.Server.ContactPage.Antispam, s.contactIPExempt(r), time.Now().UTC())
		if banned {
			reason = "banned"
		}
	}
	if s.requestLogger != nil {
		_ = s.requestLogger.writeSecurity(fmt.Sprintf("contact.spam_blocked reason=%s ip=%s", reason, ip))
	}
	if s.metricsCollector != nil {
		s.metricsCollector.RecordContactBlocked(reason)
	}
}

func contactContentReason(reason string) string {
	if reason == "markup" {
		return "markup"
	}
	return "content"
}

func (s *Server) contactRateDecision(r *http.Request, submission publicContactSubmission) contactRateDecision {
	return s.contactSpam.check(captchaRemoteIP(r.RemoteAddr), submission.Email, s.config.Server.ContactPage.Antispam, false, s.contactIPExempt(r), time.Now().UTC())
}

func (s *Server) writeContactRateAPI(w http.ResponseWriter, r *http.Request, submission publicContactSubmission, reason string) {
	decision := s.contactRateDecision(r, submission)
	if decision.Reason == "" {
		decision.Reason = reason
		decision.RetryAfter = 60
	}
	s.logContactSpam(r, decision.Reason, false)
	w.Header().Set("Retry-After", fmt.Sprintf("%d", decision.RetryAfter))
	apiresponse.Write(w, http.StatusTooManyRequests, map[string]any{"error": "RATE_LIMITED", "message": "Too many contact submissions"})
}

func (s *Server) rejectContactRate(w http.ResponseWriter, r *http.Request, submission publicContactSubmission, reason string) {
	decision := s.contactRateDecision(r, submission)
	if decision.Reason == "" {
		decision.Reason = reason
		decision.RetryAfter = 60
	}
	s.logContactSpam(r, decision.Reason, false)
	w.Header().Set("Retry-After", fmt.Sprintf("%d", decision.RetryAfter))
	localizedHTTPError(w, r, http.StatusTooManyRequests, "errors.contact_rate_limited")
}
