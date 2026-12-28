package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/ipblocklist"
)

const maxBlocklistTargetBody = 2 << 20

// BlocklistMiddleware checks client IPs and submitted domain targets after the
// allowlist has marked trusted requests and before application handlers run.
func (s *Server) BlocklistMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s == nil || s.config == nil || s.isAllowlistedRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		clientIP := loginClientAddress(r)
		if s.config.Server.IPBlock.Enabled && s.ipBlocklist != nil {
			if address, err := netip.ParseAddr(clientIP); err == nil {
				if entry := s.ipBlocklist.Lookup().Match(address); entry != nil {
					s.rejectManuallyBlockedIP(w, r, clientIP, entry)
					return
				}
			}
		}
		if !s.config.Server.Blocklists.Enabled || s.blocklistManager == nil {
			next.ServeHTTP(w, r)
			return
		}
		if sources, matchedRange := s.blocklistManager.MatchIPDetails(clientIP); len(sources) > 0 {
			s.rejectBlocklisted(w, r, clientIP, strings.Join(sources, ","), matchedRange)
			return
		}
		targets, err := requestBlocklistTargets(r)
		if err != nil {
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.request_body_invalid")
			return
		}
		for _, target := range targets {
			if source, blocked := s.blocklistManager.MatchDomain(target); blocked {
				s.rejectBlocklisted(w, r, target, source, "")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rejectManuallyBlockedIP(w http.ResponseWriter, r *http.Request, address string, entry *ipblocklist.Entry) {
	s.recordBlocklistEvent(time.Now())
	if s.requestLogger != nil {
		_ = s.requestLogger.writeSecurity(fmt.Sprintf("security.ip_blocked ip=%s reason=manual rule_id=%d path=%s request_id=%s", address, entry.ID, r.URL.Path, requestIDForLog(r)))
	}
	if s.auditService != nil {
		if err := s.auditService.Log(r.Context(), &audit.AuditEvent{
			Timestamp: time.Now().UTC(), Username: "anonymous", Action: "security.ip_blocked",
			Category: "security", Severity: "warn", Resource: "ip_blocklist", ResourceID: entry.ID,
			IPAddress: address, Details: "reason=manual", Success: false,
		}); err != nil {
			log.Printf("WARN: failed to audit a manually blocked IP request: %v", err)
		}
	}
	message := i18n.T(requestPageLanguage(r), "errors.forbidden")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		apiresponse.ErrorWithStatus(w, http.StatusForbidden, "FORBIDDEN", message)
		return
	}
	http.Error(w, message, http.StatusForbidden)
}

func (s *Server) rejectBlocklisted(w http.ResponseWriter, r *http.Request, target, source, matchedRange string) {
	s.recordBlocklistEvent(time.Now())
	if s.config.Server.Blocklists.LogBlocked {
		message := fmt.Sprintf("blocklist.ip_blocked ip=%s path=%s matched_list=%s matched_range=%s request_id=%s", loginClientAddress(r), r.URL.Path, source, matchedRange, requestIDForLog(r))
		if s.requestLogger != nil {
			_ = s.requestLogger.writeSecurity(message)
		} else {
			log.Printf("security.%s", message)
		}
	}
	if s.config.Server.Blocklists.Action == "drop" {
		if hijacker, ok := w.(http.Hijacker); ok {
			connection, _, err := hijacker.Hijack()
			if err == nil {
				_ = connection.Close()
				return
			}
		}
		return
	}
	message := s.config.Server.Blocklists.RejectMessage
	if message == "" {
		message = i18n.T(requestPageLanguage(r), "errors.forbidden")
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		apiresponse.ErrorWithStatus(w, http.StatusForbidden, "FORBIDDEN", message)
		return
	}
	http.Error(w, message, http.StatusForbidden)
}

func (s *Server) recordBlocklistEvent(now time.Time) {
	s.blocklistEventMu.Lock()
	defer s.blocklistEventMu.Unlock()
	cutoff := now.Add(-24 * time.Hour)
	firstRecent := 0
	for firstRecent < len(s.blocklistEvents) && s.blocklistEvents[firstRecent].Before(cutoff) {
		firstRecent++
	}
	if firstRecent > 0 {
		s.blocklistEvents = append([]time.Time(nil), s.blocklistEvents[firstRecent:]...)
	}
	s.blocklistEvents = append(s.blocklistEvents, now)
}

func (s *Server) blockedRequestsLast24Hours(now time.Time) int {
	s.blocklistEventMu.Lock()
	defer s.blocklistEventMu.Unlock()
	cutoff := now.Add(-24 * time.Hour)
	firstRecent := 0
	for firstRecent < len(s.blocklistEvents) && s.blocklistEvents[firstRecent].Before(cutoff) {
		firstRecent++
	}
	if firstRecent > 0 {
		s.blocklistEvents = append([]time.Time(nil), s.blocklistEvents[firstRecent:]...)
	}
	return len(s.blocklistEvents)
}

func requestBlocklistTargets(r *http.Request) ([]string, error) {
	targets := make([]string, 0, 8)
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		targets = append(targets, origin)
	} else if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
		targets = append(targets, referer)
	}
	appendTargetValues(&targets, r.URL.Query())
	if r.Body == nil || r.ContentLength == 0 {
		return targets, nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBlocklistTargetBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBlocklistTargetBody {
		return nil, io.ErrUnexpectedEOF
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	mediaType, parameters, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil && r.Header.Get("Content-Type") != "" {
		return nil, err
	}
	switch mediaType {
	case "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, err
		}
		appendTargetValues(&targets, values)
	case "multipart/form-data":
		reader := multipart.NewReader(bytes.NewReader(body), parameters["boundary"])
		for {
			part, err := reader.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			value, readErr := io.ReadAll(io.LimitReader(part, maxBlocklistTargetBody+1))
			_ = part.Close()
			if readErr != nil {
				return nil, readErr
			}
			if isDomainTargetField(part.FormName()) {
				targets = append(targets, string(value))
			}
		}
	case "application/json", "text/json":
		var payload any
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, err
		}
		appendJSONTargets(&targets, payload, "")
	}
	return targets, nil
}

func appendTargetValues(targets *[]string, values url.Values) {
	for key, entries := range values {
		if !isDomainTargetField(key) {
			continue
		}
		*targets = append(*targets, entries...)
	}
}

func isDomainTargetField(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.Contains(name, "email") || name == "url" || strings.HasSuffix(name, "_url") || strings.HasSuffix(name, "url")
}

func appendJSONTargets(targets *[]string, value any, key string) {
	switch typed := value.(type) {
	case map[string]any:
		for childKey, child := range typed {
			appendJSONTargets(targets, child, childKey)
		}
	case []any:
		for _, child := range typed {
			appendJSONTargets(targets, child, key)
		}
	case string:
		if isDomainTargetField(key) {
			*targets = append(*targets, typed)
		}
	}
}
