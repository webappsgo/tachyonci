package server

import (
	"context"
	"database/sql"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

type learnedOriginSnapshot struct {
	origins    []string
	observedAt []int64
}

// CORSMiddleware adds CORS headers from the configured origins, public domains,
// and trusted-proxy host observations in the order defined by AI.md PART 16.
func (s *Server) CORSMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		settings := s.resolvedURLSettings()
		corsOrigins, allowWildcard, credentials := s.resolvedCORSOriginsWithSettings(r, settings)
		if len(corsOrigins) == 0 && !allowWildcard {
			next.ServeHTTP(w, r)
			return
		}
		origin := r.Header.Get("Origin")
		w.Header().Add("Vary", "Origin")
		if origin != "" {
			if allowWildcard {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else if containsOrigin(corsOrigins, origin) || s.domainOriginAllowedWithSettings(r, origin, settings) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				if credentials {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
			}
		}

		w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, X-Requested-With, Authorization, X-CSRF-Token, X-XSRF-Token, MCP-Protocol-Version, Mcp-Method, Mcp-Name")
		w.Header().Set("Access-Control-Max-Age", "86400")

		// Handle preflight
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) resolvedCORSOrigins(r *http.Request) ([]string, bool, bool) {
	return s.resolvedCORSOriginsWithSettings(r, s.resolvedURLSettings())
}

func (s *Server) resolvedCORSOriginsWithSettings(r *http.Request, settings config.ServerSettings) ([]string, bool, bool) {
	configured := strings.TrimSpace(settings.CORS)
	if configured == "" {
		return nil, false, false
	}
	if info, ok := overlayRequest(r); ok && info.kind == overlayRequestTor {
		onionHost := s.overlayHostname(r)
		if !strings.HasSuffix(strings.ToLower(onionHost), ".onion") {
			return nil, false, false
		}
		return []string{"http://" + onionHost}, false, true
	}
	var origins []string
	if configured != "*" {
		origins = append(origins, splitCORSOrigins(configured)...)
	}
	domainHosts := make([]string, 0, len(settings.URLDomains))
	for _, domain := range settings.URLDomains {
		if host, hostname, _, valid := parsePublicHost(strings.TrimSpace(domain)); valid {
			origins = append(origins, "https://"+host)
			domainHosts = append(domainHosts, hostname)
		}
	}
	if base, inferred := inferredDomainWildcard(domainHosts); inferred {
		origins = append(origins, "https://*."+base)
	}
	if isTrustedPeer(r) {
		if host := trustedForwardedHost(r); host != "" {
			scheme := s.requestScheme(r)
			origins = append(origins, scheme+"://"+host)
			if err := s.rememberLearnedOrigin(r.Context(), host, scheme); err != nil {
				log.Printf("warning: unable to remember trusted proxy origin: %v", err)
			}
		}
	}
	origins = append(origins, s.learnedOriginListWithSettings(r.Context(), settings.URLDetection)...)
	origins = uniqueCORSOrigins(origins)
	if len(origins) > 0 {
		return origins, false, true
	}
	if configured != "*" {
		return nil, false, false
	}
	return nil, true, false
}

func (s *Server) domainOriginAllowedWithSettings(r *http.Request, origin string, settings config.ServerSettings) bool {
	if s == nil || s.config == nil || len(settings.URLDomains) == 0 {
		return false
	}
	parsed, err := url.Parse(origin)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && s.hostAllowedForRequestWithSettings(r, parsed.Host, settings)
}

func trustedForwardedHost(r *http.Request) string {
	value := strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]
	host, hostname, port, valid := parsePublicHost(strings.TrimSpace(value))
	if !valid || net.ParseIP(hostname) != nil || len(hostname) > 253 {
		return ""
	}
	if port == "443" {
		return hostname
	}
	return host
}

func (s *Server) rememberLearnedOrigin(ctx context.Context, host string, reportedScheme ...string) error {
	if s.db == nil || s.config == nil || !s.resolvedURLSettings().URLDetection.Learning {
		return nil
	}
	scheme := "https"
	if len(reportedScheme) > 0 && (reportedScheme[0] == "http" || reportedScheme[0] == "https") {
		scheme = reportedScheme[0]
	}
	settings := s.resolvedURLSettings().URLDetection
	window := settings.SampleWindow
	if window <= 0 {
		window = 5 * time.Minute
	}
	minimum := settings.MinSamples
	if minimum < 1 {
		minimum = 3
	}
	now := time.Now().UTC().Unix()
	var existing int
	countQuery := bindServerSQL(`SELECT COUNT(*) FROM learned_origins WHERE host = ?`, s.db.GetType())
	if err := s.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(countQuery, host).Scan(&existing)
	}); err != nil {
		return err
	}
	if existing == 0 {
		cutoff := time.Now().UTC().Add(-window)
		s.urlSamplesMu.Lock()
		if s.urlSamples == nil {
			s.urlSamples = make(map[string][]time.Time)
		}
		for sampledHost, samples := range s.urlSamples {
			active := samples[:0]
			for _, sample := range samples {
				if !sample.Before(cutoff) {
					active = append(active, sample)
				}
			}
			if len(active) == 0 {
				delete(s.urlSamples, sampledHost)
			} else {
				s.urlSamples[sampledHost] = active
			}
		}
		if _, found := s.urlSamples[host]; !found && len(s.urlSamples) >= 1000 {
			oldestHost := ""
			var oldest time.Time
			for sampledHost, samples := range s.urlSamples {
				if len(samples) > 0 && (oldestHost == "" || samples[len(samples)-1].Before(oldest)) {
					oldestHost, oldest = sampledHost, samples[len(samples)-1]
				}
			}
			delete(s.urlSamples, oldestHost)
		}
		s.urlSamples[host] = append(s.urlSamples[host], time.Now().UTC())
		count := len(s.urlSamples[host])
		s.urlSamplesMu.Unlock()
		if count < minimum {
			return nil
		}
	}
	query := `INSERT INTO learned_origins (host, scheme, first_seen, observed_at, source) VALUES (?, ?, ?, ?, 'trusted_proxy') ON CONFLICT(host) DO UPDATE SET scheme = excluded.scheme, observed_at = CASE WHEN excluded.observed_at - learned_origins.observed_at >= 60 THEN excluded.observed_at ELSE learned_origins.observed_at END`
	if s.db.GetType() == "mysql" {
		query = `INSERT INTO learned_origins (host, scheme, first_seen, observed_at, source) VALUES (?, ?, ?, ?, 'trusted_proxy') ON DUPLICATE KEY UPDATE scheme = VALUES(scheme), observed_at = IF(VALUES(observed_at) - observed_at >= 60, VALUES(observed_at), observed_at)`
	}
	query = bindServerSQL(query, s.db.GetType())
	err := s.db.WriteForTable(ctx, "learned_origins", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, host, scheme, now, now)
		return err
	})
	if err == nil && existing == 0 && s.resolvedURLSettings().URLDetection.LogChanges {
		log.Printf("INFO: learned public host from trusted proxy: %s", host)
	}
	return err
}

func (s *Server) learnedOriginList(ctx context.Context) []string {
	return s.learnedOriginListWithSettings(ctx, s.resolvedURLSettings().URLDetection)
}

func (s *Server) learnedOriginListWithSettings(ctx context.Context, settings config.URLDetectionSettings) []string {
	if s == nil || s.db == nil || s.config == nil {
		return nil
	}
	if settings.LiveReload {
		snapshot, err := s.queryLearnedOrigins(ctx)
		if err != nil {
			log.Printf("warning: unable to read trusted proxy origins: %v", err)
			return nil
		}
		s.learnedOrigins.Store(snapshot)
		origins, _ := snapshot.withinWindow(settings.SampleWindow)
		return origins
	}
	if snapshot := s.learnedOrigins.Load(); snapshot != nil {
		origins, _ := snapshot.withinWindow(settings.SampleWindow)
		return origins
	}
	s.learnedOriginsMu.Lock()
	defer s.learnedOriginsMu.Unlock()
	if snapshot := s.learnedOrigins.Load(); snapshot != nil {
		origins, _ := snapshot.withinWindow(settings.SampleWindow)
		return origins
	}
	snapshot, err := s.queryLearnedOrigins(ctx)
	if err != nil {
		log.Printf("warning: unable to read trusted proxy origins: %v", err)
		return nil
	}
	s.learnedOrigins.Store(snapshot)
	origins, _ := snapshot.withinWindow(settings.SampleWindow)
	return origins
}

func (s *Server) refreshLearnedOrigins(ctx context.Context) {
	if s == nil || s.db == nil || s.config == nil {
		return
	}
	snapshot, err := s.queryLearnedOrigins(ctx)
	if err != nil {
		log.Printf("warning: unable to refresh trusted proxy origins: %v", err)
		return
	}
	s.learnedOrigins.Store(snapshot)
}

func (s *Server) queryLearnedOrigins(ctx context.Context) (*learnedOriginSnapshot, error) {
	snapshot := &learnedOriginSnapshot{}
	query := bindServerSQL(`SELECT host, scheme, observed_at FROM learned_origins WHERE source = 'trusted_proxy' ORDER BY host`, s.db.GetType())
	err := s.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query)
		if err != nil {
			return err
		}
		defer func() {
			if closeErr := rows.Close(); closeErr != nil {
				log.Printf("close learned origin rows: %v", closeErr)
			}
		}()
		for rows.Next() {
			var host string
			var scheme string
			var observedAt int64
			if err := rows.Scan(&host, &scheme, &observedAt); err != nil {
				log.Printf("scan learned origin: %v", err)
				continue
			}
			if scheme != "http" && scheme != "https" {
				continue
			}
			snapshot.origins = append(snapshot.origins, scheme+"://"+host)
			snapshot.observedAt = append(snapshot.observedAt, observedAt)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return snapshot, nil
}

func (snapshot *learnedOriginSnapshot) withinWindow(window time.Duration) ([]string, string) {
	if snapshot == nil {
		return nil, ""
	}
	if window <= 0 {
		window = 5 * time.Minute
	}
	cutoff := time.Now().UTC().Add(-window).Unix()
	origins := make([]string, 0, len(snapshot.origins))
	var latestObserved int64
	latestScheme := ""
	for index, origin := range snapshot.origins {
		if index >= len(snapshot.observedAt) || snapshot.observedAt[index] < cutoff {
			continue
		}
		origins = append(origins, origin)
		if snapshot.observedAt[index] > latestObserved {
			latestObserved = snapshot.observedAt[index]
			latestScheme = strings.SplitN(origin, "://", 2)[0]
		}
	}
	return origins, latestScheme
}

func splitCORSOrigins(configured string) []string {
	origins := make([]string, 0)
	for _, value := range strings.Split(configured, ",") {
		if origin := normalizeCORSOrigin(strings.TrimSpace(value)); origin != "" {
			origins = append(origins, origin)
		}
	}
	return uniqueCORSOrigins(origins)
}

func normalizeCORSOrigin(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" || parsed.Host == "" {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host, _, port, valid := parsePublicHost(parsed.Host)
	if !valid {
		return ""
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		host = strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	}
	return scheme + "://" + host
}

func containsOrigin(origins []string, origin string) bool {
	origin = normalizeCORSOrigin(origin)
	for _, allowed := range origins {
		if allowed == origin && origin != "" {
			return true
		}
	}
	return false
}

func uniqueCORSOrigins(origins []string) []string {
	unique := make([]string, 0, len(origins))
	seen := make(map[string]struct{}, len(origins))
	for _, origin := range origins {
		origin = normalizeCORSOrigin(origin)
		if _, exists := seen[origin]; origin == "" || exists {
			continue
		}
		seen[origin] = struct{}{}
		unique = append(unique, origin)
	}
	return unique
}
