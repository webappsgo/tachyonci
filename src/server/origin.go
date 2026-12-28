package server

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

func (s *Server) ownOriginAllowed(r *http.Request, origin string) bool {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.User != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	normalized := normalizeCORSOrigin(origin)
	if normalized == "" {
		return false
	}
	for _, candidate := range s.ownOriginCandidates(r) {
		if normalized == candidate {
			return true
		}
	}
	return false
}

func (s *Server) ownOriginCandidates(r *http.Request) []string {
	if s == nil || s.config == nil {
		return nil
	}
	settings := s.resolvedURLSettings()
	origins := make([]string, 0, 24)
	addOrigin := func(value string) {
		if normalized := normalizeCORSOrigin(value); normalized != "" {
			origins = append(origins, normalized)
		}
	}
	authorities := make(map[string]struct{})
	addAuthority := func(value string) {
		parsed, err := url.Parse("http://" + strings.TrimSpace(value))
		if err == nil && parsed.User == nil && parsed.Host != "" && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == "" {
			authorities[strings.ToLower(parsed.Host)] = struct{}{}
		}
	}
	if configured := strings.TrimSpace(settings.PublicOrigin); configured != "" {
		addOrigin(configured)
	}
	for _, domain := range settings.URLDomains {
		if host, _, _, valid := parsePublicHost(strings.TrimSpace(domain)); valid {
			addAuthority(host)
		}
	}
	if r != nil && isTrustedPeer(r) {
		for _, value := range []string{r.Header.Get("X-Forwarded-Host"), r.Header.Get("X-Real-Host"), r.Header.Get("X-Original-Host")} {
			candidate := strings.TrimSpace(strings.Split(value, ",")[0])
			if host, _, _, valid := parsePublicHost(candidate); valid && s.hostAllowedForRequestWithSettings(r, host, settings) {
				addAuthority(host)
			}
		}
	}
	if s.torManager != nil {
		if address := strings.TrimSpace(s.torManager.Status().OnionAddress); address != "" {
			addOrigin("http://" + address)
		}
	}
	if s.i2pManager != nil {
		if address := strings.TrimSpace(s.i2pManager.Status().Address); address != "" {
			addOrigin("http://" + address)
		}
	}
	if r != nil {
		for _, learned := range s.learnedOriginListWithSettings(r.Context(), settings.URLDetection) {
			addOrigin(learned)
		}
	}
	if len(settings.URLDomains) == 0 && strings.TrimSpace(settings.PublicOrigin) == "" {
		for _, host := range append([]string{"localhost", "127.0.0.1", "[::1]", systemURLHostname()}, localInterfaceHostnames()...) {
			addAuthority(host)
		}
	}
	for authority := range authorities {
		hostname := authority
		port := ""
		if parsed, err := url.Parse("http://" + authority); err == nil {
			hostname, port = parsed.Hostname(), parsed.Port()
		}
		if port != "" {
			addOrigin("http://" + authority)
			addOrigin("https://" + authority)
			continue
		}
		httpPort := settings.Port
		if httpPort == 0 {
			httpPort = 80
		}
		httpsPort := settings.HTTPSPort
		if httpsPort == 0 {
			httpsPort = 443
		}
		addOrigin("http://" + net.JoinHostPort(hostname, strconv.Itoa(httpPort)))
		addOrigin("https://" + net.JoinHostPort(hostname, strconv.Itoa(httpsPort)))
	}
	return uniqueCORSOrigins(origins)
}

func localInterfaceHostnames() []string {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	hostnames := make([]string, 0, len(interfaces))
	for _, item := range interfaces {
		prefix, err := netip.ParsePrefix(item.String())
		if err != nil {
			continue
		}
		address := prefix.Addr().Unmap()
		if address.Is6() {
			hostnames = append(hostnames, "["+address.String()+"]")
		} else {
			hostnames = append(hostnames, address.String())
		}
	}
	return hostnames
}
