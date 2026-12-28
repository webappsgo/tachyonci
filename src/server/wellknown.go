package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	htmltemplate "html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/common/publicip"
	"github.com/webappsgo/tachyonci/src/common/urlresolve"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
	"golang.org/x/net/publicsuffix"
)

const securityIDWindow = 48 * time.Hour

func (s *Server) securityIDForWindow(window int64) string {
	secret := s.currentInstallationSecret()
	if len(secret) != 32 {
		return ""
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(strconv.FormatInt(window, 10)))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

func (s *Server) securityIDAt(now time.Time) string {
	return s.securityIDForWindow(now.Unix() / int64(securityIDWindow.Seconds()))
}

func (s *Server) validateSecurityID(value string, now time.Time) (int64, bool) {
	if len(value) != 16 {
		return 0, false
	}
	current, previous := s.installationSecretRing(now)
	if len(current) != 32 {
		return 0, false
	}
	window := now.Unix() / int64(securityIDWindow.Seconds())
	keys := [][]byte{current}
	if len(previous) == 32 {
		keys = append(keys, previous)
	}
	for _, key := range keys {
		for _, candidateWindow := range []int64{window, window - 1} {
			mac := hmac.New(sha256.New, key)
			_, _ = mac.Write([]byte(strconv.FormatInt(candidateWindow, 10)))
			expected := hex.EncodeToString(mac.Sum(nil))[:16]
			if subtle.ConstantTimeCompare([]byte(value), []byte(expected)) == 1 {
				return candidateWindow, true
			}
		}
	}
	return 0, false
}

// requestScheme reports the scheme the client actually used. Reverse-proxy
// forwarding headers are deliberately ignored: honoring them requires a
// trusted_proxies allowlist, and trusting them without one lets any client
// rewrite the URLs published in security.txt.
func (s *Server) requestScheme(r *http.Request) string {
	if r == nil {
		return "http"
	}
	if s.overlayHostname(r) != "" {
		return "http"
	}
	if isTrustedPeer(r) {
		for _, value := range []string{r.Header.Get("X-Forwarded-Proto"), forwardedSSLProto(r.Header.Get("X-Forwarded-Ssl")), r.Header.Get("X-Url-Scheme")} {
			switch strings.ToLower(strings.TrimSpace(value)) {
			case "https":
				return "https"
			case "http":
				return "http"
			}
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func (s *Server) requestCookieSecure(r *http.Request) bool {
	if info, ok := overlayRequest(r); ok {
		return info.kind == overlayRequestTor
	}
	if hostname := strings.ToLower(s.overlayHostname(r)); hostname != "" {
		return strings.HasSuffix(hostname, ".onion")
	}
	return r != nil && (r.TLS != nil || s != nil && s.config != nil && s.resolvedURLSettings().TLSEnabled)
}

// requestHost returns the host the client addressed, falling back to the
// configured domain when the request carries no Host header.
func (s *Server) requestHost(r *http.Request) string {
	return s.requestHostWithSettings(r, s.resolvedURLSettings())
}

func (s *Server) requestHostWithSettings(r *http.Request, settings config.ServerSettings) string {
	if hostname := s.overlayHostname(r); hostname != "" {
		return hostname
	}
	var domains []string
	if s != nil && s.config != nil {
		domains = settings.URLDomains
	}
	if isTrustedPeer(r) {
		for _, value := range []string{r.Header.Get("X-Forwarded-Host"), r.Header.Get("X-Real-Host"), r.Header.Get("X-Original-Host")} {
			if host, _, _, valid := parsePublicHost(strings.TrimSpace(strings.Split(value, ",")[0])); valid && s.hostAllowedForRequestWithSettings(r, host, settings) {
				return s.forwardedHostPortWithSettings(host, r, settings)
			}
		}
	}
	if host, _, _, valid := parsePublicHost(r.Host); valid && s.hostAllowedForRequestWithSettings(r, host, settings) {
		return s.forwardedHostPortWithSettings(host, r, settings)
	}
	for _, domain := range domains {
		if host, _, _, valid := parsePublicHost(strings.TrimSpace(domain)); valid {
			return s.forwardedHostPortWithSettings(host, r, settings)
		}
	}
	development := s != nil && s.config != nil && strings.EqualFold(settings.Mode, "development")
	if host, _ := urlresolve.ResolveHostname(strings.Join(domains, ","), systemURLHostname(), os.Getenv("HOSTNAME"), development, interfacePublicURLAddresses()); host != "" {
		return s.forwardedHostPortWithSettings(host, r, settings)
	}
	return ""
}

func systemURLHostname() string {
	hostname, _ := os.Hostname()
	return hostname
}

func fallbackURLHostname(domains []string, systemHostname, hostnameEnv string, addresses []netip.Addr) string {
	for _, domain := range domains {
		if _, hostname, _, valid := parsePublicHost(strings.TrimSpace(domain)); valid {
			return hostname
		}
	}
	for _, candidate := range []string{systemHostname, hostnameEnv} {
		if _, hostname, _, valid := parsePublicHost(strings.TrimSpace(candidate)); valid {
			return hostname
		}
	}
	for _, ipv4 := range []bool{false, true} {
		candidates := make([]netip.Addr, 0, len(addresses))
		for _, address := range addresses {
			if address.IsValid() && address.Is4() == ipv4 && address.IsGlobalUnicast() && !address.IsPrivate() && !address.IsLoopback() && !address.IsLinkLocalUnicast() && !address.IsLinkLocalMulticast() && !address.IsMulticast() && !address.IsUnspecified() {
				candidates = append(candidates, address.Unmap())
			}
		}
		sort.Slice(candidates, func(i, j int) bool { return candidates[i].Less(candidates[j]) })
		if len(candidates) > 0 {
			return candidates[0].String()
		}
	}
	return ""
}

func interfacePublicURLAddresses() []netip.Addr {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	addresses := make([]netip.Addr, 0, len(interfaces))
	for _, item := range interfaces {
		prefix, err := netip.ParsePrefix(item.String())
		if err == nil {
			addresses = append(addresses, prefix.Addr().Unmap())
		}
	}
	addresses = append(addresses, publicip.Current()...)
	return addresses
}

func (s *Server) overlayHostname(r *http.Request) string {
	if s == nil || r == nil {
		return ""
	}
	if info, ok := overlayRequest(r); ok {
		if info.hostname != "" {
			return info.hostname
		}
		switch info.kind {
		case overlayRequestTor:
			if s.torManager != nil {
				return s.torManager.Status().OnionAddress
			}
		case overlayRequestI2P:
			if s.i2pManager != nil {
				return s.i2pManager.Status().Address
			}
		}
		return ""
	}
	hosts := make([]string, 0, 4)
	if isTrustedPeer(r) {
		for _, forwarded := range []string{r.Header.Get("X-Forwarded-Host"), r.Header.Get("X-Real-Host"), r.Header.Get("X-Original-Host")} {
			hosts = append(hosts, strings.TrimSpace(strings.Split(forwarded, ",")[0]))
		}
	}
	hosts = append(hosts, r.Host)
	for _, candidate := range hosts {
		_, host, _, valid := parsePublicHost(candidate)
		if !valid {
			continue
		}
		if s.torManager != nil {
			if onion := s.torManager.Status().OnionAddress; onion != "" && strings.EqualFold(host, onion) {
				return onion
			}
		}
		if s.i2pManager != nil {
			if address := s.i2pManager.Status().Address; address != "" && strings.EqualFold(host, address) {
				return address
			}
		}
	}
	return ""
}

func (s *Server) hostAllowed(host string) bool {
	return s.hostAllowedWithSettings(host, s.resolvedURLSettings())
}

func (s *Server) hostAllowedWithSettings(host string, settings config.ServerSettings) bool {
	if s == nil || s.config == nil || len(settings.URLDomains) == 0 {
		return true
	}
	_, hostname, _, valid := parsePublicHost(host)
	if !valid {
		return false
	}
	domains := settings.URLDomains
	validDomains := make([]string, 0, len(domains))
	for _, configured := range domains {
		_, allowed, _, ok := parsePublicHost(strings.TrimSpace(configured))
		if !ok {
			continue
		}
		validDomains = append(validDomains, allowed)
		if strings.EqualFold(hostname, allowed) {
			return true
		}
	}
	if len(validDomains) == 0 {
		return false
	}
	if base, inferred := inferredDomainWildcard(validDomains); inferred && strings.HasSuffix(strings.ToLower(hostname), "."+base) {
		return true
	}
	return false
}

func (s *Server) hostAllowedForRequest(r *http.Request, host string) bool {
	return s.hostAllowedForRequestWithSettings(r, host, s.resolvedURLSettings())
}

func (s *Server) hostAllowedForRequestWithSettings(r *http.Request, host string, settings config.ServerSettings) bool {
	if s.hostAllowedWithSettings(host, settings) || s == nil || s.config == nil || len(settings.URLDomains) == 0 {
		return s.hostAllowedWithSettings(host, settings)
	}
	_, hostname, _, valid := parsePublicHost(host)
	if !valid {
		return false
	}
	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
	}
	learnedHosts := make([]string, 0)
	for _, origin := range s.learnedOriginListWithSettings(ctx, settings.URLDetection) {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Host == "" {
			continue
		}
		_, learnedHost, _, ok := parsePublicHost(parsed.Host)
		if !ok {
			continue
		}
		if strings.EqualFold(hostname, learnedHost) {
			return true
		}
		learnedHosts = append(learnedHosts, learnedHost)
	}
	explicitHosts := make([]string, 0, len(settings.URLDomains))
	for _, configured := range settings.URLDomains {
		if _, configuredHost, _, ok := parsePublicHost(configured); ok {
			explicitHosts = append(explicitHosts, configuredHost)
		}
	}
	base, inferred := inferredDomainWildcard(append(explicitHosts, learnedHosts...))
	return inferred && strings.HasSuffix(strings.ToLower(hostname), "."+base)
}

func inferredDomainWildcard(domains []string) (string, bool) {
	if len(domains) < 2 {
		return "", false
	}
	base, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(domains[0]))
	if err != nil {
		return "", false
	}
	hasStrictSubdomain := false
	for _, domain := range domains {
		currentBase, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(domain))
		if err != nil || currentBase != base {
			return "", false
		}
		if strings.EqualFold(domain, base) {
			continue
		}
		if strings.HasSuffix(strings.ToLower(domain), "."+base) {
			hasStrictSubdomain = true
		} else {
			return "", false
		}
	}
	return base, hasStrictSubdomain
}

func (s *Server) forwardedHostPortWithSettings(host string, r *http.Request, settings config.ServerSettings) string {
	_, hostname, port, _ := parsePublicHost(host)
	hasExplicitPort := port != ""
	if isTrustedPeer(r) {
		forwardedPort := strings.TrimSpace(r.Header.Get("X-Forwarded-Port"))
		if forwardedPort == "" {
			forwardedPort = strings.TrimSpace(r.Header.Get("X-Real-Port"))
		}
		if forwardedPort != "" {
			if portNumber, err := strconv.Atoi(forwardedPort); err == nil && portNumber > 0 && portNumber <= 65535 {
				port = strconv.Itoa(portNumber)
				hasExplicitPort = true
			}
		}
	}
	if !hasExplicitPort && s != nil && s.config != nil {
		if s.requestScheme(r) == "https" && settings.HTTPSPort > 0 {
			port = strconv.Itoa(settings.HTTPSPort)
		} else if settings.Port > 0 {
			port = strconv.Itoa(settings.Port)
		}
	}
	if port == "" || port == "80" || port == "443" {
		if strings.Contains(hostname, ":") {
			return "[" + hostname + "]"
		}
		return hostname
	}
	return net.JoinHostPort(hostname, port)
}

func forwardedSSLProto(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "on":
		return "https"
	case "off":
		return "http"
	}
	return ""
}

// BuildURL resolves an absolute URL for the current request, or a safe relative
// path when no public host can be resolved.
func (s *Server) BuildURL(r *http.Request, path string) string {
	settings := s.resolvedURLSettings()
	return s.buildURLWithSettings(r, path, settings)
}

func (s *Server) buildURLWithSettings(r *http.Request, path string, settings config.ServerSettings) string {
	prefix := baseURLFromRequest(r, settings.BaseURL)
	path = prefixedPath(prefix, path)
	if s == nil || s.config == nil || r == nil {
		return path
	}
	host := s.requestHostWithSettings(r, settings)
	if host == "" {
		return path
	}
	return s.requestScheme(r) + "://" + host + path
}

// BuildAbsoluteURL resolves a URL for a consumer that requires an absolute URL.
func (s *Server) BuildAbsoluteURL(r *http.Request, path string) (string, bool) {
	settings := s.resolvedURLSettings()
	if s == nil || s.config == nil || r == nil || s.requestHostWithSettings(r, settings) == "" {
		return "", false
	}
	return s.buildURLWithSettings(r, path, settings), true
}

// BuildStartupURL builds a URL from configured settings without request data.
func (s *Server) BuildStartupURL(path string) (string, bool) {
	if s == nil || s.config == nil {
		return "", false
	}
	settings := s.resolvedURLSettings()
	if origin := strings.TrimSpace(settings.PublicOrigin); origin != "" {
		if err := config.ValidatePublicOrigin(origin); err == nil {
			resolved := strings.TrimRight(origin, "/") + prefixedPath(baseURLFromRequest(nil, settings.BaseURL), path)
			return resolved, true
		}
	}
	domains := strings.Join(settings.URLDomains, ",")
	if domains == "" {
		domains = os.Getenv("DOMAIN")
	}
	development := strings.EqualFold(settings.Mode, "development") || strings.EqualFold(settings.Mode, "debug")
	host, _ := urlresolve.ResolveHostname(domains, systemURLHostname(), os.Getenv("HOSTNAME"), development, interfacePublicURLAddresses())
	if host == "" {
		return "", false
	}
	scheme := "http"
	listenerPort := settings.Port
	if settings.TLSEnabled || settings.HTTPSPort > 0 || settings.Port == 443 {
		scheme = "https"
		if settings.HTTPSPort > 0 {
			listenerPort = settings.HTTPSPort
		}
	} else if proxyScheme := s.latestLearnedOriginSchemeWithSettings(settings.URLDetection); proxyScheme != "" {
		scheme = proxyScheme
	}
	resolved := urlresolve.AbsoluteURL(scheme, host, listenerPort, prefixedPath(baseURLFromRequest(nil, settings.BaseURL), path))
	if resolved == "" {
		return "", false
	}
	return resolved, true
}

func (s *Server) latestLearnedOriginSchemeWithSettings(settings config.URLDetectionSettings) string {
	if s == nil || s.db == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = s.learnedOriginListWithSettings(ctx, settings)
	snapshot := s.learnedOrigins.Load()
	_, scheme := snapshot.withinWindow(settings.SampleWindow)
	return scheme
}

// securityContactEmail returns only the public security role address.
func (s *Server) securityContactEmail(_ *http.Request) string {
	return strings.TrimSpace(s.config.Server.Contact.Security.Email)
}

func (s *Server) publicAbuseEmail() string {
	if email := strings.TrimSpace(s.config.Server.Contact.Abuse.Email); email != "" {
		return email
	}
	return strings.TrimSpace(s.config.Server.Contact.General.Email)
}

func (s *Server) publicDPOEmail() string {
	if email := strings.TrimSpace(s.config.Server.Contact.DPO.Email); email != "" {
		return email
	}
	return strings.TrimSpace(s.config.Server.Contact.General.Email)
}

// handleSecurityTxt serves the RFC 9116 security.txt document. Contact lines
// are emitted in order of preference: private vulnerability reporting first,
// then the CC mailbox.
func (s *Server) handleSecurityTxt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	document := s.securityTxtDocument(r)
	if override, ok := readWellKnownOverride("security.txt"); ok {
		document = string(override)
		if s.securityKeyManager != nil {
			if _, err := s.securityKeyManager.PublicKey(); err == nil && !strings.Contains(document, "\nEncryption:") && !strings.HasPrefix(document, "Encryption:") {
				document = strings.TrimRight(document, "\r\n") + "\nEncryption: " + s.BuildURL(r, "/.well-known/pgp-key.asc") + "\n"
			}
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if _, err := w.Write([]byte(document)); err != nil {
		log.Printf("failed to write security.txt: %v", err)
	}
}

func (s *Server) securityTxtDocument(r *http.Request) string {
	var b strings.Builder
	if reportURL := s.config.Server.Security.ReportURL; reportURL != "" {
		fmt.Fprintf(&b, "Contact: %s\n", reportURL)
	}
	if securityID := s.securityIDAt(time.Now()); securityID != "" {
		formURL := s.BuildURL(r, "/server/contact?security_id="+securityID)
		fmt.Fprintf(&b, "Contact: %s\n", formURL)
	}
	if email := s.securityContactEmail(r); email != "" {
		fmt.Fprintf(&b, "Contact: mailto:%s\n", email)
	}
	if s.securityKeyManager != nil {
		if _, err := s.securityKeyManager.PublicKey(); err == nil {
			fmt.Fprintf(&b, "Encryption: %s\n", s.BuildURL(r, "/.well-known/pgp-key.asc"))
		}
	}
	fmt.Fprintf(&b, "Policy: %s\n", s.BuildURL(r, "/server/security/policy"))
	fmt.Fprintf(&b, "Expires: %s\n", s.config.Server.Security.Expires)
	return b.String()
}

// handleSecurityOverview renders the public security reporting overview.
func (s *Server) handleSecurityOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	data := struct {
		PageData
		ReportURL         string
		SecurityReportURL string
		ContactEmail      string
		PolicyURL         string
		SecurityTxt       string
		Expires           string
	}{
		PageData:          PageData{Title: i18n.T(requestPageLanguage(r), "security_public_page.title"), Active: "security"},
		ReportURL:         s.config.Server.Security.ReportURL,
		SecurityReportURL: s.securityReportURL(r),
		ContactEmail:      s.securityContactEmail(r),
		PolicyURL:         s.BuildURL(r, "/server/security/policy"),
		SecurityTxt:       s.BuildURL(r, "/.well-known/security.txt"),
		Expires:           s.config.Server.Security.Expires,
	}
	s.populatePageData(&data.PageData, r)
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/security.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) securityReportURL(r *http.Request) string {
	securityID := s.securityIDAt(time.Now())
	if securityID == "" {
		return ""
	}
	return s.BuildURL(r, "/server/contact?security_id="+securityID)
}

// handleSecurityPolicy renders the default coordinated-disclosure policy.
func (s *Server) handleSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	policyHTML, err := renderSecurityPolicyMarkdownHTML(s.securityPolicyMarkdown(r))
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render policy", err)
		return
	}
	data := struct {
		PageData
		PolicyHTML htmltemplate.HTML
	}{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "security_policy_public_page.title"), Active: "security"}, PolicyHTML: policyHTML}
	s.populatePageData(&data.PageData, r)

	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/security_policy.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

// handleLLMsTxt serves the AI-agent discovery document required by AI.md
// PART 11. Only public and authenticated API surface is advertised — admin,
// internal and metrics routes are deliberately omitted.
func (s *Server) handleLLMsTxt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if override, ok := readWellKnownOverride("llms.txt"); ok {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.Method == http.MethodGet {
			_, _ = w.Write(override)
		}
		return
	}

	api := "/api/" + s.config.Server.APIVersion

	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n", s.config.Server.ApplicationName)
	if tagline := resolveBrandingText(s.config.Server.Tagline, s.config.Server.TaglineTranslations, requestPageLanguage(r)); tagline != "" {
		fmt.Fprintf(&b, "> %s\n", tagline)
	}
	fmt.Fprintf(&b, "\n## API\nBase URL: %s\n", s.BuildURL(r, api))
	fmt.Fprintf(&b, "Authentication: Bearer token (obtain via POST %s/server/auth/login)\n", api)
	fmt.Fprintf(&b, "\n## Endpoints\n")
	for _, route := range s.routeRegistry.LLMSRoutes() {
		fmt.Fprintf(&b, "- %s %s - %s\n", route.Method, route.Path, route.Summary)
	}
	fmt.Fprintf(&b, "\n## Capabilities\n")
	fmt.Fprintf(&b, "- Continuous integration pipelines and build orchestration\n")
	fmt.Fprintf(&b, "- Distributed build nodes\n")
	fmt.Fprintf(&b, "- REST and GraphQL APIs\n")
	fmt.Fprintf(&b, "\n## Contact\n")
	if email := strings.TrimSpace(s.config.Server.Contact.General.Email); email != "" {
		fmt.Fprintf(&b, "API issues: %s\n", email)
	}
	if email := s.securityContactEmail(r); email != "" {
		fmt.Fprintf(&b, "Security: %s\n", email)
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if _, err := w.Write([]byte(b.String())); err != nil {
		log.Printf("failed to write llms.txt: %v", err)
	}
}

func readWellKnownOverride(name string) (data []byte, ok bool) {
	if name != "security.txt" && name != "llms.txt" {
		return nil, false
	}
	root := paths.DataDir()
	for _, part := range []string{"", "web", ".well-known"} {
		if part != "" {
			root = filepath.Join(root, part)
		}
		info, err := os.Lstat(root)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
			return nil, false
		}
		if part != ".well-known" && !info.IsDir() {
			return nil, false
		}
	}
	path := filepath.Join(root, name)
	pathInfo, err := os.Lstat(path)
	if err != nil || pathInfo.Mode()&os.ModeSymlink != 0 || !pathInfo.Mode().IsRegular() || pathInfo.Mode().Perm() != 0o600 || pathInfo.Size() > 1<<20 {
		return nil, false
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer func() {
		if err := file.Close(); err != nil {
			data = nil
			ok = false
		}
	}()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(pathInfo, info) || info.Size() > 1<<20 {
		return nil, false
	}
	data, err = io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return nil, false
	}
	return data, true
}

// handleWellKnown answers every unhandled /.well-known/ request. Unknown
// entries return 404 and are never redirected.
func (s *Server) handleWellKnown(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/.well-known/change-password" && s.config.Server.UsersEnabled {
		s.handleWellKnownChangePassword(w, r)
		return
	}
	http.NotFound(w, r)
}

// handleWellKnownChangePassword redirects browsers to the password flow that
// matches the current user's authentication state and never caches the result.
func (s *Server) handleWellKnownChangePassword(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	destination := "/server/auth/password/forgot"
	if user := users.GetUserFromContext(r.Context()); user != nil && !user.IsAdmin {
		destination = "/users/security/password"
	}
	http.Redirect(w, r, destination, http.StatusFound)
}
