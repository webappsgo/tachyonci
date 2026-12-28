package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

const sitemapNamespace = "http://www.sitemaps.org/schemas/sitemap/0.9"

type sitemapPage struct {
	path      string
	frequency string
	priority  string
}

type sitemapDocument struct {
	XMLName xml.Name     `xml:"urlset"`
	XMLNS   string       `xml:"xmlns,attr"`
	URLs    []sitemapURL `xml:"url"`
}

type sitemapIndexDocument struct {
	XMLName  xml.Name            `xml:"sitemapindex"`
	XMLNS    string              `xml:"xmlns,attr"`
	Sitemaps []sitemapIndexEntry `xml:"sitemap"`
}

type sitemapIndexEntry struct {
	Location string `xml:"loc"`
	LastMod  string `xml:"lastmod"`
}

type sitemapURL struct {
	Location   string `xml:"loc"`
	LastMod    string `xml:"lastmod"`
	ChangeFreq string `xml:"changefreq"`
	Priority   string `xml:"priority"`
}

type atomDocument struct {
	XMLName xml.Name    `xml:"feed"`
	XMLNS   string      `xml:"xmlns,attr"`
	ID      string      `xml:"id"`
	Title   string      `xml:"title"`
	Updated string      `xml:"updated"`
	Links   []atomLink  `xml:"link"`
	Entries []atomEntry `xml:"entry"`
}

type atomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr,omitempty"`
}

type atomEntry struct {
	ID      string `xml:"id"`
	Title   string `xml:"title"`
	Updated string `xml:"updated"`
}

type rssDocument struct {
	XMLName xml.Name   `xml:"rss"`
	Version string     `xml:"version,attr"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	Description string `xml:"description"`
	LastBuild   string `xml:"lastBuildDate,omitempty"`
	Items       []any  `xml:"item"`
}

func (s *Server) handleRobotsTXT(w http.ResponseWriter, r *http.Request) {
	if !allowSEOReadMethod(w, r) {
		return
	}
	sitemapURL, resolved := s.BuildAbsoluteURL(r, "/sitemap.xml")
	if !resolved {
		http.Error(w, i18n.T(requestPageLanguage(r), "errors.site_address_unavailable"), http.StatusServiceUnavailable)
		return
	}
	allow, deny := s.robotsRules()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeSEOBody(w, r, []byte(robotsDocumentForRequest(s, r, sitemapURL, allow, deny)), s.seoLastModified())
}

func robotsDocumentForRequest(s *Server, r *http.Request, sitemapURL string, allow, deny []string) string {
	prefix := baseURLFromRequest(r, s.resolvedURLSettings().BaseURL)
	prefixRules := func(rules []string) []string {
		prefixed := make([]string, 0, len(rules))
		for _, rule := range rules {
			prefixed = append(prefixed, prefixedPath(prefix, rule))
		}
		return prefixed
	}
	return robotsDocumentWithSitemapURL(sitemapURL, prefixRules(allow), prefixRules(deny))
}

func (s *Server) handleSitemapXML(w http.ResponseWriter, r *http.Request) {
	if !allowSEOReadMethod(w, r) {
		return
	}
	if _, resolved := s.BuildAbsoluteURL(r, "/sitemap.xml"); !resolved {
		http.Error(w, i18n.T(requestPageLanguage(r), "errors.site_address_unavailable"), http.StatusServiceUnavailable)
		return
	}
	allow, deny := s.robotsRules()
	lastModified := s.seoLastModified()
	pages, err := s.requestSitemapPages(r.Context(), allow, deny)
	if err != nil {
		localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.sitemap_temporarily_unavailable")
		return
	}
	maxURLs := s.sitemapMaxURLs()
	if len(pages) > maxURLs {
		index := sitemapIndexDocument{XMLNS: sitemapNamespace}
		for start, part := 0, 1; start < len(pages); start, part = start+maxURLs, part+1 {
			index.Sitemaps = append(index.Sitemaps, sitemapIndexEntry{Location: s.BuildURL(r, fmt.Sprintf("/sitemap-%d.xml", part)), LastMod: lastModified.Format(time.RFC3339)})
		}
		body, err := marshalSEOXML(index)
		if err != nil {
			localizedHTTPError(w, r, http.StatusInternalServerError, "errors.sitemap_unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		writeSEOBody(w, r, body, lastModified)
		return
	}
	body, err := marshalSEOXML(buildSitemapDocument(pages, 0, len(pages), func(path string) string { return s.BuildURL(r, path) }, lastModified))
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.sitemap_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeSEOBody(w, r, body, lastModified)
}

func (s *Server) handleSitemapPart(w http.ResponseWriter, r *http.Request) {
	if !allowSEOReadMethod(w, r) {
		return
	}
	partText := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/sitemap-"), ".xml")
	part, err := strconv.Atoi(partText)
	if err != nil || part < 1 || fmt.Sprintf("/sitemap-%d.xml", part) != r.URL.Path {
		http.NotFound(w, r)
		return
	}
	if _, resolved := s.BuildAbsoluteURL(r, "/sitemap.xml"); !resolved {
		http.Error(w, i18n.T(requestPageLanguage(r), "errors.site_address_unavailable"), http.StatusServiceUnavailable)
		return
	}
	allow, deny := s.robotsRules()
	pages, err := s.requestSitemapPages(r.Context(), allow, deny)
	if err != nil {
		localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.sitemap_temporarily_unavailable")
		return
	}
	maxURLs := s.sitemapMaxURLs()
	if len(pages) <= maxURLs || part > (len(pages)+maxURLs-1)/maxURLs {
		http.NotFound(w, r)
		return
	}
	start := (part - 1) * maxURLs
	end := min(start+maxURLs, len(pages))
	lastModified := s.seoLastModified()
	body, err := marshalSEOXML(buildSitemapDocument(pages, start, end, func(path string) string { return s.BuildURL(r, path) }, lastModified))
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.sitemap_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeSEOBody(w, r, body, lastModified)
}

func (s *Server) sitemapMaxURLs() int {
	if s.config != nil && s.config.Server.SEO.Sitemap.MaxURLs > 0 && s.config.Server.SEO.Sitemap.MaxURLs <= 50000 {
		return s.config.Server.SEO.Sitemap.MaxURLs
	}
	return 50000
}

func eligibleSitemapPages(cfg *config.Config, allow, deny []string) []sitemapPage {
	pages := make([]sitemapPage, 0)
	for _, page := range registeredSitemapPages(cfg) {
		if robotsPathAllowed(page.path, allow, deny) {
			pages = append(pages, page)
		}
	}
	return pages
}

func buildSitemapDocument(pages []sitemapPage, start, end int, buildURL func(string) string, lastModified time.Time) sitemapDocument {
	document := sitemapDocument{XMLNS: sitemapNamespace}
	for _, page := range pages[start:end] {
		document.URLs = append(document.URLs, sitemapURL{
			Location: buildURL(page.path), LastMod: lastModified.Format(time.RFC3339),
			ChangeFreq: page.frequency, Priority: page.priority,
		})
	}
	return document
}

func registeredSitemapPages(cfg *config.Config) []sitemapPage {
	var pages []sitemapPage
	for _, entry := range registeredPageCatalog(cfg) {
		if !pageRegistryEnabled(entry, cfg) || entry.SitemapChangeFrequency == "" || entry.SitemapPriority == "" {
			continue
		}
		pages = append(pages, sitemapPage{path: entry.Path, frequency: entry.SitemapChangeFrequency, priority: entry.SitemapPriority})
	}
	return pages
}

func (s *Server) requestSitemapPages(ctx context.Context, allow, deny []string) ([]sitemapPage, error) {
	pages := eligibleSitemapPages(s.config, allow, deny)
	if s.userService == nil || s.config == nil || !s.config.Server.UsersEnabled {
		return pages, nil
	}
	usernames, err := s.userService.ListPublicProfileUsernames(ctx)
	if err != nil {
		return nil, err
	}
	knownPaths := make(map[string]struct{}, len(pages)+len(usernames))
	for _, page := range pages {
		knownPaths[page.path] = struct{}{}
	}
	for _, username := range usernames {
		path := "/users/" + url.PathEscape(username)
		if _, exists := knownPaths[path]; exists || !robotsPathAllowed(path, allow, deny) {
			continue
		}
		pages = append(pages, sitemapPage{path: path, frequency: "weekly", priority: "0.6"})
		knownPaths[path] = struct{}{}
	}
	return pages, nil
}

func (s *Server) handleAtomFeed(w http.ResponseWriter, r *http.Request) {
	if !allowSEOReadMethod(w, r) {
		return
	}
	feedURL, feedResolved := s.BuildAbsoluteURL(r, "/feed.xml")
	rootURL, rootResolved := s.BuildAbsoluteURL(r, "/")
	if !feedResolved || !rootResolved {
		http.Error(w, i18n.T(requestPageLanguage(r), "errors.site_address_unavailable"), http.StatusServiceUnavailable)
		return
	}
	updated := s.seoLastModified()
	document := atomDocument{
		XMLNS: "http://www.w3.org/2005/Atom", ID: feedURL,
		Title: cleanXMLText(s.feedTitle()), Updated: updated.Format(time.RFC3339),
		Links:   []atomLink{{Href: feedURL, Rel: "self"}, {Href: rootURL}},
		Entries: []atomEntry{},
	}
	body, err := marshalSEOXML(document)
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.feed_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeSEOBody(w, r, body, updated)
}

func (s *Server) handleRSSFeed(w http.ResponseWriter, r *http.Request) {
	if !allowSEOReadMethod(w, r) {
		return
	}
	rootURL, resolved := s.BuildAbsoluteURL(r, "/")
	if !resolved {
		http.Error(w, i18n.T(requestPageLanguage(r), "errors.site_address_unavailable"), http.StatusServiceUnavailable)
		return
	}
	updated := s.seoLastModified()
	document := rssDocument{
		Version: "2.0",
		Channel: rssChannel{
			Title: cleanXMLText(s.feedTitle()), Link: rootURL,
			Description: cleanXMLText(resolveBrandingText(s.config.Server.Tagline, s.config.Server.TaglineTranslations, requestPageLanguage(r))),
			Items:       []any{},
		},
	}
	body, err := marshalSEOXML(document)
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.feed_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/rss+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeSEOBody(w, r, body, updated)
}

func (s *Server) feedTitle() string {
	if title := strings.TrimSpace(s.config.Server.SEO.Feed.Title); title != "" {
		return title
	}
	return s.config.Server.ApplicationName
}

func (s *Server) robotsRules() ([]string, []string) {
	allow := cleanRobotsRules(s.config.Server.Robots.Allow)
	if len(allow) == 0 {
		allow = []string{"/", "/api"}
	}
	deny := cleanRobotsRules(s.config.Server.Robots.Deny)
	if len(deny) == 0 {
		adminPath := s.config.Server.AdminPath
		if adminPath == "" {
			adminPath = "administration"
		}
		deny = []string{"/server/" + adminPath}
	}
	return allow, deny
}

func cleanRobotsRules(rules []string) []string {
	cleaned := make([]string, 0, len(rules))
	for _, rule := range rules {
		rule = strings.TrimSpace(rule)
		if strings.HasPrefix(rule, "/") && !strings.ContainsAny(rule, "\r\n\t ") {
			cleaned = append(cleaned, rule)
		}
	}
	return cleaned
}

func robotsPathAllowed(path string, allow, deny []string) bool {
	allowed := false
	for _, prefix := range allow {
		if robotsPathMatches(path, prefix) {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	for _, prefix := range deny {
		if robotsPathMatches(path, prefix) {
			return false
		}
	}
	return true
}

func robotsPathMatches(path, prefix string) bool {
	prefix = strings.TrimSuffix(prefix, "*")
	return prefix == "/" || path == prefix || strings.HasPrefix(path, prefix+"/") || strings.HasPrefix(path, prefix)
}

func parsePublicHost(value string) (host, hostname, port string, valid bool) {
	if value == "" || strings.ContainsAny(value, "\r\n\t /\\@?#") {
		return "", "", "", false
	}
	parsed, err := url.Parse("http://" + value)
	if err != nil || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", "", false
	}
	hostname = strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if hostname == "" || hostname == "localhost" || strings.HasSuffix(hostname, ".localhost") || strings.HasSuffix(hostname, ".local") {
		return "", "", "", false
	}
	if ip := net.ParseIP(hostname); ip == nil && !validDNSHost(hostname) {
		return "", "", "", false
	}
	port = parsed.Port()
	if port != "" {
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return "", "", "", false
		}
		host = net.JoinHostPort(hostname, port)
	} else if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	} else {
		host = hostname
	}
	return host, hostname, port, true
}

func validDNSHost(hostname string) bool {
	if len(hostname) > 253 {
		return false
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func (s *Server) seoLastModified() time.Time {
	if !s.startedAt.IsZero() {
		return s.startedAt.UTC().Truncate(time.Second)
	}
	return time.Now().UTC().Truncate(time.Second)
}

func marshalSEOXML(value any) ([]byte, error) {
	body, err := xml.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), body...), nil
}

func cleanXMLText(value string) string {
	var cleaned strings.Builder
	for _, char := range value {
		if char == '\t' || char == '\n' || char == '\r' || char >= 0x20 && char <= 0xD7FF || char >= 0xE000 && char <= 0xFFFD || char >= 0x10000 && char <= 0x10FFFF {
			cleaned.WriteRune(char)
		}
	}
	return cleaned.String()
}

func allowSEOReadMethod(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	return false
}

func writeSEOBody(w http.ResponseWriter, r *http.Request, body []byte, modified time.Time) {
	digest := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	lastModified := modified.UTC().Truncate(time.Second)
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", lastModified.Format(http.TimeFormat))
	if matchesETag(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Header.Get("If-None-Match") == "" {
		if since, err := http.ParseTime(r.Header.Get("If-Modified-Since")); err == nil && !lastModified.After(since) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

func matchesETag(header, etag string) bool {
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == etag {
			return true
		}
	}
	return false
}
