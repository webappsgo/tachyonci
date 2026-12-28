package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestSEOHandlers(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{
		Domain: "reference.example", URLDomains: []string{"example.test"}, AdminPath: "administration", ApplicationName: "TachyonCI", Tagline: "CI/CD",
		Robots: config.WebRobotsConfig{Allow: []string{"/", "/api"}, Deny: []string{"/server/administration"}},
	}}, startedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}

	cases := []struct {
		path, contentType, contains, excludes string
		handler                               http.HandlerFunc
	}{
		{"/robots.txt", "text/plain", "Sitemap: http://example.test/sitemap.xml", "AI-bot", srv.handleRobotsTXT},
		{"/sitemap.xml", "application/xml", "http://example.test/server/docs/swagger", "http://example.test/server/administration", srv.handleSitemapXML},
		{"/feed.xml", "application/atom+xml", "<feed", "<entry>", srv.handleAtomFeed},
		{"/rss.xml", "application/rss+xml", "<rss", "<item>", srv.handleRSSFeed},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.Host = "untrusted.invalid"
			rec := httptest.NewRecorder()
			tc.handler(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, tc.contentType) {
				t.Fatalf("Content-Type = %q", got)
			}
			if !strings.Contains(rec.Body.String(), tc.contains) {
				t.Fatalf("body missing %q: %s", tc.contains, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), tc.excludes) {
				t.Fatalf("body unexpectedly contains %q", tc.excludes)
			}
			if rec.Header().Get("ETag") == "" || rec.Header().Get("Last-Modified") == "" || rec.Header().Get("Cache-Control") != "public, max-age=300" {
				t.Fatalf("missing cache validators: %v", rec.Header())
			}
			conditional := httptest.NewRequest(http.MethodGet, tc.path, nil)
			conditional.Host = "untrusted.invalid"
			conditional.Header.Set("If-None-Match", rec.Header().Get("ETag"))
			cached := httptest.NewRecorder()
			tc.handler(cached, conditional)
			if cached.Code != http.StatusNotModified {
				t.Fatalf("conditional status = %d", cached.Code)
			}
		})
	}
}

func TestSEOHandlersMethodAndHostPolicy(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{Domain: "example.test", ApplicationName: "TachyonCI"}}}
	for _, handler := range []http.HandlerFunc{srv.handleRobotsTXT, srv.handleSitemapXML, srv.handleAtomFeed, srv.handleRSSFeed} {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST status = %d", rec.Code)
		}
	}
}

func TestSitemapSplitsAtConfiguredURLLimit(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{
		Domain: "reference.example", URLDomains: []string{"example.test"}, AdminPath: "administration", ApplicationName: "TachyonCI",
		SEO: config.SEOConfig{Sitemap: config.SEOSitemapConfig{MaxURLs: 2}},
	}}}
	request := httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil)
	index := httptest.NewRecorder()
	srv.handleSitemapXML(index, request)
	if index.Code != http.StatusOK || !strings.Contains(index.Body.String(), "<sitemapindex") || !strings.Contains(index.Body.String(), "http://example.test/sitemap-1.xml") {
		t.Fatalf("sitemap index = %d %s", index.Code, index.Body.String())
	}
	partRequest := httptest.NewRequest(http.MethodGet, "/sitemap-1.xml", nil)
	part := httptest.NewRecorder()
	srv.handleSitemapPart(part, partRequest)
	if part.Code != http.StatusOK || strings.Count(part.Body.String(), "<url>") != 2 {
		t.Fatalf("sitemap part = %d with %d URLs: %s", part.Code, strings.Count(part.Body.String(), "<url>"), part.Body.String())
	}
	missing := httptest.NewRequest(http.MethodGet, "/sitemap-999.xml", nil)
	missingResponse := httptest.NewRecorder()
	srv.handleSitemapPart(missingResponse, missing)
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("missing sitemap part status = %d", missingResponse.Code)
	}
}

func TestSEOAbsoluteURLsUseRequestHostAndBaseURL(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{
		Domain: "example.test", BaseURL: "/mount", ApplicationName: "TachyonCI",
	}}}
	for _, test := range []struct {
		name    string
		handler http.HandlerFunc
		path    string
	}{
		{name: "robots", handler: srv.handleRobotsTXT, path: "Sitemap: http://example.test/mount/sitemap.xml"},
		{name: "sitemap", handler: srv.handleSitemapXML, path: "http://example.test/mount/server/docs/swagger"},
		{name: "atom", handler: srv.handleAtomFeed, path: "http://example.test/mount/feed.xml"},
		{name: "rss", handler: srv.handleRSSFeed, path: "http://example.test/mount/"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://example.test/mount/"+test.name, nil)
			response := httptest.NewRecorder()
			test.handler(response, request)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), test.path) {
				t.Fatalf("SEO response = %d %s, want %q", response.Code, response.Body.String(), test.path)
			}
		})
	}
	robotsRequest := httptest.NewRequest(http.MethodGet, "http://example.test/mount/robots.txt", nil)
	robotsResponse := httptest.NewRecorder()
	srv.handleRobotsTXT(robotsResponse, robotsRequest)
	for _, rule := range []string{"Allow: /mount/", "Allow: /mount/api", "Disallow: /mount/server/administration"} {
		if robotsResponse.Code != http.StatusOK || !strings.Contains(robotsResponse.Body.String(), rule) {
			t.Errorf("robots response missing %q: %d %s", rule, robotsResponse.Code, robotsResponse.Body.String())
		}
	}
	request := httptest.NewRequest(http.MethodGet, "http://example.test/mount/sitemap.xml", nil)
	request = request.WithContext(context.WithValue(request.Context(), overlayRequestContextKey{}, overlayRequestInfo{
		kind: overlayRequestTor, hostname: "tachyonci-example.onion",
	}))
	response := httptest.NewRecorder()
	srv.handleSitemapXML(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "http://tachyonci-example.onion/mount/server/docs/swagger") {
		t.Fatalf("Tor sitemap URL = %d %s", response.Code, response.Body.String())
	}
}

func TestSitemapIncludesOnlyRobotsAllowedPublicProfiles(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	var privateUserID int
	var adminUserID int
	for _, username := range []string{"public-profile", "private-profile", "robots-blocked-profile", "admin-profile"} {
		user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
			Username: username, Email: username + "@example.test", Password: "correct-horse-battery",
		})
		if err != nil {
			t.Fatalf("register %s: %v", username, err)
		}
		if username == "private-profile" {
			privateUserID = user.ID
		}
		if username == "admin-profile" {
			adminUserID = user.ID
		}
	}
	if _, err := srv.db.Exec(ctx, `UPDATE users SET is_admin = 1 WHERE id = ?`, adminUserID); err != nil {
		t.Fatalf("mark admin profile: %v", err)
	}
	private := "private"
	if _, err := srv.userService.UpdateSettings(ctx, privateUserID, users.UserSettingsPatch{Visibility: &private}); err != nil {
		t.Fatalf("make private profile private: %v", err)
	}
	srv.config.Server.Robots.Allow = []string{"/"}
	srv.config.Server.Robots.Deny = []string{"/users/robots-blocked-profile"}

	request := httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil)
	request.Host = "tachyonci.test"
	response := httptest.NewRecorder()
	srv.handleSitemapXML(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "http://tachyonci.test/users/public-profile") || !strings.Contains(body, "<priority>0.6</priority>") {
		t.Fatalf("public profile missing from sitemap = %d %s", response.Code, body)
	}
	for _, path := range []string{"/users/private-profile", "/users/robots-blocked-profile", "/users/admin-profile"} {
		if strings.Contains(body, path) {
			t.Errorf("ineligible profile %q appears in sitemap: %s", path, body)
		}
	}
	srv.config.Server.UsersEnabled = false
	disabledResponse := httptest.NewRecorder()
	srv.handleSitemapXML(disabledResponse, request)
	if disabledResponse.Code != http.StatusOK || strings.Contains(disabledResponse.Body.String(), "/users/public-profile") {
		t.Fatalf("disabled user profiles appear in sitemap: %d %s", disabledResponse.Code, disabledResponse.Body.String())
	}
}

func TestEmptyFeedsUseConfiguredTitleAndOmitRSSLastBuildDate(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{
		Domain: "example.test", ApplicationName: "TachyonCI",
		SEO: config.SEOConfig{Feed: config.SEOFeedConfig{Title: "CI & Builds", MaxItems: 25}},
	}}}
	for _, test := range []struct {
		name    string
		handler http.HandlerFunc
		missing string
	}{
		{name: "atom", handler: srv.handleAtomFeed, missing: "<entry>"},
		{name: "rss", handler: srv.handleRSSFeed, missing: "<item>"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			test.handler(response, httptest.NewRequest(http.MethodGet, "/feed.xml", nil))
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "CI &amp; Builds") || strings.Contains(response.Body.String(), test.missing) {
				t.Fatalf("feed = %d %s", response.Code, response.Body.String())
			}
			if test.name == "rss" && strings.Contains(response.Body.String(), "lastBuildDate") {
				t.Fatalf("empty RSS feed includes lastBuildDate: %s", response.Body.String())
			}
		})
	}
}

func TestCanonicalPageURLUsesConfiguredBaseOrRequestOrigin(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{Domain: "example.test"}}}
	r := httptest.NewRequest(http.MethodGet, "https://request.example/server/about", nil)
	if got := srv.canonicalPageURL(r, "https://canonical.example/app/"); got != "https://canonical.example/app/server/about" {
		t.Fatalf("configured canonical URL = %q", got)
	}
	if got := srv.canonicalPageURL(r, ""); got != "https://request.example/server/about" {
		t.Fatalf("request-origin canonical URL = %q", got)
	}
}

func TestPublicIndexabilityFailsClosed(t *testing.T) {
	cfg := &config.Config{Server: config.ServerSettings{UsersEnabled: true, RegistrationMode: "open"}}
	for _, path := range []string{"/", "/server/about", "/server/docs/swagger", "/server/docs/graphql"} {
		if !publicIndexableServerPage(path, cfg) {
			t.Errorf("%q should be public and indexable", path)
		}
	}
	for _, path := range []string{"/server/administration", "/server/auth/login", "/server/auth/register", "/server/healthz", "/healthz", "/api/v1/server/healthz", "/unknown"} {
		if publicIndexableServerPage(path, cfg) {
			t.Errorf("%q should fail closed", path)
		}
	}
	cfg.Server.Robots = config.WebRobotsConfig{Allow: []string{"/"}, Deny: []string{"/server/about"}}
	if publicIndexableServerPage("/server/about", cfg) {
		t.Fatal("robots.txt-denied public page should not be indexable")
	}
}

func TestPublicPageRobotsMetadataAndHeader(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/server/about", nil)
	request.Header.Set("Accept", "text/html")
	srv.HTTPHandler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("page response = %d: %s", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("X-Robots-Tag"); got != "index, follow" {
		t.Fatalf("X-Robots-Tag = %q, want index, follow", got)
	}
	if !strings.Contains(recorder.Body.String(), `<meta name="robots" content="index,follow">`) {
		t.Fatal("public page is missing index,follow robots metadata")
	}
}

func TestNoIndexHeaderAppliesToEveryRoute(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	assetsDir := filepath.Join(os.Getenv("DATA_DIR"), "assets")
	if err := os.Mkdir(assetsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "logo.svg"), []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.config.Server.BrandingDescription = "A & safe build service"
	srv.config.Server.BrandingLogo = "/assets/logo.svg"
	srv.config.Server.BrandingFavicon = "/assets/favicon.svg"
	srv.config.Server.SEO = config.SEOConfig{
		Keywords:       []string{"ci", "automation"},
		Author:         "Example Org",
		TitleSeparator: " | ",
		MetaTags:       map[string]string{"color-scheme": "dark & light"},
		NoIndex:        true,
		OpenGraph:      config.OpenGraphConfig{Enabled: true, Type: "website", SiteName: "TachyonCI test"},
		OpenGraphImage: "/assets/social.png",
		TwitterHandle:  "@site",
		Twitter:        config.TwitterCardConfig{Enabled: true, Card: "summary_large_image", Creator: "@example"},
		Verification: []config.VerificationMetaTag{
			{Name: "google-site-verification", Content: "google&safe"},
			{Property: "fb:domain_verification", Content: "facebook-safe"},
		},
	}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/", nil)
	request.Header.Set("Accept", "text/html")
	srv.HTTPHandler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("page response = %d: %s", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
		t.Fatalf("X-Robots-Tag = %q, want noindex, nofollow", got)
	}
	for _, value := range []string{
		`<title>TachyonCI test</title>`, `<meta name="description" content="A &amp; safe build service">`,
		`<meta name="keywords" content="ci, automation">`, `<meta name="author" content="Example Org">`,
		`<meta name="color-scheme" content="dark &amp; light">`, `<link rel="canonical" href="http://tachyonci.test/">`,
		`<link rel="icon" href="/assets/favicon.svg">`, `<img class="logo-img" src="/assets/logo.svg" alt="TachyonCI test">`,
		`<meta property="og:image" content="/assets/social.png">`,
		`<meta property="og:type" content="website">`, `<meta name="twitter:creator" content="@example">`,
		`<meta name="twitter:site" content="@site">`, `<script type="application/ld+json">`, `"@type":"WebSite"`,
		`<meta name="google-site-verification" content="google&amp;safe">`,
		`<meta property="fb:domain_verification" content="facebook-safe">`,
		`<meta name="robots" content="noindex,nofollow">`,
	} {
		if !strings.Contains(recorder.Body.String(), value) {
			t.Errorf("page metadata missing %q", value)
		}
	}
	apiRecorder := httptest.NewRecorder()
	apiRequest := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/api/v1/server/healthz", nil)
	srv.HTTPHandler().ServeHTTP(apiRecorder, apiRequest)
	if got := apiRecorder.Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
		t.Fatalf("API X-Robots-Tag = %q, want noindex, nofollow", got)
	}
	assetRecorder := httptest.NewRecorder()
	assetRequest := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/assets/logo.svg", nil)
	srv.HTTPHandler().ServeHTTP(assetRecorder, assetRequest)
	if assetRecorder.Code != http.StatusOK || assetRecorder.Header().Get("Content-Type") != "image/svg+xml" {
		t.Fatalf("configured branding asset response = %d %v", assetRecorder.Code, assetRecorder.Header())
	}
}
