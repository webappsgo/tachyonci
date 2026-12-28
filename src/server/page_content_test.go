package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestOperatorHTMLRejectsInvalidStoredPageAndDeduplicatesWarnings(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	pageDir := paths.ConfigDropInDir()
	if err := os.MkdirAll(pageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte("server:\n  branding:\n    content:\n      about:\n        format: html\n        body: []\n")
	if err := os.WriteFile(filepath.Join(pageDir, "branding.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	adminPageWarningKeys.Delete("about")
	server := &Server{}
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	if got := server.operatorHTML(request, "about", "en", "UTC"); got != "" {
		t.Fatalf("invalid stored page content rendered: %q", got)
	}
	if _, loaded := adminPageWarningKeys.Load("about"); !loaded {
		t.Fatal("invalid stored page did not record a warning")
	}
	adminPageWarningKeys.Delete("test-warning-dedupe")
	warnInvalidAdminPage("test-warning-dedupe", "first reason")
	warnInvalidAdminPage("test-warning-dedupe", "second reason")
	if _, loaded := adminPageWarningKeys.Load("test-warning-dedupe"); !loaded {
		t.Fatal("invalid page warning was not deduplicated")
	}
}

func TestFooterPageContentRequiresHTML(t *testing.T) {
	if err := validateAdminPageContent("footer", "md", "# title"); err == nil {
		t.Fatal("footer accepted Markdown")
	}
	if err := validateAdminPageContent("footer", "html", "<p>Brand</p>"); err != nil {
		t.Fatalf("valid footer HTML rejected: %v", err)
	}
}

func TestRequestTimeZoneForcesTorRequestsToUTC(t *testing.T) {
	request := httptest.NewRequest("GET", "http://service.onion/server/about", nil)
	request = request.WithContext(context.WithValue(request.Context(), overlayRequestContextKey{}, overlayRequestInfo{kind: overlayRequestTor, hostname: "service.onion"}))
	if got := (&Server{}).requestTimeZone(request); got != "UTC" {
		t.Fatalf("Tor request time zone = %q, want UTC", got)
	}
}

func TestOperatorContentRemovesClearnetLinksOnOverlayHosts(t *testing.T) {
	for _, test := range []struct {
		name string
		kind overlayRequestKind
		host string
	}{
		{name: "tor", kind: overlayRequestTor, host: "service.onion"},
		{name: "i2p", kind: overlayRequestI2P, host: "service.b32.i2p"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://"+test.host+"/server/about", nil)
			request = request.WithContext(context.WithValue(request.Context(), overlayRequestContextKey{}, overlayRequestInfo{kind: test.kind, hostname: test.host}))
			got := string(renderOperatorContentForRequest(request, `<p><a href="https://example.com/path">Clearnet</a> <a href="/local">Local</a> <a href="http://service.onion/page">Overlay</a></p>`))
			if strings.Contains(got, `href="https://example.com/path"`) || !strings.Contains(got, `Clearnet`) {
				t.Fatalf("clearnet anchor was not rendered as text: %s", got)
			}
			if !strings.Contains(got, `href="/local"`) || !strings.Contains(got, `href="http://service.onion/page"`) {
				t.Fatalf("relative or overlay link was removed: %s", got)
			}
		})
	}
}

func TestRequestTimeZoneUsesRegularUserPreference(t *testing.T) {
	server := newRouterIntegrationServer(t)
	account, err := server.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "timezone-user", Email: "timezone-user@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	preferredZone := "Europe/Berlin"
	if _, err := server.userService.UpdateAccountSettings(context.Background(), account.ID, users.AccountSettingsPatch{Timezone: &preferredZone}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TZ", "America/Los_Angeles")
	request := httptest.NewRequest("GET", "/server/about", nil)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, account))
	if got := server.requestTimeZone(request); got != preferredZone {
		t.Fatalf("regular-user time zone = %q, want %q", got, preferredZone)
	}
}

func TestThemePreferencePersistsForRegularUsers(t *testing.T) {
	server := newRouterIntegrationServer(t)
	account, err := server.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "theme-user", Email: "theme-user@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "/server/preferences", strings.NewReader("csrf_token=test-token&theme=light"))
	request.Header.Set("Referer", "http://example.com/server/about")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true}`)})
	request.AddCookie(&http.Cookie{Name: "theme", Value: "auto"})
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, account))
	response := httptest.NewRecorder()
	server.handlePreferences(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/about" {
		t.Fatalf("theme switch response = %d %q", response.Code, response.Header().Get("Location"))
	}
	settings, err := server.userService.GetSettings(context.Background(), account.ID)
	if err != nil || settings.Theme != "light" {
		t.Fatalf("stored user theme = %q, %v", settings.Theme, err)
	}
}

func TestFooterPageContentUsesStrictSanitizer(t *testing.T) {
	content, err := renderAdminPageContentForSlug("footer", "html", `<h1 onclick="run()">Brand</h1><p style="color:red">Safe <strong>text</strong><script>run()</script><a href="/server/contact">contact</a></p>`)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"<h1", "onclick", "style=", "<script", "run()", `href="/server/contact"`} {
		if strings.Contains(string(content), forbidden) {
			t.Errorf("sanitized footer contains %q: %s", forbidden, content)
		}
	}
	for _, expected := range []string{"Brand", "Safe", "<strong>text</strong>", "contact"} {
		if !strings.Contains(string(content), expected) {
			t.Errorf("sanitized footer does not contain %q: %s", expected, content)
		}
	}
}

func TestOperatorPageContentUsesResolvedLanguageThenDefault(t *testing.T) {
	body := map[string]any{"fr": "Bonjour", "default": "Hello"}
	if got := adminPageBodyForLanguage(body, "fr-CA"); got != "Bonjour" {
		t.Fatalf("French content = %#v", got)
	}
	if got := adminPageBodyForLanguage(body, "de"); got != "Hello" {
		t.Fatalf("default content = %#v", got)
	}
}

func TestPublicDocumentAPIsReturnConfiguredSourceAndFormat(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	pageDir := paths.ConfigDropInDir()
	if err := os.MkdirAll(pageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte("server:\n  branding:\n    content:\n      about:\n        format: txt\n        body:\n          default: About source\n          fr: Source À propos\n      terms:\n        format: html\n        body: '<p>Terms source</p>'\n")
	if err := os.WriteFile(filepath.Join(pageDir, "branding.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	server := newPublicPageTestServer(t)
	for _, test := range []struct {
		name   string
		run    func(http.ResponseWriter, *http.Request)
		path   string
		format string
		body   string
	}{
		{name: "about", run: server.handleServerAboutAPI, path: "/api/v1/server/about?lang=fr", format: "text", body: "Source À propos"},
		{name: "terms", run: server.handleServerTermsAPI, path: "/api/v1/server/terms", format: "html", body: "<p>Terms source</p>"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			test.run(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s = %d: %s", test.path, response.Code, response.Body.String())
			}
			var envelope struct {
				Data map[string]any `json:"data"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
				t.Fatalf("decode document response: %v", err)
			}
			if len(envelope.Data) != 3 || envelope.Data["format"] != test.format || envelope.Data["content"] != test.body {
				t.Fatalf("document data = %#v; want three fields, format %q and source %q", envelope.Data, test.format, test.body)
			}
		})
	}
}

func TestRequestPageLanguageUsesExplicitAndWeightedPreferences(t *testing.T) {
	request := httptest.NewRequest("GET", "/server/about?lang=fr-CA", nil)
	request.Header.Set("Accept-Language", "de;q=0.9,fr;q=0.7")
	if got := requestPageLanguage(request); got != "fr" {
		t.Fatalf("explicit language = %q, want fr", got)
	}
	request = httptest.NewRequest("GET", "/server/about", nil)
	request.Header.Set("Accept-Language", "de;q=0.9,fr;q=0.7")
	if got := requestPageLanguage(request); got != "de" {
		t.Fatalf("weighted language = %q, want de", got)
	}
}

func TestResolveRequestTimeZoneUsesUserThenServerAndRejectsInvalidValues(t *testing.T) {
	for _, test := range []struct {
		name       string
		userZone   string
		serverZone string
		want       string
	}{
		{name: "user preference", userZone: "Europe/Berlin", serverZone: "America/New_York", want: "Europe/Berlin"},
		{name: "invalid user preference", userZone: "Invalid/Zone", serverZone: "America/New_York", want: "America/New_York"},
		{name: "invalid server zone", serverZone: "Invalid/Zone", want: defaultServerTimeZone},
		{name: "empty zones", want: defaultServerTimeZone},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := resolveRequestTimeZone(test.userZone, test.serverZone); got != test.want {
				t.Fatalf("resolveRequestTimeZone(%q, %q) = %q, want %q", test.userZone, test.serverZone, got, test.want)
			}
		})
	}
}
