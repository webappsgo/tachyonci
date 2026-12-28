package server

import (
	"fmt"
	htmltemplate "html/template"
	"io/fs"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

// templateRefPattern matches every {{template "name"}} and {{block "name"}}
// reference in a template source file.
var templateRefPattern = regexp.MustCompile(`{{-?\s*(?:template|block)\s+"([^"]+)"`)
var formPattern = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
var attributePattern = regexp.MustCompile(`(?i)\sstyle\s*=`)

func TestStatusBadgeClassMapsKnownHealthAndBuildStates(t *testing.T) {
	for _, test := range []struct {
		status string
		want   string
	}{
		{status: " healthy ", want: "badge-ok"},
		{status: "success", want: "badge-ok"},
		{status: "running", want: "badge-info"},
		{status: "degraded", want: "badge-warning"},
		{status: "failed", want: "badge-error"},
		{status: "disabled", want: "badge-neutral"},
		{status: "unknown-value", want: "badge-neutral"},
	} {
		if got := statusBadgeClass(test.status); got != test.want {
			t.Errorf("statusBadgeClass(%q) = %q, want %q", test.status, got, test.want)
		}
	}
}

// sharedTemplateFiles are the layouts, partials and components parsed into
// every page's template set.
func sharedTemplateFiles(t *testing.T) []string {
	t.Helper()

	var files []string
	for _, dir := range []string{"layout", "partial", "partial/public", "partial/admin", "component"} {
		entries, err := fs.Glob(templatesFS, "template/"+dir+"/*.tmpl")
		if err != nil {
			t.Fatalf("read template/%s: %v", dir, err)
		}
		for _, entry := range entries {
			files = append(files, strings.TrimPrefix(entry, "template/"))
		}
	}
	return files
}

func TestProductionTemplateRenderersReuseEmbeddedPageSets(t *testing.T) {
	first, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatalf("NewTemplateRenderer: %v", err)
	}
	second, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatalf("NewTemplateRenderer: %v", err)
	}

	const page = "page/index.tmpl"
	if first.sets[page] == nil {
		t.Fatalf("production renderer has no template set for %s", page)
	}
	if first.sets[page] != second.sets[page] {
		t.Fatalf("production renderers did not reuse the immutable embedded template set for %s", page)
	}
}

// TestEveryTemplateReferenceResolves walks each page's template set and checks
// that every {{template "name"}} reference it can reach is actually defined.
// A missing definition is not a parse error in Go — it only surfaces at render
// time as a 500, so nothing but an explicit check catches it.
func TestEveryTemplateReferenceResolves(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatalf("NewTemplateRenderer: %v", err)
	}

	pages, err := pageTemplatePaths()
	if err != nil {
		t.Fatalf("pageTemplatePaths: %v", err)
	}
	if len(pages) == 0 {
		t.Fatal("no page templates were discovered")
	}

	shared := sharedTemplateFiles(t)

	for _, page := range pages {
		t.Run(page, func(t *testing.T) {
			set, ok := renderer.sets[page]
			if !ok {
				t.Fatalf("no template set was built for %s", page)
			}

			defined := make(map[string]bool)
			for _, tmpl := range set.Templates() {
				defined[tmpl.Name()] = true
			}

			for _, file := range append(append([]string{}, shared...), page) {
				content, err := templatesFS.ReadFile("template/" + file)
				if err != nil {
					t.Fatalf("read %s: %v", file, err)
				}
				for _, match := range templateRefPattern.FindAllStringSubmatch(string(content), -1) {
					if !defined[match[1]] {
						t.Errorf("%s references template %q, which no template in the %s set defines", file, match[1], page)
					}
				}
			}
		})
	}
}

func TestPublicNotificationMenuUsesOwnerScopedFallbackRoutes(t *testing.T) {
	content, err := templatesFS.ReadFile("template/partial/public/header.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		`headerData .User.ID false`,
		`/users/notifications/ws`,
		`/users/notifications/read-all`,
		`name="csrf_token" value="{{.CSRFToken}}"`,
		`/users/notifications/`,
		`admin-notification-view-all`,
	} {
		if !strings.Contains(string(content), required) {
			t.Errorf("public notification menu is missing %q", required)
		}
	}
}

func TestEmailVerificationConfirmationTemplateRendersCSRFForm(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	data := authLifecyclePageData{PageData: PageData{Title: "Email verification", CurrentPath: "/server/auth/verify/example-token", CSRFToken: "csrf-token"}, Token: "example-token"}
	if err := renderer.Render(response, "layout/public.tmpl", "auth/email_verification.tmpl", data); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	if !strings.Contains(body, "Confirm email address") || !strings.Contains(body, `name="csrf_token" value="csrf-token"`) {
		t.Fatalf("email verification template is missing its confirmation form: %s", body)
	}
}

func TestPublicNavigationMatchesMultiUserAndSingleLinkRules(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}

	render := func(data PageData) string {
		t.Helper()
		response := httptest.NewRecorder()
		page := HomeData{PageData: data}
		if err := renderer.Render(response, "layout/public.tmpl", "page/index.tmpl", page); err != nil {
			t.Fatal(err)
		}
		return response.Body.String()
	}

	tests := []struct {
		name          string
		data          PageData
		want          []string
		wantAbsent    []string
		wantLinkCount int
	}{
		{
			name:          "single-user homepage omits lone Home and drawer",
			data:          PageData{Active: "home"},
			want:          []string{`id="navigation"`},
			wantAbsent:    []string{`class="nav-item`, `id="nav-toggle"`, `id="nav-panel"`, `class="nav-overlay"`},
			wantLinkCount: 0,
		},
		{
			name:          "single-user subpage keeps inline Home without drawer",
			data:          PageData{Active: "help"},
			want:          []string{`>Home</a>`},
			wantAbsent:    []string{`id="nav-toggle"`, `id="nav-panel"`, `class="nav-overlay"`},
			wantLinkCount: 1,
		},
		{
			name:          "open registration adds Register to guest navigation",
			data:          PageData{MultiUser: true, RegistrationMode: "open", Active: "home"},
			want:          []string{`>Home</a>`, `>Login</a>`, `>Register</a>`, `id="nav-toggle"`, `id="nav-panel"`, `class="nav-overlay"`},
			wantLinkCount: 6,
		},
		{
			name:          "private registration omits Register",
			data:          PageData{MultiUser: true, RegistrationMode: "private", Active: "login"},
			want:          []string{`>Home</a>`, `>Login</a>`, `id="nav-panel"`},
			wantAbsent:    []string{`>Register</a>`},
			wantLinkCount: 4,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := render(tt.data)
			for _, value := range tt.want {
				if !strings.Contains(body, value) {
					t.Errorf("rendered page is missing %q", value)
				}
			}
			for _, value := range tt.wantAbsent {
				if strings.Contains(body, value) {
					t.Errorf("rendered page unexpectedly contains %q", value)
				}
			}
			if got := strings.Count(body, `class="nav-link"`); got != tt.wantLinkCount {
				t.Errorf("rendered nav link count = %d, want %d", got, tt.wantLinkCount)
			}
		})
	}
}

func TestDocumentationPageEmbedsInteractiveUIInPublicShell(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	data := documentationPageData{
		PageData:     PageData{Title: "API documentation", BaseURL: "/", SiteName: "TachyonCI"},
		ToolTitle:    "GraphiQL interface",
		DocumentHTML: `<!doctype html><html><head><title>Test UI</title></head><body><div id="interactive-test">GraphiQL test UI</div></body></html>`,
	}
	if err := renderer.Render(response, "layout/public.tmpl", "page/documentation.tmpl", data); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	for _, expected := range []string{
		`<header class="site-header">`, `<main id="main-content" class="site-main">`,
		`<footer class="site-footer">`, `<h1 class="page-title">API documentation</h1>`,
		`<h2 id="documentation-tool-title">GraphiQL interface</h2>`, `title="GraphiQL interface"`,
		`srcdoc=`, `interactive-test`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("documentation page is missing %q", expected)
		}
	}
}

func TestSharedBannerSlotFollowsSkipLinksAndRendersConsentOnlyWhenNeeded(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	page := HomeData{PageData: PageData{Title: "Home", CookieConsentEnabled: true, CookieConsentShowPreferences: true, ShowCookieConsent: true, CSRFToken: "csrf", CurrentPath: "/"}}
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/index.tmpl", page); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	firstSkip := strings.Index(body, `class="skip-link"`)
	if firstSkip < 0 {
		t.Fatal("first skip link was not rendered")
	}
	secondSkip := strings.Index(body[firstSkip+1:], `class="skip-link"`) + firstSkip + 1
	slot := strings.Index(body, `id="banner-dock"`)
	consent := strings.Index(body, `id="cookie-consent"`)
	if firstSkip < 0 || secondSkip <= firstSkip || slot <= secondSkip || consent <= slot {
		t.Fatal("cookie consent is not in the shared slot after both skip links")
	}
	for _, expected := range []string{`class="cookie-banner"`, `data-sold="false"`, `name="csrf_token" value="csrf"`, `name="choice" value="decline"`, `name="choice" value="accept"`, `data-js-cookie-preferences`, `href="/server/privacy#cookie-preferences"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("cookie banner is missing %q", expected)
		}
	}
	consentEnd := strings.Index(body[consent:], "</aside>")
	if consentEnd < 0 {
		t.Fatal("cookie banner is not closed")
	}
	if forms := formPattern.FindAllStringSubmatch(body[consent:consent+consentEnd], -1); len(forms) != 2 {
		t.Fatalf("cookie banner forms = %d, want one no-JavaScript form for each choice", len(forms))
	}
	page.ShowCookieConsent = false
	response = httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/index.tmpl", page); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(response.Body.String(), `id="cookie-consent"`) {
		t.Fatal("cookie consent banner rendered after consent was recorded")
	}
}

func TestCookiePreferenceDialogAndPrivacyFallbackRenderWithoutNestedForms(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	page := HomeData{PageData: PageData{
		Title: "Home", CookieConsentShowPreferences: true, CookiePreferences: true,
		CookieAnalytics: true, TrackingEnabled: true, DataSold: true, CSRFToken: "csrf",
		CurrentPath: "/", TrackingNoscriptHTML: "<noscript>tracking pixel</noscript>",
		PrivacySettings: config.PrivacyConfig{
			CookiePreferences: config.PrivacyCookieCategory{Enabled: true, Description: "Preference details."},
			CookieAnalytics:   config.PrivacyCookieCategory{Enabled: true, Description: "Analytics details."},
		},
	}}
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/index.tmpl", page); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	if strings.Count(body, `id="cookie-preferences"`) != 1 || !strings.Contains(body, `name="consent_preferences" checked`) || !strings.Contains(body, `name="consent_analytics" checked`) || !strings.Contains(body, `name="ccpa_opt_out"`) {
		t.Fatalf("preference dialog is missing configured cookie choices: %s", body)
	}
	preferenceFormStart := strings.Index(body, `<form id="cookie-preferences"`)
	if preferenceFormStart < 0 {
		t.Fatal("preference dialog form is missing")
	}
	preferenceFormOpenEnd := strings.Index(body[preferenceFormStart:], ">")
	preferenceFormEnd := strings.Index(body[preferenceFormStart:], `</form>`)
	if preferenceFormOpenEnd < 0 || preferenceFormEnd < 0 || strings.Contains(body[preferenceFormStart+preferenceFormOpenEnd+1:preferenceFormStart+preferenceFormEnd], "<form") || !strings.Contains(body, `<form method="dialog">`) {
		t.Fatal("preference dialog forms are nested or the native close form is missing")
	}
	toast := strings.Index(body, `id="toast-container"`)
	dialog := strings.Index(body, `id="cookie-preferences-modal"`)
	noscript := strings.Index(body, "<noscript>tracking pixel</noscript>")
	script := strings.LastIndex(body, "<script")
	if toast < 0 || toast >= dialog || dialog >= noscript || noscript >= script {
		t.Fatal("toast, dialog, tracking noscript, and script are not in AI.md body order")
	}
	if strings.Contains(body, "<noscript>tracking pixel</noscript></div>") {
		t.Fatal("tracking noscript is inside the banner dock")
	}

	privacy := PageData{Title: "Privacy", Lang: "en", CSRFToken: "csrf", CookiePreferences: true, CookieAnalytics: true, TrackingEnabled: true, DataSold: true, CCPAOptOut: true, IsPrivacyPage: true, PrivacySettings: page.PrivacySettings}
	response = httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/privacy.tmpl", privacy); err != nil {
		t.Fatal(err)
	}
	body = response.Body.String()
	if strings.Count(body, `id="cookie-preferences"`) != 1 || !strings.Contains(body, `name="return_to" value="/server/privacy#cookie-preferences"`) || !strings.Contains(body, `name="ccpa_opt_out" checked`) || strings.Contains(body, `id="cookie-preferences-modal"`) {
		t.Fatalf("privacy page does not provide the standalone preference form: %s", body)
	}
}

func TestSharedLayoutsExposeTranslatedUpdateBannerLabelsAndMainClass(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, layout := range []string{"layout/public.tmpl", "layout/admin.tmpl"} {
		t.Run(layout, func(t *testing.T) {
			response := httptest.NewRecorder()
			page := HomeData{PageData: PageData{Title: "Home", Lang: "fr"}}
			if err := renderer.Render(response, layout, "page/index.tmpl", page); err != nil {
				t.Fatal(err)
			}
			body := response.Body.String()
			expectedValues := []string{`id="banner-dock"`, `data-update-available="Une nouvelle version est disponible."`, `data-update-now="Mettre à jour"`, `data-update-later="Plus tard"`, `class="site-main"`}
			expectedValues = append(expectedValues, `aria-label="Notifications"`)
			for _, expected := range expectedValues {
				if !strings.Contains(body, expected) {
					t.Errorf("%s is missing %q", layout, expected)
				}
			}
		})
	}
}

func TestHelpPageHasStaticInstallGuideAndHelpOnlyAction(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	page := PageData{Title: "Help", Lang: "en", APIVersion: "v1"}
	if err := renderer.Render(response, "layout/public.tmpl", "page/help.tmpl", page); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	install := strings.Index(body, `id="install"`)
	moreHelp := strings.Index(body, `id="more-help"`)
	if install < 0 || moreHelp <= install {
		t.Fatal("install guide is missing or does not precede More help")
	}
	for _, expected := range []string{`class="section-card install-card" id="install"`, `data-install-action hidden`, "Authorization: Bearer {token}", "Chrome and Edge", "Safari on iOS", "Safari on macOS", "Firefox on Android", "Firefox on desktop"} {
		if !strings.Contains(body, expected) {
			t.Errorf("help page is missing install guide content %q", expected)
		}
	}
	if strings.Contains(body, "YOUR_API_TOKEN") {
		t.Fatal("help page uses a token-shaped placeholder instead of the literal {token} reference")
	}
	pages, err := pageTemplatePaths()
	if err != nil {
		t.Fatal(err)
	}
	for _, templatePath := range pages {
		source, err := templatesFS.ReadFile("template/" + templatePath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(source), "data-install-action") && templatePath != "page/help.tmpl" {
			t.Errorf("install action appears outside the Help page in %s", templatePath)
		}
	}
}

func TestRegisteredPublicHubSubpagesRenderOneBreadcrumbToTheirHub(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		template string
		data     any
		hub      string
	}{
		{
			name:     "preferences sync",
			template: "page/preferences_sync.tmpl",
			data: struct {
				PageData
				Sync            struct{ URL, Code string }
				ConsentRequired bool
			}{PageData: PageData{Lang: "en"}},
			hub: "/server/preferences",
		},
		{
			name:     "MCP help",
			template: "page/help_mcp.tmpl",
			data: struct {
				PageData
				Endpoint    string
				Tools       []struct{ Name, DescriptionHTML string }
				ProjectHTML htmltemplate.HTML
				APIVersion  string
			}{PageData: PageData{Lang: "en"}},
			hub: "/server/help",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			if err := renderer.Render(response, "layout/public.tmpl", test.template, test.data); err != nil {
				t.Fatalf("render page: %v", err)
			}
			body := response.Body.String()
			breadcrumb := `<nav class="breadcrumb"`
			if count := strings.Count(body, breadcrumb); count != 1 {
				t.Fatalf("rendered page has %d breadcrumbs, want exactly one", count)
			}
			breadcrumbStart := strings.Index(body, breadcrumb)
			headingStart := strings.Index(body, `<h1 class="page-title">`)
			if breadcrumbStart < 0 || headingStart <= breadcrumbStart {
				t.Fatal("breadcrumb does not appear above the page heading")
			}
			if !strings.Contains(body[breadcrumbStart:headingStart], `href="`+test.hub+`"`) {
				t.Errorf("breadcrumb does not link to hub %q", test.hub)
			}
		})
	}
}

func TestHelpPageIncludesProjectGuidanceAndConditionalOverlayAccess(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	page := PageData{Title: "Help", Lang: "en", APIVersion: "v1"}
	page.TorEnabled = true
	page.TorRunning = true
	page.TorExpose = true
	page.OnionAddress = "service.onion"
	page.I2PEnabled = true
	page.I2PRunning = true
	page.I2PAddress = "service.b32.i2p"
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/help.tmpl", page); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	for _, expected := range []string{
		"id=\"help-started\"", "${TACHYONCI_URL}/api/v1/server/healthz",
		"${TACHYONCI_TOKEN}", "id=\"help-api-docs\"", "/server/docs/graphql",
		"id=\"tor-access\"", "service.onion", "id=\"i2p-access\"", "service.b32.i2p",
		"id=\"help-faq\"", "id=\"help-troubleshooting\"", "401: Unauthorized", "403: Forbidden",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("help page is missing required content %q", expected)
		}
	}
	page.TorExpose = false
	page.I2PRunning = false
	response = httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/help.tmpl", page); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(response.Body.String(), `id="tor-access"`) || strings.Contains(response.Body.String(), `id="i2p-access"`) {
		t.Fatal("help page exposed an unavailable overlay address")
	}
}

func TestDefaultTermsRenderSeparateRequiredSections(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/terms.tmpl", PageData{Title: "Terms", Lang: "en", SiteName: "TachyonCI"}); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	for _, id := range []string{"terms-acceptance", "terms-account", "terms-use", "terms-content", "terms-termination", "terms-liability", "terms-changes", "terms-law"} {
		if !strings.Contains(body, `id="`+id+`"`) {
			t.Errorf("default terms page is missing section %q", id)
		}
	}
	for _, heading := range []string{`<h2 id="terms-account">Account terms</h2>`, `<h2 id="terms-content">Content</h2>`, `<h2 id="terms-changes">Changes</h2>`, `<h2 id="terms-law">Governing law</h2>`} {
		if !strings.Contains(body, heading) {
			t.Errorf("default terms page is missing distinct section heading %q", heading)
		}
	}
}

func TestSharedLayoutsRenderAccessibleToastRegionWithConfiguredDefaultDurations(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, layout := range []string{"layout/public.tmpl", "layout/admin.tmpl"} {
		t.Run(layout, func(t *testing.T) {
			response := httptest.NewRecorder()
			if err := renderer.Render(response, layout, "page/index.tmpl", HomeData{PageData: PageData{Title: "Home", ToastDuration: 3, ToastWarningDuration: 5}}); err != nil {
				t.Fatal(err)
			}
			body := response.Body.String()
			for _, attribute := range []string{`id="toast-container"`, `role="status"`, `aria-label="Notifications"`, `data-toast-duration="3"`, `data-toast-warning-duration="5"`} {
				if !strings.Contains(body, attribute) {
					t.Errorf("%s is missing toast region attribute %s", layout, attribute)
				}
			}
		})
	}
}

func TestRenderedPublicAndAdminLayoutsExposeTheirOwnAccessibleShells(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		layout     string
		page       PageData
		navigation string
		target     string
	}{
		{
			name:       "public",
			layout:     "layout/public.tmpl",
			page:       PageData{Title: "Home", Lang: "en", Dir: "ltr", SiteName: "TachyonCI", AdminPath: "administration", Theme: "dark", ThemeNext: "light"},
			navigation: `id="navigation"`,
			target:     "navigation",
		},
		{
			name:       "admin",
			layout:     "layout/admin.tmpl",
			page:       PageData{Title: "Home", Lang: "en", Dir: "ltr", SiteName: "TachyonCI", AdminPath: "administration", Theme: "dark"},
			navigation: `id="admin-nav"`,
			target:     "admin-nav",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			if err := renderer.Render(response, test.layout, "page/index.tmpl", HomeData{PageData: test.page}); err != nil {
				t.Fatalf("render layout: %v", err)
			}
			body := response.Body.String()
			if got := strings.Count(body, `<main id="main-content" class="site-main">`); got != 1 {
				t.Errorf("rendered shell has %d main landmarks, want one", got)
			}
			if got := strings.Count(body, `class="page-title"`); got != 1 {
				t.Errorf("rendered page has %d page-title headings, want one", got)
			}
			mainSkip := strings.Index(body, `href="#main-content"`)
			navigationSkip := strings.Index(body, `href="#`+test.target+`"`)
			if mainSkip < 0 || navigationSkip <= mainSkip {
				t.Error("main and navigation skip links are missing or out of order")
			}
			if !strings.Contains(body, test.navigation) {
				t.Errorf("rendered shell is missing navigation target %s", test.navigation)
			}
			if strings.Count(body, `<footer`) != 1 {
				t.Errorf("rendered shell has %d footer landmarks, want one", strings.Count(body, `<footer`))
			}
			if test.name == "admin" {
				if strings.Contains(body, `class="site-header"`) || strings.Contains(body, `class="site-footer"`) {
					t.Error("admin shell rendered public chrome")
				}
				if !strings.Contains(body, `<nav id="admin-nav"`) || !strings.Contains(body, `aria-label=`) {
					t.Error("admin shell is missing its labelled navigation landmark")
				}
			} else if !strings.Contains(body, `<header class="site-header">`) || !strings.Contains(body, `<footer class="site-footer">`) {
				t.Error("public shell is missing its public header or footer")
			}
		})
	}
}

// TestEachPageOwnsItsContentBlock guards the per-page template sets. Every page
// defines a block named "content", so a renderer that parsed all pages into one
// namespace would silently serve the last-parsed page's body for every route.
func TestEachPageOwnsItsContentBlock(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatalf("NewTemplateRenderer: %v", err)
	}

	pages, err := pageTemplatePaths()
	if err != nil {
		t.Fatalf("pageTemplatePaths: %v", err)
	}

	for _, page := range pages {
		t.Run(page, func(t *testing.T) {
			set := renderer.sets[page]
			if set == nil {
				t.Fatalf("no template set was built for %s", page)
			}

			content := set.Lookup("content")
			if content == nil || content.Tree == nil {
				t.Fatalf("%s does not define a content block", page)
			}

			source, err := templatesFS.ReadFile("template/" + page)
			if err != nil {
				t.Fatalf("read %s: %v", page, err)
			}

			// The content block registered in this set must have come from
			// this page's own file, not from another page parsed alongside it
			body := content.Tree.Root.String()
			if marker := firstMarkup(string(source)); marker != "" && !strings.Contains(body, marker) {
				t.Errorf("the content block in the %s set does not come from %s (missing %q)", page, page, marker)
			}
		})
	}
}

// firstMarkup returns the first non-blank, non-action line of a page template,
// used as a fingerprint identifying which file a content block came from.
func firstMarkup(source string) string {
	for _, line := range strings.Split(source, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "{{") {
			continue
		}
		return line
	}
	return ""
}

// staticRefPattern matches every /static/... asset URL referenced by a
// template.
var staticRefPattern = regexp.MustCompile(`["'](/static/[^"'?#]+)`)

// assetHelperPattern matches the shared `asset` helper's source paths.
var assetHelperPattern = regexp.MustCompile(`{{\s*asset\s+"([^"?#]+)`)

// TestStaticAssetsResolve checks that every asset a template links to exists in
// the embedded filesystem at the path the static file server will look it up
// under. A mismatch between the embed root and the stripped request prefix
// makes every stylesheet and script 404 without failing the build.
func TestStaticAssetsResolve(t *testing.T) {
	pages, err := pageTemplatePaths()
	if err != nil {
		t.Fatalf("pageTemplatePaths: %v", err)
	}

	seen := make(map[string]bool)
	for _, file := range append(sharedTemplateFiles(t), pages...) {
		content, err := templatesFS.ReadFile("template/" + file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		for _, match := range staticRefPattern.FindAllStringSubmatch(string(content), -1) {
			ref := strings.TrimPrefix(match[1], "/static/")
			if ref == "css/runtime.css" {
				continue
			}
			if err := checkEmbeddedStaticAsset(file, ref, seen); err != nil {
				t.Error(err)
			}
		}
		for _, match := range assetHelperPattern.FindAllStringSubmatch(string(content), -1) {
			if err := checkEmbeddedStaticAsset(file, match[1], seen); err != nil {
				t.Error(err)
			}
		}
	}

	if len(seen) == 0 {
		t.Fatal("no static asset references were found in the templates")
	}
	for _, ref := range []string{"js/app.js"} {
		if err := checkEmbeddedStaticAsset("admin/email_templates.tmpl", ref, seen); err != nil {
			t.Error(err)
		}
	}
}

func checkEmbeddedStaticAsset(file, ref string, seen map[string]bool) error {
	if seen[ref] {
		return nil
	}
	seen[ref] = true
	if _, err := fs.Stat(staticRoot, ref); err != nil {
		return fmt.Errorf("%s references %s, which does not exist in the embedded static tree: %w", file, ref, err)
	}
	return nil
}

// TestRenderSettingsPage renders the admin settings page against the same
// typed view-model the handler builds. The page previously received an
// untyped map whose keys did not match the fields the template read, so it
// returned 500 on every request without failing the build.
func TestRenderSettingsPage(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatalf("NewTemplateRenderer: %v", err)
	}

	data := adminServerSettingsPageData{
		PageData: PageData{
			Title: "Settings", SiteName: "TachyonCI", Description: "Builds software safely.", TitleSeparator: " | ",
			Keywords: "ci, automation", SEOAuthor: "Example Org", MetaTags: map[string]string{"color-scheme": "dark & light"},
			CanonicalURL: "https://example.test/settings", OpenGraphEnabled: true, OpenGraphType: "website", OpenGraphSiteName: "TachyonCI",
			TwitterEnabled: true, TwitterCard: "summary_large_image", TwitterCreator: "@example",
			NoIndex: true, AdminPath: "administration", APIVersion: "v1",
		},
		Settings: adminServerSettings{Port: "8080", Mode: "production", FQDN: "ci.example.com", Address: "[::]", Daemonize: true, PID: true},
		Config: SettingsView{
			Server: SettingsServerView{
				Title:      "TachyonCI",
				FQDN:       "ci.example.com",
				Port:       8080,
				Address:    "[::]",
				Mode:       "production",
				AdminPath:  "administration",
				APIVersion: "v1",
				SSL:        SettingsSSLView{Enabled: true, MinVersion: "TLS1.2"},
				Database:   SettingsDatabaseView{Driver: "sqlite", MaxConns: 25, MaxIdleConn: 5},
			},
			Web: SettingsWebView{CORS: "*", CookieConsentEnabled: true},
		},
	}

	rec := httptest.NewRecorder()
	if err := renderer.Render(rec, "layout/admin.tmpl", "admin/settings.tmpl", data); err != nil {
		t.Fatalf("Render(admin/settings.tmpl): %v", err)
	}

	body := rec.Body.String()
	for _, want := range []string{
		"ci.example.com", "administration", "TLS1.2", "sqlite", `<title>Settings | TachyonCI</title>`,
		`<meta name="description" content="Builds software safely.">`,
		`<meta name="keywords" content="ci, automation">`, `<meta name="author" content="Example Org">`,
		`<meta name="color-scheme" content="dark &amp; light">`, `<link rel="canonical" href="https://example.test/settings">`,
		`<meta property="og:type" content="website">`, `<meta name="twitter:creator" content="@example">`,
		`<meta name="robots" content="noindex,nofollow">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered settings page is missing %q", want)
		}
	}
}

// TestRenderUnknownPageFails ensures a mistyped page name is reported rather
// than silently rendering an empty body.
func TestRenderUnknownPageFails(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatalf("NewTemplateRenderer: %v", err)
	}

	rec := httptest.NewRecorder()
	if err := renderer.Render(rec, "layout/public.tmpl", "page/does-not-exist.tmpl", PageData{}); err == nil {
		t.Fatal("Render accepted an unknown page template")
	}
}

// TestNoInlineEventHandlers keeps the templates compatible with the nonce CSP,
// which allows neither inline event handlers nor eval.
func TestNoInlineEventHandlers(t *testing.T) {
	pages, err := pageTemplatePaths()
	if err != nil {
		t.Fatalf("pageTemplatePaths: %v", err)
	}

	files := append(sharedTemplateFiles(t), pages...)
	for _, file := range files {
		content, err := templatesFS.ReadFile("template/" + file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		for _, attr := range []string{"onclick=", "onchange=", "onsubmit=", "onkeypress=", "onkeydown=", "onload="} {
			if strings.Contains(string(content), attr) {
				t.Errorf("%s contains inline handler %q, which the CSP blocks", file, attr)
			}
		}
	}
}

func TestTemplatesFollowNoInlineStyleAndFormMethodRules(t *testing.T) {
	files := append(sharedTemplateFiles(t), mustPageTemplatePaths(t)...)
	for _, file := range files {
		content, err := templatesFS.ReadFile("template/" + file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		source := string(content)
		if attributePattern.Match(content) {
			t.Errorf("%s contains an inline style attribute", file)
		}
		if strings.Contains(strings.ToLower(source), "<style") {
			t.Errorf("%s contains an inline style element", file)
		}
		for _, match := range formPattern.FindAllStringSubmatch(source, -1) {
			isPost := regexp.MustCompile(`(?i)\bmethod\s*=\s*["']post["']`).MatchString(match[1])
			isGet := regexp.MustCompile(`(?i)\bmethod\s*=\s*["']get["']`).MatchString(match[1])
			isDialog := regexp.MustCompile(`(?i)\bmethod\s*=\s*["']dialog["']`).MatchString(match[1])
			if !isPost && !isGet && !isDialog {
				t.Errorf("%s has a form without an explicit GET, POST, or dialog method", file)
			}
			setupTokenEntry := file == "page/setup.tmpl" && strings.Contains(match[1], `id="setup-token-form"`) && strings.Contains(match[2], `name="setup_token"`)
			if isPost && !setupTokenEntry && !strings.Contains(strings.ToLower(match[2]), `name="csrf_token"`) {
				t.Errorf("%s has a POST form without a CSRF token", file)
			}
		}
	}
}

func TestPublicHeaderDoesNotLinkToAdminRoutes(t *testing.T) {
	publicHeader, err := templatesFS.ReadFile("template/partial/public/header.tmpl")
	if err != nil {
		t.Fatalf("read public header template: %v", err)
	}
	if strings.Contains(string(publicHeader), `href="/server/{{.AdminPath}}`) {
		t.Fatal("public header links to the private administrator route tree")
	}

	adminHeader, err := templatesFS.ReadFile("template/partial/admin/header.tmpl")
	if err != nil {
		t.Fatalf("read admin header template: %v", err)
	}
	if !strings.Contains(string(adminHeader), `href="{{ path "/server/" .AdminPath "/" .User.Username "/profile" }}"`) {
		t.Fatal("admin header does not link to the signed-in administrator profile")
	}
}

func TestAdminNavigationScrimDoesNotUseProhibitedARIA(t *testing.T) {
	adminLayout, err := templatesFS.ReadFile("template/layout/admin.tmpl")
	if err != nil {
		t.Fatalf("read admin layout template: %v", err)
	}
	if regexp.MustCompile(`(?i)<label\b[^>]*\baria-label\s*=`).Match(adminLayout) {
		t.Fatal("admin navigation label uses prohibited aria-label")
	}
}

func TestPublicHeaderThemeToggleAndProfileAvatarFollowHeaderContract(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatalf("NewTemplateRenderer: %v", err)
	}
	render := func(page PageData) string {
		t.Helper()
		response := httptest.NewRecorder()
		if err := renderer.Render(response, "layout/public.tmpl", "page/index.tmpl", HomeData{PageData: page}); err != nil {
			t.Fatalf("Render: %v", err)
		}
		return response.Body.String()
	}

	guest := render(PageData{Title: "Home", Lang: "en", MultiUser: true, RegistrationMode: "private", CSRFToken: "csrf", Theme: "dark", ThemeNext: "light"})
	themeFormStart := strings.Index(guest, `<form action="/server/preferences" method="post" class="theme-toggle-form">`)
	if themeFormStart < 0 {
		t.Fatal("guest header does not expose one theme toggle form")
	}
	themeFormEnd := strings.Index(guest[themeFormStart:], `</form>`)
	if strings.Count(guest, `class="theme-toggle-form"`) != 1 || themeFormEnd < 0 {
		t.Fatal("guest header does not expose one theme toggle form")
	}
	themeForm := guest[themeFormStart : themeFormStart+themeFormEnd]
	if strings.Count(themeForm, `name="csrf_token"`) != 1 || strings.Count(themeForm, `name="theme"`) != 1 || strings.Contains(themeForm, `name="theme_toggle"`) || strings.Contains(themeForm, `name="return_to"`) {
		t.Fatal("theme toggle must submit exactly csrf_token and theme")
	}
	if !strings.Contains(themeForm, `name="csrf_token" value="csrf"`) || !strings.Contains(themeForm, `name="theme" value="light"`) {
		t.Fatal("guest header does not expose one CSRF-protected theme toggle")
	}
	if strings.Contains(guest, `class="nav-toggle" aria-label=`) || strings.Contains(guest, `class="nav-close" aria-label=`) || strings.Contains(guest, `class="nav-overlay" aria-label=`) {
		t.Fatal("public navigation label carries a prohibited aria-label")
	}

	preferences := render(PageData{Title: "Preferences", Lang: "en", CurrentPath: "/server/preferences", CSRFToken: "csrf", Theme: "dark", ThemeNext: "light"})
	if strings.Contains(preferences, `class="theme-toggle-form"`) {
		t.Fatal("preferences page duplicates its theme control in the header")
	}

	profile := render(PageData{Title: "Home", Lang: "en", MultiUser: true, CurrentPath: "/", CSRFToken: "csrf", Theme: "dark", ThemeNext: "light", User: &UserContext{Username: "ada", AvatarURL: "/uploads/avatars/ada.png"}})
	for _, expected := range []string{`src="/uploads/avatars/ada.png" alt="ada" class="avatar" width="32" height="32"`, `class="dropdown-arrow"`, `href="/users/settings"`, `href="/users/security"`, `href="/users/tokens"`} {
		if !strings.Contains(profile, expected) {
			t.Errorf("profile header is missing %q", expected)
		}
	}
	detailsEnd := strings.Index(profile, `</details>`)
	profileThemeFormStart := strings.Index(profile, `class="theme-toggle-form"`)
	if detailsEnd < 0 || profileThemeFormStart <= detailsEnd {
		t.Fatal("signed-in theme toggle must follow the profile menu")
	}
	if strings.Contains(profile[:detailsEnd], `class="theme-toggle-form"`) {
		t.Fatal("profile dropdown contains the theme toggle")
	}

	profilePreferences := render(PageData{Title: "Preferences", Lang: "en", MultiUser: true, CurrentPath: "/server/preferences", User: &UserContext{Username: "ada", AvatarURL: "/avatar.png"}})
	if strings.Contains(profilePreferences, `class="theme-toggle-form"`) {
		t.Fatal("signed-in preferences page duplicates its theme control in the header")
	}
}

func TestPublicHeaderCustomFragmentIsLastHeaderChild(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatalf("NewTemplateRenderer: %v", err)
	}
	page := HomeData{PageData: PageData{
		Title: "Home", Lang: "en", HeaderCustomHTML: htmltemplate.HTML(`<span id="operator-header-fragment">Operator note</span>`),
	}}
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/index.tmpl", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := response.Body.String()
	headerStart := strings.Index(body, `<header class="site-header">`)
	if headerStart < 0 {
		t.Fatal("rendered page has no site header")
	}
	headerEnd := strings.Index(body[headerStart:], `</header>`)
	if headerEnd < 0 {
		t.Fatal("rendered page has no complete site header")
	}
	header := body[headerStart : headerStart+headerEnd+len(`</header>`)]
	headerContents := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(header), `</header>`))
	if !strings.HasSuffix(headerContents, `<span id="operator-header-fragment">Operator note</span>`) {
		t.Fatalf("operator header fragment is not the final header child: %s", header)
	}
}

func TestPublicShellKeepsOneMainAndPlacesDrawerControlsBesideChrome(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	page := HomeData{PageData: PageData{
		Title: "Home", Lang: "en", Dir: "ltr", Theme: "dark", MultiUser: true,
		PageClass: "page-home", CurrentPath: "/", CSRFToken: "csrf", ThemeNext: "light",
	}}
	if err := renderer.Render(response, "layout/public.tmpl", "page/index.tmpl", page); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	if strings.Count(body, `<main id="main-content" class="site-main">`) != 1 {
		t.Fatalf("public shell must render exactly one canonical main element: %s", body)
	}
	if !strings.Contains(body, `<body class="page-home">`) {
		t.Fatalf("page hook was not placed on body: %s", body)
	}
	checkbox := strings.Index(body, `id="nav-toggle"`)
	header := strings.Index(body, `<header class="site-header">`)
	main := strings.Index(body, `<main id="main-content"`)
	footer := strings.Index(body, `<footer class="site-footer">`)
	drawer := strings.Index(body, `id="nav-panel"`)
	if checkbox < 0 || header <= checkbox || main <= header || footer <= main || drawer <= footer {
		t.Fatalf("drawer checkbox, header, main, footer, and drawer are not ordered as body siblings: %s", body)
	}
	headerEnd := strings.Index(body[header:], `</header>`)
	if headerEnd < 0 || strings.Contains(body[header:header+headerEnd], `id="nav-toggle"`) {
		t.Fatal("navigation checkbox must be a body sibling, outside the site header")
	}
}

func TestPublicThemeToggleUsesLocalizedModeNames(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		mode string
		name string
	}{
		{mode: "dark", name: "Dark"},
		{mode: "light", name: "Light"},
		{mode: "auto", name: "Automatic"},
	} {
		t.Run(test.mode, func(t *testing.T) {
			page := HomeData{PageData: PageData{
				Title: "Home", Lang: "en", Dir: "ltr", Theme: test.mode, ThemeNext: "light", CurrentPath: "/", CSRFToken: "csrf",
			}}
			response := httptest.NewRecorder()
			if err := renderer.Render(response, "layout/public.tmpl", "page/index.tmpl", page); err != nil {
				t.Fatal(err)
			}
			want := `aria-label="Switch theme to ` + test.name + `"`
			if !strings.Contains(response.Body.String(), want) {
				t.Errorf("theme toggle does not use the translated %s mode name", test.mode)
			}
		})
	}
}

func TestPublicDrawerCSSRequiresCheckedCheckboxAndUsesSafeAreaInsets(t *testing.T) {
	css, err := staticFS.ReadFile("static/css/public.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		`.nav-checkbox:checked ~ .nav-panel`,
		`padding-block-start: calc(var(--space-8) + env(safe-area-inset-top))`,
		`padding-inline: calc(var(--space-4) + max(env(safe-area-inset-left), env(safe-area-inset-right)))`,
		`padding-block-end: calc(var(--space-4) + env(safe-area-inset-bottom))`,
	} {
		if !strings.Contains(string(css), required) {
			t.Errorf("public drawer CSS is missing %q", required)
		}
	}
	if strings.Contains(string(css), `.nav-checkbox ~ .nav-panel`) {
		t.Fatal("desktop nav drawer must stay hidden until the checkbox is checked")
	}
}

func TestPublicFooterCustomizationExtendsRequiredBranding(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	page := HomeData{PageData: PageData{
		Lang: "en", Version: "1.2.3", FooterCustomHTML: htmltemplate.HTML(`<p>Operator <strong>note</strong></p>`),
	}}
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/index.tmpl", page); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	custom := strings.Index(body, `<p>Operator <strong>note</strong></p>`)
	footer := strings.Index(body, `<footer class="site-footer">`)
	links := strings.Index(body, `class="footer-links"`)
	branding := strings.Index(body, `class="footer-branding"`)
	if custom <= footer || links <= custom || branding <= links || !strings.Contains(body, `>1.2.3</span>`) || strings.Contains(body, `&lt;p&gt;Operator`) {
		t.Fatalf("custom footer content must precede the complete built-in footer rows: %s", body)
	}
}

func TestTemplateSameOriginURLsUsePathHelper(t *testing.T) {
	rootURL := regexp.MustCompile(`(?i)(?:href|src|action|poster|data-url|data-href|data-src)\s*=\s*["']/`)
	err := fs.WalkDir(templatesFS, "template", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(name, ".tmpl") {
			return nil
		}
		source, err := templatesFS.ReadFile(name)
		if err != nil {
			return err
		}
		if rootURL.Match(source) {
			t.Errorf("%s contains a hardcoded root-relative URL; use the path template helper", name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestServerPageTemplatesUseTheSharedPageTitle(t *testing.T) {
	pages, err := pageTemplatePaths()
	if err != nil {
		t.Fatalf("pageTemplatePaths: %v", err)
	}
	for _, page := range pages {
		if page == "page/index.tmpl" {
			continue
		}
		source, err := templatesFS.ReadFile("template/" + page)
		if err != nil {
			t.Fatalf("read %s: %v", page, err)
		}
		if !strings.Contains(string(source), `class="page-title"`) {
			t.Errorf("%s does not mark its page heading with .page-title", page)
		}
	}
}

func TestAuthenticationPagesUsePageHeadersAndLabeledCards(t *testing.T) {
	pages := []string{
		"auth/passkey_setup.tmpl",
		"auth/email_verification.tmpl",
		"auth/account_activation.tmpl",
		"auth/user_totp_login.tmpl",
		"auth/auth_2fa.tmpl",
		"auth/password_change_required.tmpl",
		"auth/login.tmpl",
		"auth/password_reset.tmpl",
		"auth/password_forgot.tmpl",
		"auth/register.tmpl",
	}
	cardHeading := regexp.MustCompile(`(?s)<section class="section-card" aria-labelledby="([^"]+)"[^>]*>\s*<h2 id="([^"]+)"`)
	for _, page := range pages {
		t.Run(page, func(t *testing.T) {
			source, err := templatesFS.ReadFile("template/" + page)
			if err != nil {
				t.Fatal(err)
			}
			markup := string(source)
			headerStart := strings.Index(markup, `<header class="page-header">`)
			heading := strings.Index(markup, `class="page-title"`)
			if headerStart < 0 || heading < headerStart {
				t.Fatal("page title is not inside the shared page header")
			}
			headerEnd := strings.Index(markup[headerStart:], `</header>`)
			cardStart := strings.Index(markup, `<section class="section-card"`)
			if headerEnd < 0 || cardStart < headerStart+headerEnd {
				t.Fatal("content card appears before the page header closes")
			}
			if strings.Count(markup, `<h1`) != 1 {
				t.Fatalf("page has %d h1 elements, want exactly one", strings.Count(markup, `<h1`))
			}
			cards := cardHeading.FindAllStringSubmatch(markup, -1)
			if len(cards) == 0 {
				t.Fatal("page has no section card with a directly associated h2")
			}
			for _, card := range cards {
				if card[1] != card[2] {
					t.Errorf("section aria-labelledby=%q does not match its h2 id=%q", card[1], card[2])
				}
			}
		})
	}
}

func TestAgentAndTokenAdminCardsUseLabeledH2Headings(t *testing.T) {
	for _, page := range []string{"admin/agents.tmpl", "admin/tokens.tmpl"} {
		t.Run(page, func(t *testing.T) {
			source, err := templatesFS.ReadFile("template/" + page)
			if err != nil {
				t.Fatal(err)
			}
			markup := string(source)
			for _, id := range regexp.MustCompile(`aria-labelledby="([^"]+)"`).FindAllStringSubmatch(markup, -1) {
				if !strings.Contains(markup, `<h2 id="`+id[1]+`"`) {
					t.Errorf("card labelled by %q has no matching h2", id[1])
				}
			}
			if strings.Contains(markup, `<h3 id="agent-`) {
				t.Error("agent detail cards must use h2 headings")
			}
		})
	}
}

func TestHomepageUsesTheDeclaredLinkedItemsAndSharedComponents(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	data := HomeData{
		PageData: PageData{
			Title: "TachyonCI", SiteName: "TachyonCI", Tagline: "CI/CD Application Server for Continuous Integration",
			PageClass: "page-home", Lang: "en", Dir: "ltr", Theme: "dark",
		},
		Sections: []HomeSection{{
			ID: "explore", Title: "Explore TachyonCI",
			Items: []HomeItem{
				{ID: "about", Label: "About TachyonCI", Description: "Learn about TachyonCI.", URL: "/server/about"},
				{ID: "help", Label: "Help and documentation", Description: "Find operator help.", URL: "/server/help"},
			},
		}},
	}
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/index.tmpl", data); err != nil {
		t.Fatalf("render homepage: %v", err)
	}
	body := response.Body.String()
	for _, required := range []string{
		`<body class="page-home">`,
		`<main id="main-content" class="site-main">`,
		`<header class="page-header page-header--hero text-center stack">`,
		`<h1 class="page-title">TachyonCI</h1>`,
		`id="homepage-section-explore"`,
		`id="homepage-item-explore-about" href="/server/about"`,
		`id="homepage-item-explore-help" href="/server/help"`,
	} {
		if !strings.Contains(body, required) {
			t.Errorf("homepage is missing %q: %s", required, body)
		}
	}
	for _, forbidden := range []string{"features-grid", "feature-card", "stats-section", "stat-value", "Admin Panel"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("homepage contains forbidden content %q", forbidden)
		}
	}
	if strings.Contains(body, `class="section-card stack"`) {
		t.Error("homepage wraps a declared section in a card")
	}
	if !strings.Contains(body, `<li class="hub-item">`) {
		t.Error("homepage feature links do not use the shared hub-item component")
	}
}

func TestCopiedTokenFieldsUseTheScrollBoxClass(t *testing.T) {
	for file, fields := range map[string][]string{
		"admin/tokens.tmpl":        {"issued-admin-token"},
		"page/setup.tmpl":          {"setup-generated-password", "setup-api-token"},
		"page/setup_complete.tmpl": {"setup-api-token"},
	} {
		source, err := templatesFS.ReadFile("template/" + file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		for _, id := range fields {
			if !strings.Contains(string(source), `class="input api-token copy-value" id="`+id+`"`) {
				t.Errorf("%s field %q does not use the copy-value scroll-box class", file, id)
			}
			if !strings.Contains(string(source), `data-copy-target="`+id+`"`) {
				t.Errorf("%s field %q does not have its matching copy action", file, id)
			}
			if !strings.Contains(string(source), `data-js-copy data-copy-target="`+id+`"`) {
				t.Errorf("%s field %q does not use the data-js-copy hook", file, id)
			}
		}
	}
}

func TestTemplatesAndGlobalScriptUseDataJSHooks(t *testing.T) {
	err := fs.WalkDir(templatesFS, ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		data, err := templatesFS.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), "data-action=") {
			t.Errorf("%s uses the unrecognized data-action hook", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk embedded templates: %v", err)
	}

	data, err := staticFS.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)
	if strings.Contains(script, "[data-action]") || strings.Contains(script, "dataset.action") || !strings.Contains(script, "[data-js-action]") || !strings.Contains(script, "dataset.jsAction") {
		t.Fatal("the global script does not dispatch the declared data-js-action hook")
	}
}

func TestSetupCompletePageUsesRequestedLocale(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	data := struct {
		PageData
		APIToken string
	}{PageData: PageData{Lang: "fr", Dir: "ltr", SiteName: "TachyonCI", Theme: "dark", AdminPath: "administration"}, APIToken: "adm_example"}
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/setup_complete.tmpl", data); err != nil {
		t.Fatalf("render setup completion page: %v", err)
	}
	for _, want := range []string{"Configuration terminée", "Jeton API administrateur", "Copier le jeton", "Accéder au tableau de bord du serveur"} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("localized setup completion page is missing %q", want)
		}
	}
}

func TestPasswordInputsDoNotUsePlaceholders(t *testing.T) {
	passwordInput := regexp.MustCompile(`(?is)<input\b[^>]*>`)
	var files []string
	if err := fs.WalkDir(templatesFS, "template", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() && strings.HasSuffix(name, ".tmpl") {
			files = append(files, strings.TrimPrefix(name, "template/"))
		}
		return nil
	}); err != nil {
		t.Fatalf("walk templates: %v", err)
	}
	for _, file := range files {
		source, err := templatesFS.ReadFile("template/" + file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		for _, input := range passwordInput.FindAllString(string(source), -1) {
			if regexp.MustCompile(`(?i)\btype\s*=\s*"password"`).MatchString(input) && regexp.MustCompile(`(?i)\bplaceholder\s*=`).MatchString(input) {
				t.Errorf("%s has a password input with a placeholder: %s", file, input)
			}
		}
	}
}

func TestTemplatesDoNotEmbedExecutableScripts(t *testing.T) {
	scriptTag := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)
	err := fs.WalkDir(templatesFS, "template", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || !strings.HasSuffix(name, ".tmpl") {
			return walkErr
		}
		source, err := templatesFS.ReadFile(name)
		if err != nil {
			return err
		}
		for _, match := range scriptTag.FindAllStringSubmatch(string(source), -1) {
			attributes := match[1]
			if regexp.MustCompile(`(?i)\bsrc\s*=`).MatchString(attributes) {
				continue
			}
			if regexp.MustCompile(`(?i)\btype\s*=\s*["']application/ld\+json["']`).MatchString(attributes) {
				continue
			}
			t.Errorf("template %s embeds an executable script", name)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk embedded templates: %v", err)
	}
}

func TestProjectJavaScriptUsesSingleApplicationFile(t *testing.T) {
	files, err := fs.Glob(staticFS, "static/js/*.js")
	if err != nil {
		t.Fatalf("glob project JavaScript files: %v", err)
	}
	if len(files) != 1 || files[0] != "static/js/app.js" {
		t.Fatalf("project JavaScript files = %v, want only static/js/app.js", files)
	}
}

func TestAdminSidebarUsesGroupedNativeNavigation(t *testing.T) {
	sidebar, err := templatesFS.ReadFile("template/partial/admin/sidebar.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range []string{"server", "security", "network", "users", "cluster", "help"} {
		if !strings.Contains(string(sidebar), `data-admin-nav-group="`+group+`"`) {
			t.Errorf("admin sidebar is missing the %q navigation group", group)
		}
	}
	if !strings.Contains(string(sidebar), "<details class=\"admin-nav-group\"") || !strings.Contains(string(sidebar), "<summary class=\"admin-nav-group-summary\">") {
		t.Fatal("admin navigation groups must use native, keyboard-operable disclosure elements")
	}

}

func TestFrontendThemesAndAccessibilityStylesAreAvailableWithoutJavaScript(t *testing.T) {
	head, err := templatesFS.ReadFile("template/partial/head.tmpl")
	if err != nil {
		t.Fatalf("read shared HTML head: %v", err)
	}
	if !strings.Contains(string(head), `href="{{asset "css/common.css"}}"`) {
		t.Fatal("canonical common stylesheet is missing from the server-rendered page shell")
	}
	common, err := staticFS.ReadFile("static/css/common.css")
	if err != nil {
		t.Fatalf("read common stylesheet: %v", err)
	}
	for _, required := range []string{"@layer reset, tokens, base, components, pages, utilities;", "@layer tokens", "@media (prefers-color-scheme: light)", "@media (prefers-reduced-motion: reduce)", "html.theme-auto", "color-scheme: light", "--size-sm: 2rem", "--size-md: 2.75rem", "--size-lg: 3.25rem", "--size-xl: 3.75rem", "--icon-hero: 4rem"} {
		if !strings.Contains(string(common), required) {
			t.Errorf("common stylesheet is missing %q", required)
		}
	}
	components, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatalf("read shared component stylesheet: %v", err)
	}
	for _, required := range []string{"@media (forced-colors: active)", "@media (prefers-contrast: more)", "outline-color: Highlight", ".form-group-help", ".site-header .nav-link[aria-current=\"page\"]", "font-size: clamp(var(--font-size-2xl), 6vw, var(--font-size-4xl))", ".input[aria-invalid=\"true\"]", ".admin-nav-item[aria-current=\"page\"]", ".admin-nav-checkbox:checked ~ .admin-layout"} {
		if !strings.Contains(string(components), required) {
			t.Errorf("shared component stylesheet is missing %q", required)
		}
	}
}

func TestPublicFooterShowsOnlyPublishedRunningOverlayAddresses(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	data := HomeData{
		PageData: PageData{
			Lang:         "en",
			TimeZone:     "UTC",
			LanguageName: "English",
			BuildDate:    "2026-12-06T00:00:00Z",
			BuildTime:    time.Date(2026, time.December, 6, 0, 0, 0, 0, time.UTC),
			SiteName:     "TachyonCI",
			Version:      "1.2.3",
			CurrentYear:  2026,
			TorEnabled:   true,
			TorRunning:   true,
			TorExpose:    true,
			OnionAddress: "example.onion",
			I2PEnabled:   true,
			I2PRunning:   true,
			I2PAddress:   "example.b32.i2p",
		},
		Sections: []HomeSection{},
	}
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/index.tmpl", data); err != nil {
		t.Fatalf("render public footer: %v", err)
	}
	body := response.Body.String()
	positions := []int{
		strings.Index(body, `class="footer-onion"`),
		strings.Index(body, `class="footer-i2p"`),
		strings.Index(body, `class="footer-links"`),
		strings.Index(body, `class="footer-branding"`),
		strings.Index(body, `class="footer-meta"`),
	}
	for i, position := range positions {
		if position < 0 {
			t.Fatalf("footer row %d is missing: %s", i, body)
		}
		if i > 0 && position <= positions[i-1] {
			t.Fatalf("footer rows are out of order: %v", positions)
		}
	}
	for _, required := range []string{
		`href="/server/help#tor-access"`, `aria-label="Tor Support"`,
		`data-js-copy data-copy="example.onion" data-copied-label=`, `href="/server/help#i2p-access"`,
		`aria-label="I2P Support"`, `data-js-copy data-copy="example.b32.i2p" data-copied-label=`,
		`Last update: <time datetime="2026-12-06T00:00:00Z">December 06, 2026 at 00:00:00 UTC</time>`,
		`© 2026 TachyonCI`,
	} {
		if !strings.Contains(body, required) {
			t.Errorf("public footer is missing %q", required)
		}
	}

	data.TorExpose = false
	data.I2PRunning = false
	response = httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/index.tmpl", data); err != nil {
		t.Fatalf("render public footer without published overlays: %v", err)
	}
	if body := response.Body.String(); strings.Contains(body, `class="footer-onion"`) || strings.Contains(body, `class="footer-i2p"`) {
		t.Fatalf("footer exposed an unpublished or stopped overlay address: %s", body)
	}
}

func TestAdminFooterRendersConfiguredDocsAndReflectsServerHealth(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		status AdminFooterStatus
		label  string
		class  string
	}{
		{name: "healthy", status: AdminFooterStatus{Healthy: true}, label: "Healthy", class: "admin-footer-indicator--ok"},
		{name: "degraded", status: AdminFooterStatus{Degraded: true}, label: "Degraded", class: "admin-footer-indicator--warning"},
		{name: "issues", status: AdminFooterStatus{}, label: "Issues", class: "admin-footer-indicator--error"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			data := HomeData{
				PageData: PageData{
					Lang:             "en",
					LanguageName:     "English",
					AdminPath:        "administration",
					SiteName:         "TachyonCI",
					Version:          "1.2.3",
					DocumentationURL: "https://github.com/webappsgo/tachyonci/tree/main/docs",
					ServerStatus:     test.status,
				},
				Sections: []HomeSection{},
			}
			if err := renderer.Render(response, "layout/admin.tmpl", "page/index.tmpl", data); err != nil {
				t.Fatalf("render administrator footer: %v", err)
			}
			body := response.Body.String()
			for _, required := range []string{
				`href="/server/administration/info">TachyonCI 1.2.3</a>`,
				`class="admin-footer-docs" href="https://github.com/webappsgo/tachyonci/tree/main/docs" target="_blank" rel="noopener">Docs</a>`,
				`class="admin-footer-indicator ` + test.class + `"`,
				`>` + test.label + `</span>`,
			} {
				if !strings.Contains(body, required) {
					t.Errorf("administrator footer is missing %q", required)
				}
			}
		})
	}

	response := httptest.NewRecorder()
	data := HomeData{PageData: PageData{Lang: "en", AdminPath: "administration", SiteName: "TachyonCI", Version: "1.2.3"}}
	if err := renderer.Render(response, "layout/admin.tmpl", "page/index.tmpl", data); err != nil {
		t.Fatalf("render administrator footer without documentation URL: %v", err)
	}
	if strings.Contains(response.Body.String(), `class="admin-footer-docs"`) {
		t.Fatal("administrator footer rendered the documentation link without a canonical URL")
	}
}

func mustPageTemplatePaths(t *testing.T) []string {
	t.Helper()
	pages, err := pageTemplatePaths()
	if err != nil {
		t.Fatalf("pageTemplatePaths: %v", err)
	}
	return pages
}
