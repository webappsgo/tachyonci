package server

import (
	"regexp"
	"strings"
	"testing"
)

func TestPublicHeaderGuestAndSessionActionsStayDistinct(t *testing.T) {
	header, err := templatesFS.ReadFile("template/partial/public/header.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	markup := string(header)
	for _, want := range []string{
		`{{if and .MultiUser .User}}`,
		`class="admin-notification-menu notification-menu"`,
		`<details class="profile-menu">`,
		`{{if ne .CurrentPath (path "/server/preferences")}}{{template "theme-toggle" .}}{{end}}`,
		`class="site-header-link" aria-label="{{t .Lang "public_nav.preferences"}}" title="{{t .Lang "public_nav.preferences"}}"><svg class="icon"`,
		`aria-hidden="true"><path d="M12 8.5`,
		`class="theme-toggle-form"`,
	} {
		if !strings.Contains(markup, want) {
			t.Errorf("public header is missing required guest/session markup %q", want)
		}
	}
	session := markup[strings.Index(markup, `{{if and .MultiUser .User}}`):]
	guestBoundary := strings.Index(session, "        {{else}}\n        <a href=")
	if guestBoundary < 0 {
		t.Fatal("guest header action branch was not found")
	}
	session = session[:guestBoundary]
	if strings.Index(session, `class="admin-notification-menu notification-menu"`) > strings.Index(session, `<details class="profile-menu">`) || strings.Index(session, `<details class="profile-menu">`) > strings.Index(session, `{{template "theme-toggle" .}}`) {
		t.Fatal("signed-in actions must render notification, profile menu, then the standalone theme control")
	}

	guestStart := strings.Index(markup, "        {{else}}\n        <a href=")
	if guestStart < 0 {
		t.Fatal("guest header action branch was not found")
	}
	guestEnd := strings.Index(markup[guestStart:], "        {{end}}\n    </div>")
	if guestEnd < 0 {
		t.Fatal("guest header action branch has no closing boundary")
	}
	guest := markup[guestStart : guestStart+guestEnd]
	if strings.Contains(guest, ">Preferences</a>") || strings.Contains(guest, "notification-menu") || strings.Contains(guest, "profile-menu") {
		t.Fatal("guest header actions must expose an icon-only preferences link without session controls")
	}
	if strings.Index(guest, `class="site-header-link"`) > strings.Index(guest, `{{template "theme-toggle" .}}`) {
		t.Fatal("guest preferences link must precede the theme control")
	}
}

func TestPublicHeaderOneRowResponsiveStyles(t *testing.T) {
	components, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	public, err := staticFS.ReadFile("static/css/public.css")
	if err != nil {
		t.Fatal(err)
	}
	componentCSS := string(components)
	for _, pattern := range []string{
		`\.site-header\{\s*display:\s*flex;\s*height:\s*var\(--size-md\);\s*min-width:\s*0;\s*flex-wrap:\s*nowrap;\s*align-items:\s*center;\s*gap:\s*var\(--space-2\);\s*min-height:\s*var\(--size-md\);\s*padding-block:\s*0;`,
		`\.nav-toggle\{\s*box-sizing:\s*border-box;\s*display:\s*inline-flex;\s*flex:\s*0 0 var\(--size-md\);\s*align-self:\s*center;\s*min-width:\s*var\(--size-md\);\s*height:\s*var\(--size-md\);\s*min-height:\s*var\(--size-md\);\s*margin-block:\s*0;\s*padding-block:\s*0;`,
		`\.site-brand\{\s*flex:\s*1 1 0;\s*min-width:\s*0;\s*overflow:\s*hidden;`,
		`\.site-header \.nav-links\{\s*display:\s*none;\s*flex:\s*0 1 auto;\s*min-width:\s*0;`,
		`\.site-header-actions\{\s*display:\s*flex;\s*min-width:\s*0;[^}]*flex-wrap:\s*nowrap;\s*align-items:\s*center;`,
		`:where\(\.site-header\) \.site-header-actions > \.site-header-link:not\(\.notification-bell\)\{[^}]*min-width:\s*var\(--size-md\);`,
		`@media\s*\(max-width:\s*479px\)\s*\{[^}]*\.site-header \.profile-button`,
		`@media\s*\(min-width:\s*768px\)\s*\{\.site-header\{[^}]*\}\.site-brand,\.site-header-actions\{\s*flex:\s*1 1 0;`,
	} {
		if !regexp.MustCompile(pattern).MatchString(componentCSS) {
			t.Errorf("components layer is missing responsive header rule %q", pattern)
		}
	}
	if strings.Contains(string(public), `.site-header-actions > .site-header-link:not(.notification-bell)`) {
		t.Fatal("guest preferences sizing belongs to the shared header component definition")
	}
}

func TestPublicHeaderOverflowEnhancementUsesDocumentedState(t *testing.T) {
	public, err := staticFS.ReadFile("static/css/public.css")
	if err != nil {
		t.Fatal(err)
	}
	app, err := staticFS.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	css := string(public)
	js := string(app)
	for _, selector := range []string{
		".nav-collapsed .nav-toggle",
		".nav-collapsed .nav-checkbox",
		".nav-collapsed .site-header .nav-links",
		".nav-collapsed .nav-checkbox:checked ~ .nav-panel",
		".nav-collapsed .nav-checkbox:checked ~ .nav-overlay",
	} {
		if !strings.Contains(css, selector) {
			t.Errorf("wide-screen overflow styles are missing %q", selector)
		}
	}
	for _, hook := range []string{
		".site-header .nav-links",
		"navigation.scrollWidth > navigation.clientWidth",
		"window.addEventListener('resize', updateNavigationOverflow",
		"classList.toggle('nav-collapsed', collapsed)",
		"menuCheckbox.addEventListener('change'",
		"event.key === 'Escape'",
		"event.key !== 'Tab'",
	} {
		if !strings.Contains(js, hook) {
			t.Errorf("navigation overflow enhancement is missing %q", hook)
		}
	}
}

func TestConsentBannerButtonsUseOnlyCatalogStyles(t *testing.T) {
	components, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`\.cookie-banner\s+\.btn(?:-[A-Za-z0-9_-]+)?\s*\{`).Match(components) {
		t.Fatal("consent banner overrides shared button catalog styles")
	}

	markup, err := templatesFS.ReadFile("template/partial/cookie_consent.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	for _, class := range []string{`class="btn btn-secondary btn-sm"`, `class="btn btn-primary btn-sm"`} {
		if !strings.Contains(string(markup), class) {
			t.Errorf("consent banner is missing catalog button class %q", class)
		}
	}
}
