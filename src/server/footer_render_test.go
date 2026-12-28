package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPublicFooterRendersSanitizedHTMLAndLocalizedBuildTime(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	buildTime := time.Date(2026, time.December, 6, 0, 0, 0, 0, time.UTC)
	page := HomeData{PageData: PageData{
		Lang: "en", TimeZone: "Europe/Berlin", DateFormat: "YYYY-MM-DD", TimeFormat: "24h", SiteName: "TachyonCI", Version: "1.2.3", CurrentYear: 2026,
		BuildDate: buildTime.Format(time.RFC3339),
		BuildTime: buildTime, FooterCustomHTML: sanitizeConfiguredFooter(`<p class="custom-footer">Operator <strong>notice</strong></p><script>alert(1)</script>`),
	}}
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/index.tmpl", page); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	for _, want := range []string{
		`<p class="custom-footer">Operator <strong>notice</strong></p>`,
		`<span>© 2026 TachyonCI</span>`,
		`<time datetime="2026-12-06T00:00:00Z">2026-12-06 01:00</time>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("public footer is missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, `&lt;p class=&#34;custom-footer&#34;`) {
		t.Fatal("sanitized footer HTML was escaped instead of rendered")
	}
	if strings.Contains(body, `<script>alert(1)</script>`) {
		t.Fatal("unsafe footer script survived sanitization")
	}
}

func TestPublicCopyButtonsHaveDelegatedCopyAndFeedbackBehavior(t *testing.T) {
	script, err := staticFS.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`e.target.closest('[data-js-copy]')`,
		`button.dataset.copy ??`,
		`button.dataset.copiedLabel`,
		`button.classList.add('is-copied')`,
		`navigator.clipboard.writeText(text)`,
	} {
		if !strings.Contains(string(script), want) {
			t.Errorf("copy button behavior is missing %q", want)
		}
	}
}
