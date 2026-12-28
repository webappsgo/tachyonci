package server

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/common/theme"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestSharedThemePaletteMatchesCommonCSS(t *testing.T) {
	css, err := staticFS.ReadFile("static/css/common.css")
	if err != nil {
		t.Fatal(err)
	}
	styles := string(css)
	sections := []struct {
		name     string
		selector string
		palette  theme.ThemePalette
	}{
		{name: "dark", selector: ":root {", palette: theme.ThemePaletteDark},
		{name: "light", selector: ":where(html.theme-light, [data-theme=\"light\"]) {", palette: theme.ThemePaletteLight},
	}
	roles := map[string]func(theme.ThemePalette) string{
		"--color-bg":           func(p theme.ThemePalette) string { return p.Background },
		"--color-text":         func(p theme.ThemePalette) string { return p.Foreground },
		"--color-primary":      func(p theme.ThemePalette) string { return p.Primary },
		"--color-secondary":    func(p theme.ThemePalette) string { return p.Secondary },
		"--color-accent":       func(p theme.ThemePalette) string { return p.Accent },
		"--color-success":      func(p theme.ThemePalette) string { return p.Success },
		"--color-warning":      func(p theme.ThemePalette) string { return p.Warning },
		"--color-error":        func(p theme.ThemePalette) string { return p.Error },
		"--color-info":         func(p theme.ThemePalette) string { return p.Info },
		"--color-bg-card":      func(p theme.ThemePalette) string { return p.Surface },
		"--color-bg-secondary": func(p theme.ThemePalette) string { return p.SurfaceAlt },
		"--color-border":       func(p theme.ThemePalette) string { return p.Border },
		"--color-muted":        func(p theme.ThemePalette) string { return p.Muted },
	}
	for _, section := range sections {
		t.Run(section.name, func(t *testing.T) {
			block, ok := cssRuleBlock(styles, section.selector)
			if !ok {
				t.Fatalf("common.css missing %s palette rule %q", section.name, section.selector)
			}
			for token, value := range roles {
				pattern := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(token) + `:\s*(#[0-9a-fA-F]{6});`)
				match := pattern.FindStringSubmatch(block)
				if len(match) != 2 {
					t.Errorf("%s palette is missing CSS token %s", section.name, token)
					continue
				}
				if want := value(section.palette); !strings.EqualFold(match[1], want) {
					t.Errorf("%s palette %s = %s, Go palette has %s", section.name, token, match[1], want)
				}
			}
		})
	}
}

func cssRuleBlock(styles, selector string) (string, bool) {
	start := strings.Index(styles, selector)
	if start < 0 {
		return "", false
	}
	open := strings.IndexByte(styles[start:], '{')
	if open < 0 {
		return "", false
	}
	open += start
	depth := 1
	for index := open + 1; index < len(styles); index++ {
		switch styles[index] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return styles[open+1 : index], true
			}
		}
	}
	return "", false
}

func TestRuntimeThemeColorsMeetContrast(t *testing.T) {
	for _, accent := range []string{"#007BFF", "#FFFFFF", "#000000", "#bd93f9", "#22cc44"} {
		dark := ensureThemeContrast(accent, "#282a36", true)
		light := ensureThemeContrast(accent, "#ffffff", false)
		if ratio := contrastRatio(dark, "#282a36"); ratio < 4.5 {
			t.Errorf("dark color %s for %s contrast = %.2f", dark, accent, ratio)
		}
		if ratio := contrastRatio(light, "#ffffff"); ratio < 4.5 {
			t.Errorf("light color %s for %s contrast = %.2f", light, accent, ratio)
		}
	}
}

func TestRuntimeCSSHandler(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{
		UI:                 config.WebUIConfig{Accent: "#123456"},
		WebUINotifications: config.WebUINotificationConfig{Duration: 3, WarningDuration: 5},
	}}}
	recorder := httptest.NewRecorder()
	srv.handleRuntimeCSS(recorder, httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil))
	if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != "text/css; charset=utf-8" || recorder.Header().Get("ETag") == "" {
		t.Fatalf("runtime CSS response = %d, headers=%v", recorder.Code, recorder.Header())
	}
	for _, fragment := range []string{"--toast-duration: 3s", "--toast-duration-warning: 5s", "--color-primary:", "--color-primary-bg:", "html.theme-light", "html.theme-auto"} {
		if !strings.Contains(recorder.Body.String(), fragment) {
			t.Errorf("runtime CSS missing %q", fragment)
		}
	}
	conditional := httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil)
	conditional.Header.Set("If-None-Match", recorder.Header().Get("ETag"))
	cached := httptest.NewRecorder()
	srv.handleRuntimeCSS(cached, conditional)
	if cached.Code != http.StatusNotModified {
		t.Fatalf("conditional response = %d", cached.Code)
	}
	previousETag := recorder.Header().Get("ETag")
	srv.config.Server.WebUINotifications.Duration = 8
	updated := httptest.NewRecorder()
	srv.handleRuntimeCSS(updated, httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil))
	if updated.Code != http.StatusOK || updated.Header().Get("ETag") == previousETag || !strings.Contains(updated.Body.String(), "--toast-duration: 8s") {
		t.Fatalf("updated runtime CSS response = %d, etag=%q body=%q", updated.Code, updated.Header().Get("ETag"), updated.Body.String())
	}
}

func TestGeneratedDocumentationThemeStylesheetsUseETags(t *testing.T) {
	server := &Server{}
	for _, test := range []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{name: "Swagger", handler: server.handleSwaggerThemeCSS, want: "--tachyonci-primary:"},
		{name: "GraphiQL", handler: server.handleGraphQLThemeCSS, want: "--tachyonci-primary:"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			test.handler(response, httptest.NewRequest(http.MethodGet, "/static/css/theme.css", nil))
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/css; charset=utf-8" || response.Header().Get("ETag") == "" {
				t.Fatalf("theme stylesheet response = %d, headers=%v", response.Code, response.Header())
			}
			if !strings.Contains(response.Body.String(), test.want) {
				t.Fatalf("theme stylesheet lacks generated token %q", test.want)
			}
			conditional := httptest.NewRequest(http.MethodGet, "/static/css/theme.css", nil)
			conditional.Header.Set("If-None-Match", response.Header().Get("ETag"))
			cached := httptest.NewRecorder()
			test.handler(cached, conditional)
			if cached.Code != http.StatusNotModified {
				t.Fatalf("conditional theme response = %d", cached.Code)
			}
		})
	}
}

func TestThemedDocumentationPageAddsThemeClassAndStylesheet(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{UI: config.WebUIConfig{Theme: "dark"}}}}
	request := httptest.NewRequest(http.MethodGet, "/server/docs/graphql", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	response := httptest.NewRecorder()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html lang="en" class="docs"><head></head><body>docs</body></html>`))
	})
	server.serveThemedDocumentationPage(response, request, handler, "/static/css/graphql-theme.css", "body{color:#fff}")
	if response.Code != http.StatusOK {
		t.Fatalf("themed page status = %d", response.Code)
	}
	for _, fragment := range []string{`class="docs theme-light"`, `rel="stylesheet"`, `/static/css/graphql-theme.css?v=`, `docs</body>`} {
		if !strings.Contains(response.Body.String(), fragment) {
			t.Errorf("themed page missing %q: %s", fragment, response.Body.String())
		}
	}
	if response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("themed page cache control = %q", response.Header().Get("Cache-Control"))
	}
}
