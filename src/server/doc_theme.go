package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/graphql"
	"github.com/webappsgo/tachyonci/src/swagger"
)

var htmlRootTag = regexp.MustCompile(`(?i)<html\b([^>]*)>`)
var htmlClassAttribute = regexp.MustCompile(`(?i)\bclass="([^"]*)"`)

func serveGeneratedThemeCSS(w http.ResponseWriter, r *http.Request, css string) {
	digest := sha256.Sum256([]byte(css))
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("ETag", etag)
	if matchesETag(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(css))
}

func (s *Server) themeModeForRequest(r *http.Request) string {
	if cookie, err := r.Cookie("theme"); err == nil {
		if mode := normalizePageTheme(cookie.Value); mode != "" {
			return mode
		}
	}
	if s != nil && s.config != nil {
		if mode := normalizePageTheme(s.config.Server.UI.Theme); mode != "" {
			return mode
		}
	}
	return "dark"
}

func normalizePageTheme(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "dark", "light", "auto":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return ""
	}
}

func injectThemeStylesheet(document []byte, href, themeMode string) []byte {
	mode := normalizePageTheme(themeMode)
	if mode == "" {
		mode = "dark"
	}
	styled := htmlRootTag.ReplaceAllStringFunc(string(document), func(tag string) string {
		if htmlClassAttribute.MatchString(tag) {
			return htmlClassAttribute.ReplaceAllStringFunc(tag, func(attribute string) string {
				match := htmlClassAttribute.FindStringSubmatch(attribute)
				classes := strings.Fields(match[1])
				for _, class := range classes {
					if class == "theme-"+mode {
						return attribute
					}
				}
				return `class="` + strings.TrimSpace(strings.Join(append(classes, "theme-"+mode), " ")) + `"`
			})
		}
		return strings.TrimSuffix(tag, ">") + ` class="theme-` + mode + `">`
	})
	link := fmt.Sprintf(`<link rel="stylesheet" href="%s">`, href)
	styled = strings.Replace(styled, "</head>", link+"</head>", 1)
	return []byte(styled)
}

func (s *Server) serveThemedDocumentationPage(w http.ResponseWriter, r *http.Request, handler http.Handler, stylesheetPath, css string) {
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, r)
	isHTML := strings.Contains(strings.ToLower(recorder.Header().Get("Content-Type")), "text/html")
	for name, values := range recorder.Header() {
		if isHTML && strings.EqualFold(name, "Content-Length") {
			continue
		}
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	body := recorder.Body.Bytes()
	if isHTML {
		prefix := baseURLFromRequest(r, s.resolvedURLSettings().BaseURL)
		digest := sha256.Sum256([]byte(css))
		styleURL := templatePath(prefix, stylesheetPath) + "?v=" + hex.EncodeToString(digest[:8])
		body = injectThemeStylesheet(body, styleURL, s.themeModeForRequest(r))
		w.Header().Set("Cache-Control", "private, no-store")
	}
	status := recorder.Code
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

type documentationPageData struct {
	PageData
	ToolTitle    string
	DocumentHTML string
}

func (s *Server) serveDocumentationPageShell(w http.ResponseWriter, r *http.Request, handler http.Handler, stylesheetPath, css, toolTitle, documentBasePath string) {
	document := httptest.NewRecorder()
	s.serveThemedDocumentationPage(document, r, handler, stylesheetPath, css)
	if document.Code != http.StatusOK {
		for name, values := range document.Header() {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		w.WriteHeader(document.Code)
		if r.Method != http.MethodHead {
			_, _ = w.Write(document.Body.Bytes())
		}
		return
	}
	prefix := baseURLFromRequest(r, s.resolvedURLSettings().BaseURL)
	documentBase := templatePath(prefix, documentBasePath)
	documentHTML := strings.Replace(document.Body.String(), "</head>", `<base href="`+html.EscapeString(documentBase)+`"></head>`, 1)
	data := documentationPageData{
		PageData:     PageData{Title: i18n.T(requestPageLanguage(r), "help_content.api_docs_title")},
		ToolTitle:    toolTitle,
		DocumentHTML: documentHTML,
	}
	s.populatePageData(&data.PageData, r)
	w.Header().Set("Cache-Control", "private, no-store")
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/documentation.tmpl", data); err != nil {
		http.Error(w, "documentation page unavailable", http.StatusInternalServerError)
	}
}

func (s *Server) handleSwaggerThemeCSS(w http.ResponseWriter, r *http.Request) {
	serveGeneratedThemeCSS(w, r, swagger.ThemeCSS())
}

func (s *Server) handleGraphQLThemeCSS(w http.ResponseWriter, r *http.Request) {
	serveGeneratedThemeCSS(w, r, graphql.ThemeCSS())
}
