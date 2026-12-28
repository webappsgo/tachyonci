package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/microcosm-cc/bluemonday"
	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/yuin/goldmark"
	"gopkg.in/yaml.v3"
)

const maxAdminPageBodyBytes = 256 << 10

var adminPageConfigMu sync.Mutex
var adminPageWarningKeys sync.Map

type managedAdminPage struct {
	Slug     string         `json:"slug"`
	Title    string         `json:"title"`
	Format   string         `json:"format,omitempty"`
	Body     any            `json:"body,omitempty"`
	Exists   bool           `json:"exists"`
	Settings map[string]any `json:"settings,omitempty"`
}

type adminPageEditorData struct {
	PageData
	Slug                           string
	Format                         string
	Body                           string
	Preview                        template.HTML
	PreviewRaw                     string
	HasPreview                     bool
	PreviewChanged                 bool
	BodyIsMap                      bool
	Notice                         string
	Error                          string
	Pages                          []managedAdminPage
	Settings                       map[string]any
	MCPHelp                        string
	ContactEnabled                 bool
	ContactCaptcha                 string
	ContactCaptchaSiteKey          string
	ContactCaptchaSecretConfigured bool
}

type adminPageRequest struct {
	Format   string         `json:"format"`
	Body     any            `json:"body"`
	Settings map[string]any `json:"settings"`
}

var adminManagedPages = []managedAdminPage{
	{Slug: "about", Title: "About"},
	{Slug: "privacy", Title: "Privacy"},
	{Slug: "terms", Title: "Terms"},
	{Slug: "footer", Title: "Footer"},
	{Slug: "contact", Title: "Contact"},
	{Slug: "help", Title: "Help"},
}

func adminManagedPageBySlug(slug string) (managedAdminPage, bool) {
	for _, page := range adminManagedPages {
		if page.Slug == slug {
			return page, true
		}
	}
	return managedAdminPage{}, false
}

func (s *Server) registerAdminPagesAPI(api string) {
	base := api + "/server/" + s.config.Server.AdminPath + "/pages"
	handler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminPagesAPI))
	routes := []struct{ method, path, summary string }{
		{http.MethodGet, base, "List managed server pages"},
		{http.MethodDelete, base + "/{page}", "Reset a managed server page"},
		{http.MethodPost, base + "/{page}/preview", "Preview managed server page content"},
	}
	for _, page := range []string{"about", "privacy", "contact", "help", "terms"} {
		path := base + "/" + page
		routes = append(routes,
			struct{ method, path, summary string }{http.MethodGet, path, "Read managed server page content"},
			struct{ method, path, summary string }{http.MethodPatch, path, "Update managed server page content"},
		)
	}
	for _, route := range routes {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Handler: http.HandlerFunc(handler.ServeHTTP),
		})
	}
}

func (s *Server) handleAdminPagesAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if admin.FromContext(r.Context()) == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/pages"
	relative := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	parts := strings.Split(relative, "/")
	if relative == "" {
		if r.Method != http.MethodGet {
			adminPageMethodNotAllowed(w, r, http.MethodGet)
			return
		}
		pages, err := readAllAdminPages()
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.page_settings_read_failed")
			return
		}
		apiPages := make([]managedAdminPage, 0, len(pages))
		for _, page := range pages {
			if page.Slug != "footer" {
				apiPages = append(apiPages, page)
			}
		}
		apiresponse.Success(w, map[string]any{"pages": apiPages})
		return
	}
	if len(parts) == 2 && parts[1] == "preview" {
		if r.Method != http.MethodPost {
			adminPageMethodNotAllowed(w, r, http.MethodPost)
			return
		}
		s.handleAdminPagePreviewAPI(w, r, parts[0])
		return
	}
	if len(parts) != 1 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.page_not_found")
		return
	}
	page, ok := adminManagedPageBySlug(parts[0])
	if !ok {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.page_not_found")
		return
	}
	if page.Slug == "footer" {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.page_not_found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		result, err := readAdminPage(page)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.page_settings_read_failed")
			return
		}
		if page.Slug == "contact" {
			result.Settings["captcha_secret_configured"] = s.config.Server.ContactPage.CaptchaSecretKey != ""
		}
		apiresponse.Success(w, result)
	case http.MethodPatch:
		request, err := decodeAdminPageRequest(w, r)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid page update")
			return
		}
		if page.Slug == "contact" {
			if err := validateContactPageSettings(request.Settings); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
				return
			}
			if err := s.writeAdminContactPageSettings(request.Settings); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "page settings could not be saved")
				return
			}
		} else {
			if err := validateAdminPageContent(page.Slug, request.Format, request.Body); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
				return
			}
			if err := writeAdminPageContent(page.Slug, request.Format, request.Body); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "page content could not be saved")
				return
			}
		}
		result, err := readAdminPage(page)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "saved page could not be read")
			return
		}
		if page.Slug == "contact" {
			result.Settings["captcha_secret_configured"] = s.config.Server.ContactPage.CaptchaSecretKey != ""
		}
		apiresponse.Success(w, result)
	case http.MethodDelete:
		if page.Slug == "contact" || page.Slug == "footer" {
			w.Header().Set("Allow", "GET, PATCH")
			apiresponse.ErrorForStatus(w, http.StatusMethodNotAllowed, "this page does not support API reset")
			return
		}
		if err := resetAdminPageContent(page.Slug); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "page content could not be reset")
			return
		}
		apiresponse.Success(w, map[string]any{"slug": page.Slug, "reset": true})
	default:
		adminPageMethodNotAllowed(w, r, "GET", "PATCH", "DELETE")
	}
}

func (s *Server) handleAdminPagePreviewAPI(w http.ResponseWriter, r *http.Request, slug string) {
	page, ok := adminManagedPageBySlug(slug)
	if !ok || page.Slug == "footer" {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.page_not_found")
		return
	}
	request, err := decodeAdminPageRequest(w, r)
	if err != nil || page.Slug == "contact" {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid page preview")
		return
	}
	if err := validateAdminPageContent(page.Slug, request.Format, request.Body); err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
		return
	}
	preview, changed, err := renderAdminPagePreview(page.Slug, request.Format, request.Body)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "page preview could not be rendered")
		return
	}
	apiresponse.Success(w, map[string]any{"slug": page.Slug, "format": request.Format, "raw": request.Body, "html": string(preview), "changed": changed})
}

func (s *Server) handleAdminPageEditor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	base := "/server/" + s.config.Server.AdminPath + "/pages"
	pagePath := r.URL.Path
	actionPath := ""
	if r.Method == http.MethodPost {
		if strings.HasSuffix(pagePath, "/preview") {
			actionPath = "preview"
			pagePath = strings.TrimSuffix(pagePath, "/preview")
		} else if strings.HasSuffix(pagePath, "/delete") {
			actionPath = "delete"
			pagePath = strings.TrimSuffix(pagePath, "/delete")
		}
	}
	slug := strings.Trim(strings.TrimPrefix(pagePath, base), "/")
	if slug == "" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		s.handleAdminPagesIndex(w, r, account)
		return
	}
	page, ok := adminManagedPageBySlug(slug)
	if !ok {
		s.handle404(w, r)
		return
	}
	lang := requestPageLanguage(r)
	data := adminPageEditorData{PageData: PageData{Title: i18n.T(lang, "admin_pages_index.title") + ": " + i18n.T(lang, "admin_pages_index."+slug), Active: "pages", User: account}, Slug: slug, Format: "md"}
	s.populatePageData(&data.PageData, r)
	stored, err := readAdminPage(page)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to load page settings", err)
		return
	}
	data.Format = stored.Format
	if body, ok := stored.Body.(string); ok {
		data.Body = body
	} else if stored.Body != nil {
		encoded, _ := yaml.Marshal(stored.Body)
		data.Body = string(encoded)
		_, data.BodyIsMap = stored.Body.(map[string]any)
	}
	if page.Slug == "help" {
		data.MCPHelp = s.mcpHelpContent()
	}
	data.Settings = stored.Settings
	if page.Slug == "contact" {
		data.ContactEnabled = true
		if enabled, ok := stored.Settings["enabled"].(bool); ok {
			data.ContactEnabled = enabled
		}
		data.ContactCaptcha, _ = stored.Settings["captcha"].(string)
		data.ContactCaptchaSiteKey, _ = stored.Settings["captcha_site_key"].(string)
		data.ContactCaptchaSecretConfigured = s.config.Server.ContactPage.CaptchaSecretKey != ""
		if data.ContactCaptcha == "" {
			data.ContactCaptcha = "simple"
		}
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = i18n.T(lang, "admin_page_editor.error_form")
			w.WriteHeader(http.StatusBadRequest)
		} else {
			action, body, format := r.FormValue("action"), r.FormValue("body"), r.FormValue("format")
			if actionPath != "" {
				if action != actionPath {
					data.Error = i18n.T(lang, "admin_page_editor.error_action")
					action = "invalid"
				} else {
					action = actionPath
				}
			}
			switch action {
			case "preview":
				if page.Slug == "contact" {
					data.Error = i18n.T(lang, "admin_page_editor.error_action")
				} else if bodyValue, err := adminPageBodyFromForm(body, data.BodyIsMap); err != nil {
					data.Error = i18n.T(lang, "admin_page_editor.error_action")
				} else if err := validateAdminPageContent(page.Slug, format, bodyValue); err != nil {
					data.Error = err.Error()
				} else {
					data.Preview, data.PreviewChanged, _ = renderAdminPagePreview(page.Slug, format, bodyValue)
					data.PreviewRaw = rawAdminPageBody(bodyValue)
					data.HasPreview = true
				}
				data.Format, data.Body = format, body
			case "delete":
				if page.Slug == "contact" {
					data.Error = i18n.T(lang, "admin_page_editor.error_action")
				} else if r.FormValue("confirm") != page.Slug {
					data.Error = i18n.T(lang, "admin_page_editor.error_action")
				} else if err := resetAdminPageContent(page.Slug); err != nil {
					data.Error = i18n.T(lang, "admin_page_editor.error_action")
				} else {
					http.Redirect(w, r, base+"/"+page.Slug+"?saved=reset", http.StatusSeeOther)
					return
				}
			case "save":
				if page.Slug == "contact" {
					settings := map[string]any{"enabled": r.FormValue("enabled") == "true", "captcha": r.FormValue("captcha"), "captcha_site_key": r.FormValue("captcha_site_key")}
					if r.FormValue("captcha_secret_key") != "" {
						settings["captcha_secret_key"] = r.FormValue("captcha_secret_key")
					}
					if r.FormValue("clear_captcha_secret") == "true" {
						settings["clear_captcha_secret"] = true
					}
					if err := s.writeAdminContactPageSettings(settings); err != nil {
						data.Error = err.Error()
					} else {
						http.Redirect(w, r, base+"/contact?saved=1", http.StatusSeeOther)
						return
					}
				} else {
					bodyValue, parseErr := adminPageBodyFromForm(body, data.BodyIsMap)
					if parseErr != nil {
						data.Error = i18n.T(lang, "admin_page_editor.error_action")
					} else if err := validateAdminPageContent(page.Slug, format, bodyValue); err != nil {
						data.Error = err.Error()
					} else if err := writeAdminPageContent(page.Slug, format, bodyValue); err != nil {
						data.Error = i18n.T(lang, "admin_page_editor.error_action")
					} else {
						http.Redirect(w, r, base+"/"+page.Slug+"?saved=1", http.StatusSeeOther)
						return
					}
				}
			case "save_mcp":
				if page.Slug != "help" {
					data.Error = i18n.T(lang, "admin_page_editor.error_action")
				} else if err := config.SaveMCPHelp(r.FormValue("mcp_help")); err != nil {
					data.Error = err.Error()
				} else {
					http.Redirect(w, r, base+"/help?mcp_saved=1", http.StatusSeeOther)
					return
				}
			default:
				data.Error = i18n.T(lang, "admin_page_editor.error_action")
			}
			if data.Error != "" {
				w.WriteHeader(http.StatusBadRequest)
			}
			if page.Slug == "contact" {
				data.ContactEnabled = r.FormValue("enabled") == "true"
				data.ContactCaptcha = r.FormValue("captcha")
				data.ContactCaptchaSiteKey = r.FormValue("captcha_site_key")
			}
		}
	} else if r.URL.Query().Get("saved") == "1" {
		data.Notice = i18n.T(lang, "admin_page_editor.notice_saved")
	} else if r.URL.Query().Get("saved") == "reset" {
		data.Notice = i18n.T(lang, "admin_page_editor.notice_reset")
	} else if r.URL.Query().Get("mcp_saved") == "1" {
		data.Notice = i18n.T(lang, "admin_page_editor.notice_mcp_saved")
	}
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/page_editor.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func adminPageBodyFromForm(value string, expectMap bool) (any, error) {
	if !expectMap {
		return value, nil
	}
	var body map[string]any
	if err := yaml.Unmarshal([]byte(value), &body); err != nil {
		return nil, err
	}
	return body, nil
}

func (s *Server) handleAdminPagesIndex(w http.ResponseWriter, r *http.Request, account *UserContext) {
	data := adminPageEditorData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "admin_pages_index.title"), Active: "pages", User: account}}
	s.populatePageData(&data.PageData, r)
	pages, err := readAllAdminPages()
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to load page settings", err)
		return
	}
	data.Pages = pages
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/pages_index.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func decodeAdminPageRequest(w http.ResponseWriter, r *http.Request) (adminPageRequest, error) {
	var request adminPageRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminPageBodyBytes+16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return request, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return request, fmt.Errorf("request contains trailing data")
	}
	return request, nil
}

func validateAdminPageContent(slug, format string, body any) error {
	if slug == "contact" {
		return fmt.Errorf("contact settings do not accept page content")
	}
	if (slug == "header" || slug == "footer") && format != "html" {
		return fmt.Errorf("header and footer content must use html format")
	}
	if format != "md" && format != "html" && format != "txt" {
		return fmt.Errorf("format must be md, html or txt")
	}
	return validateAdminPageBody(body)
}

func validateAdminPageBody(body any) error {
	size := 0
	switch value := body.(type) {
	case string:
		size = len(value)
	case map[string]any:
		for language, translation := range value {
			if language == "" {
				return fmt.Errorf("language keys must not be empty")
			}
			text, ok := translation.(string)
			if !ok {
				return fmt.Errorf("each translated body must be text")
			}
			size += len(text)
		}
	default:
		return fmt.Errorf("body must be a string or language map")
	}
	if size > maxAdminPageBodyBytes {
		return fmt.Errorf("page body exceeds %d bytes", maxAdminPageBodyBytes)
	}
	return nil
}

func rawAdminPageBody(body any) string {
	if text, ok := body.(string); ok {
		return text
	}
	encoded, err := yaml.Marshal(body)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func renderAdminPageContentForSlug(slug, format string, body any) (template.HTML, error) {
	content, _, err := renderAdminPagePreview(slug, format, body)
	return content, err
}

func renderAdminPagePreview(slug, format string, body any) (template.HTML, bool, error) {
	if err := validateAdminPageBody(body); err != nil {
		return "", false, err
	}
	text, ok := body.(string)
	if !ok {
		translations := body.(map[string]any)
		text, _ = translations["default"].(string)
		if text == "" {
			for _, value := range translations {
				if candidate, ok := value.(string); ok && candidate != "" {
					text = candidate
					break
				}
			}
		}
	}
	var rendered []byte
	switch format {
	case "md":
		var out bytes.Buffer
		if err := goldmark.Convert([]byte(text), &out); err != nil {
			return "", false, err
		}
		rendered = shiftAdminPageHeadings(out.Bytes())
	case "html":
		rendered = shiftAdminPageHeadings([]byte(text))
	case "txt":
		for index, paragraph := range strings.Split(strings.TrimSpace(text), "\n\n") {
			if index > 0 {
				rendered = append(rendered, '\n')
			}
			rendered = append(rendered, []byte("<p>"+template.HTMLEscapeString(strings.TrimSpace(paragraph))+"</p>")...)
		}
	default:
		return "", false, fmt.Errorf("unsupported page format")
	}
	policy := adminPageHTMLPolicy()
	if slug == "footer" || slug == "header" {
		policy = adminFooterHTMLPolicy()
	}
	clean := policy.SanitizeBytes(rendered)
	clean = adminPageContactLink.ReplaceAll(clean, []byte("$1"))
	return template.HTML(clean), !bytes.Equal(clean, rendered), nil
}

func (s *Server) operatorHTML(r *http.Request, slug, lang, zone string) template.HTML {
	page, ok := adminManagedPageBySlug(slug)
	if slug == "header" {
		page, ok = managedAdminPage{Slug: "header", Title: "Header"}, true
	}
	if !ok || slug == "contact" {
		return ""
	}
	stored, err := readAdminPage(page)
	if err != nil {
		warnInvalidAdminPage(slug, "could not be read")
		return ""
	}
	if stored.Body == nil {
		return ""
	}
	body := adminPageBodyForLanguage(stored.Body, lang)
	if err := validateAdminPageContent(slug, stored.Format, body); err != nil {
		warnInvalidAdminPage(slug, "is invalid")
		return ""
	}
	content, err := renderAdminPageContentForSlug(slug, stored.Format, body)
	if err != nil {
		return ""
	}
	dateFormat, timeFormat := s.requestDateTimeFormats(r)
	content = s.expandOperatorVariables(content, lang, zone, dateFormat, timeFormat)
	return renderOperatorContentForRequest(r, content)
}

func (s *Server) operatorSource(r *http.Request, slug string) (string, string, bool) {
	page, ok := adminManagedPageBySlug(slug)
	if !ok || slug == "contact" {
		return "", "", false
	}
	stored, err := readAdminPage(page)
	if err != nil {
		warnInvalidAdminPage(slug, "could not be read")
		return "", "", false
	}
	if stored.Body == nil {
		return "", "", false
	}
	language := requestPageLanguage(r)
	body, ok := adminPageBodyForLanguage(stored.Body, language).(string)
	if !ok || strings.TrimSpace(body) == "" || validateAdminPageContent(slug, stored.Format, body) != nil {
		warnInvalidAdminPage(slug, "is invalid")
		return "", "", false
	}
	dateFormat, timeFormat := s.requestDateTimeFormats(r)
	body = string(s.expandOperatorVariables(template.HTML(body), language, s.requestTimeZone(r), dateFormat, timeFormat))
	format := map[string]string{"md": "markdown", "html": "html", "txt": "text"}[stored.Format]
	if format == "" {
		warnInvalidAdminPage(slug, "has an unsupported format")
		return "", "", false
	}
	return body, format, true
}

func warnInvalidAdminPage(slug, reason string) {
	if _, loaded := adminPageWarningKeys.LoadOrStore(slug, struct{}{}); !loaded {
		log.Printf("warning: server.branding.content.%s %s; using built-in content", slug, reason)
	}
}

func (s *Server) expandOperatorVariables(content template.HTML, lang, zone string, formats ...string) template.HTML {
	buildTime := time.Unix(0, 0).UTC()
	if epoch, err := strconv.ParseInt(config.BuildEpoch(), 10, 64); err == nil && epoch >= 0 {
		buildTime = time.Unix(epoch, 0).UTC()
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		zone = "America/New_York"
		location, _ = time.LoadLocation(zone)
	}
	if location == nil {
		location = time.UTC
	}
	dateFormat, timeFormat := "auto", "auto"
	if len(formats) > 0 && formats[0] != "" {
		dateFormat = formats[0]
	}
	if len(formats) > 1 && formats[1] != "" {
		timeFormat = formats[1]
	}
	replacer := strings.NewReplacer(
		"{current_year}", template.HTMLEscapeString(strconv.Itoa(time.Now().In(location).Year())),
		"{project_name}", template.HTMLEscapeString(paths.ProjectName),
		"{project_org}", template.HTMLEscapeString(paths.ProjectOrg),
		"{project_version}", template.HTMLEscapeString(config.Version()),
		"{build_datetime}", template.HTMLEscapeString(i18n.FormatTimeWithPreferences(buildTime, lang, zone, dateFormat, timeFormat)),
		"{onion_address}", "",
		"{i2p_address}", "",
	)
	return template.HTML(replacer.Replace(string(content)))
}

func sanitizeConfiguredFooter(content string) template.HTML {
	clean := adminFooterHTMLPolicy().Sanitize(content)
	clean = string(adminPageContactLink.ReplaceAll([]byte(clean), []byte("$1")))
	return template.HTML(clean)
}

func adminFooterHTMLPolicy() *bluemonday.Policy {
	policy := bluemonday.NewPolicy()
	policy.AllowElements("p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "a", "img")
	policy.AllowAttrs("href", "title", "target", "rel").OnElements("a")
	policy.RequireNoReferrerOnLinks(true)
	policy.AllowAttrs("src", "alt", "title", "width", "height").OnElements("img")
	policy.AllowURLSchemes("https")
	policy.AllowRelativeURLs(true)
	policy.AllowAttrs("class", "id").Globally()
	return policy
}

func (s *Server) contactPageEnabled() bool {
	page, err := readAdminPage(managedAdminPage{Slug: "contact", Title: "Contact"})
	if err != nil || !page.Exists {
		return s.config.Server.ContactPage.Enabled
	}
	enabled, ok := page.Settings["enabled"].(bool)
	return !ok || enabled
}

func requestPageLanguage(r *http.Request) string {
	if language := strings.TrimSpace(r.URL.Query().Get("lang")); language != "" {
		return normalizePageLanguage(language)
	}
	if hasPreferencesConsent(r) {
		if cookie, err := r.Cookie("lang"); err == nil && cookie.Value != "" {
			return normalizePageLanguage(cookie.Value)
		}
	}
	bestLanguage, bestQuality := "", -1.0
	for _, preference := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		parts := strings.Split(strings.TrimSpace(preference), ";")
		candidate := strings.TrimSpace(parts[0])
		if candidate == "" || candidate == "*" {
			continue
		}
		quality := 1.0
		if len(parts) > 1 && strings.HasPrefix(strings.TrimSpace(parts[1]), "q=") {
			parsed, err := strconv.ParseFloat(strings.TrimPrefix(strings.TrimSpace(parts[1]), "q="), 64)
			if err != nil || parsed < 0 || parsed > 1 {
				continue
			}
			quality = parsed
		}
		if quality > bestQuality {
			bestLanguage, bestQuality = normalizePageLanguage(candidate), quality
		}
	}
	if bestLanguage != "" && bestQuality > 0 {
		return bestLanguage
	}
	return "en"
}

func normalizePageLanguage(language string) string {
	language = strings.ToLower(strings.TrimSpace(language))
	return strings.SplitN(strings.ReplaceAll(language, "_", "-"), "-", 2)[0]
}

func resolveBrandingText(fallback string, translations map[string]string, language string) string {
	if text := translations[normalizePageLanguage(language)]; text != "" {
		return text
	}
	if text := translations["en"]; text != "" {
		return text
	}
	return fallback
}

func adminPageBodyForLanguage(body any, language string) any {
	translations, ok := body.(map[string]any)
	if !ok {
		return body
	}
	if content, ok := translations[language].(string); ok {
		return content
	}
	if content, ok := translations[normalizePageLanguage(language)].(string); ok {
		return content
	}
	if content, ok := translations["default"].(string); ok {
		return content
	}
	return ""
}

var adminPageContactLink = regexp.MustCompile(`(?is)<a\b[^>]*\bhref="(?:(?:https?:)?//[^/"]+)?/server/contact(?:[/?#][^"]*)?"[^>]*>(.*?)</a>`)

func shiftAdminPageHeadings(input []byte) []byte {
	text := string(input)
	for level := 6; level >= 1; level-- {
		replacement := level + 2
		if replacement > 6 {
			replacement = 6
		}
		open := regexp.MustCompile(fmt.Sprintf(`(?i)<h%d(\s|>)`, level))
		close := regexp.MustCompile(fmt.Sprintf(`(?i)</h%d\s*>`, level))
		text = open.ReplaceAllString(text, fmt.Sprintf("<h%d$1", replacement))
		text = close.ReplaceAllString(text, fmt.Sprintf("</h%d>", replacement))
	}
	return []byte(text)
}

func adminPageHTMLPolicy() *bluemonday.Policy {
	policy := adminFooterHTMLPolicy()
	policy.AllowElements("hr", "blockquote", "pre", "code", "table", "thead", "tbody", "tr", "th", "td", "dl", "dt", "dd", "sup", "sub")
	policy.AllowAttrs("scope").OnElements("th")
	return policy
}

func readAllAdminPages() ([]managedAdminPage, error) {
	result := make([]managedAdminPage, 0, len(adminManagedPages))
	for _, page := range adminManagedPages {
		loaded, err := readAdminPage(page)
		if err != nil {
			return nil, err
		}
		result = append(result, loaded)
	}
	return result, nil
}

func readAdminPage(page managedAdminPage) (managedAdminPage, error) {
	if page.Slug == "contact" {
		page.Settings = map[string]any{"enabled": true, "captcha": "simple", "captcha_site_key": ""}
		root, err := readAdminPageConfig("pages.yml")
		if err != nil {
			return page, err
		}
		settings := nestedAdminPageNode(root, "server", "pages", "contact")
		if settings != nil {
			var values map[string]any
			if err := settings.Decode(&values); err != nil {
				return page, err
			}
			delete(values, "captcha_secret_key")
			for key, value := range values {
				page.Settings[key] = value
			}
			page.Exists = true
		}
		return page, nil
	}
	filename, nodePath := adminPageFileLocation(page.Slug)
	root, err := readAdminPageConfig(filename)
	if err != nil {
		return page, err
	}
	content := nestedAdminPageNode(root, nodePath...)
	if content == nil {
		return page, nil
	}
	page.Exists = true
	if node := mappingChild(content, "format"); node != nil {
		_ = node.Decode(&page.Format)
	}
	if node := mappingChild(content, "body"); node != nil {
		if err := node.Decode(&page.Body); err != nil {
			return page, err
		}
	}
	if page.Format == "" {
		page.Format = "md"
	}
	return page, nil
}

func adminPageFileLocation(slug string) (string, []string) {
	if slug == "help" {
		return "pages.yml", []string{"server", "pages", "help", "content"}
	}
	return "branding.yml", []string{"server", "branding", "content", slug}
}

func readAdminPageConfig(filename string) (*yaml.Node, error) {
	path := filepath.Join(paths.ConfigDropInDir(), filename)
	root := &yaml.Node{Kind: yaml.DocumentNode}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}, nil
		}
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, fmt.Errorf("invalid page configuration file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(data, root); err != nil {
		return nil, err
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("page configuration must contain a YAML mapping")
	}
	return root, nil
}

func writeAdminPageContent(slug, format string, body any) error {
	if err := validateAdminPageContent(slug, format, body); err != nil {
		return err
	}
	filename, nodePath := adminPageFileLocation(slug)
	return mutateAdminPageConfig(filename, func(root *yaml.Node) error {
		entry := ensureNestedAdminPageNode(root, nodePath...)
		setAdminPageNode(entry, "format", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: format})
		bodyNode := &yaml.Node{}
		if err := bodyNode.Encode(body); err != nil {
			return err
		}
		setAdminPageNode(entry, "body", bodyNode)
		return nil
	})
}

func validateContactPageSettings(settings map[string]any) error {
	if len(settings) == 0 {
		return fmt.Errorf("contact settings are required")
	}
	for key, value := range settings {
		switch key {
		case "enabled":
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("enabled must be a boolean")
			}
		case "captcha":
			captcha, ok := value.(string)
			if !ok || (captcha != "simple" && captcha != "recaptcha" && captcha != "hcaptcha") {
				return fmt.Errorf("captcha must be simple, recaptcha or hcaptcha")
			}
		case "captcha_site_key":
			keyValue, ok := value.(string)
			if !ok || len(keyValue) > 2048 {
				return fmt.Errorf("captcha_site_key is invalid")
			}
		case "captcha_secret_key":
			secret, ok := value.(string)
			if !ok || len(secret) > 4096 {
				return fmt.Errorf("captcha_secret_key is invalid")
			}
		case "clear_captcha_secret":
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("clear_captcha_secret must be a boolean")
			}
		case "captcha_secret_configured":
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("captcha_secret_configured must be a boolean")
			}
		case "antispam":
			settings, ok := value.(map[string]any)
			if !ok {
				return fmt.Errorf("antispam must be an object")
			}
			allowed := map[string]bool{"honeypot": true, "min_fill_seconds": true, "max_age_seconds": true, "per_ip": true, "per_email": true, "global": true, "window": true, "max_links": true, "reject_markup": true, "blocked_words": true, "blocked_email_domains": true, "strikes": true, "ban_hours": true, "review_min_seconds": true, "review_max_seconds": true, "duplicate_window_hours": true}
			for setting := range settings {
				if !allowed[setting] {
					return fmt.Errorf("unsupported contact antispam setting: %s", setting)
				}
			}
		default:
			return fmt.Errorf("unsupported contact setting: %s", key)
		}
	}
	return nil
}

func (s *Server) writeAdminContactPageSettings(settings map[string]any) error {
	if err := validateContactPageSettings(settings); err != nil {
		return err
	}
	if secret, ok := settings["captcha_secret_key"].(string); ok && secret != "" {
		if err := config.SaveContactCaptchaSecret(secret, s.config.EncryptionKey); err != nil {
			return err
		}
		s.config.Server.ContactPage.CaptchaSecretKey = secret
	} else if clear, _ := settings["clear_captcha_secret"].(bool); clear {
		if err := config.SaveContactCaptchaSecret("", s.config.EncryptionKey); err != nil {
			return err
		}
		s.config.Server.ContactPage.CaptchaSecretKey = ""
	}
	err := mutateAdminPageConfig("pages.yml", func(root *yaml.Node) error {
		contact := ensureNestedAdminPageNode(root, "server", "pages", "contact")
		for key, value := range settings {
			if key == "captcha_secret_key" || key == "clear_captcha_secret" || key == "captcha_secret_configured" {
				continue
			}
			node := &yaml.Node{}
			if err := node.Encode(value); err != nil {
				return err
			}
			setAdminPageNode(contact, key, node)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if siteKey, ok := settings["captcha_site_key"].(string); ok {
		s.config.Server.ContactPage.CaptchaSiteKey = siteKey
	}
	if provider, ok := settings["captcha"].(string); ok {
		if (provider == "recaptcha" || provider == "hcaptcha") && s.config.Server.ContactPage.CaptchaSecretKey == "" {
			log.Printf("warning: server.pages.contact.captcha_secret_key is missing; using simple CAPTCHA")
			s.config.Server.ContactPage.Captcha = "simple"
		} else if (provider == "recaptcha" || provider == "hcaptcha") && s.config.Server.ContactPage.CaptchaSiteKey == "" {
			log.Printf("warning: server.pages.contact.captcha_site_key is missing; using simple CAPTCHA")
			s.config.Server.ContactPage.Captcha = "simple"
		} else {
			s.config.Server.ContactPage.Captcha = provider
		}
	}
	return nil
}

func resetAdminPageContent(slug string) error {
	if slug == "contact" {
		return fmt.Errorf("contact settings cannot be reset as page content")
	}
	filename, nodePath := adminPageFileLocation(slug)
	return mutateAdminPageConfig(filename, func(root *yaml.Node) error {
		if len(nodePath) == 0 {
			return nil
		}
		parent := nestedAdminPageNode(root, nodePath[:len(nodePath)-1]...)
		removeAdminPageNode(parent, nodePath[len(nodePath)-1])
		return nil
	})
}

func mutateAdminPageConfig(filename string, update func(*yaml.Node) error) error {
	adminPageConfigMu.Lock()
	defer adminPageConfigMu.Unlock()
	dir := paths.ConfigDropInDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	root, err := readAdminPageConfig(filename)
	if err != nil {
		return err
	}
	if err := update(root); err != nil {
		return err
	}
	data, err := yaml.Marshal(root.Content[0])
	if err != nil {
		return err
	}
	path := filepath.Join(dir, filename)
	temporary, err := os.CreateTemp(dir, ".admin-pages-*.yml")
	if err != nil {
		return err
	}
	tmpPath := temporary.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func nestedAdminPageNode(root *yaml.Node, nodePath ...string) *yaml.Node {
	if root == nil || len(root.Content) == 0 {
		return nil
	}
	current := root.Content[0]
	for _, key := range nodePath {
		current = mappingChild(current, key)
		if current == nil {
			return nil
		}
	}
	return current
}

func ensureNestedAdminPageNode(root *yaml.Node, nodePath ...string) *yaml.Node {
	current := root.Content[0]
	for _, key := range nodePath {
		child := mappingChild(current, key)
		if child == nil {
			child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			setAdminPageNode(current, key, child)
		}
		current = child
	}
	return current
}

func mappingChild(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1]
		}
	}
	return nil
}

func setAdminPageNode(mapping *yaml.Node, key string, value *yaml.Node) {
	if mapping.Kind != yaml.MappingNode {
		mapping.Kind, mapping.Tag, mapping.Content = yaml.MappingNode, "!!map", nil
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			mapping.Content[index+1] = value
			return
		}
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func removeAdminPageNode(mapping *yaml.Node, key string) {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
			return
		}
	}
}

func adminPageMethodNotAllowed(w http.ResponseWriter, r *http.Request, methods ...string) {
	w.Header().Set("Allow", strings.Join(methods, ", "))
	apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
}
