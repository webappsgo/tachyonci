package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/blocklist"
	builds "github.com/webappsgo/tachyonci/src/build"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	nodes "github.com/webappsgo/tachyonci/src/node"
	projects "github.com/webappsgo/tachyonci/src/project"
	"github.com/webappsgo/tachyonci/src/scheduler"
	"github.com/webappsgo/tachyonci/src/server/metrics"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestAdminPagesAPIManagesSanitizedContentAndResetRules(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := &Server{config: &config.Config{Server: config.ServerSettings{APIVersion: "v1", AdminPath: "administration"}}}
	account := &admin.Account{ID: 1, Username: "operator"}
	call := func(method, path, body string, authenticated bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		if authenticated {
			request = request.WithContext(admin.WithContext(request.Context(), account))
		}
		response := httptest.NewRecorder()
		srv.handleAdminPagesAPI(response, request)
		return response
	}
	base := "/api/v1/server/administration/pages"

	localizedRequest := httptest.NewRequest(http.MethodGet, base+"/missing", nil)
	localizedRequest.Header.Set("Accept-Language", "fr")
	localizedRequest = localizedRequest.WithContext(admin.WithContext(localizedRequest.Context(), account))
	localizedResponse := httptest.NewRecorder()
	srv.handleAdminPagesAPI(localizedResponse, localizedRequest)
	if localizedResponse.Code != http.StatusNotFound || !strings.Contains(localizedResponse.Body.String(), "La page demandée est introuvable.") {
		t.Fatalf("localized missing-page response = %d %s", localizedResponse.Code, localizedResponse.Body.String())
	}

	if response := call(http.MethodGet, base, "", false); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list status = %d, want 401", response.Code)
	}
	listed := call(http.MethodGet, base, "", true)
	if listed.Code != http.StatusOK || listed.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("authenticated list status/cache = %d/%q, body=%s", listed.Code, listed.Header().Get("Cache-Control"), listed.Body.String())
	}
	var result struct {
		Data struct {
			Pages []managedAdminPage `json:"pages"`
		} `json:"data"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &result); err != nil || len(result.Data.Pages) != len(adminManagedPages)-1 {
		t.Fatalf("managed page list = %d entries, error=%v", len(result.Data.Pages), err)
	}
	for _, page := range result.Data.Pages {
		if page.Slug == "footer" {
			t.Fatal("Footer appeared in the API-managed page list")
		}
	}

	preview := call(http.MethodPost, base+"/about/preview", `{"format":"md","body":"# Hello\n\n<script>run()</script>"}`, true)
	var previewResult struct {
		Data struct {
			HTML string `json:"html"`
		} `json:"data"`
	}
	if preview.Code != http.StatusOK || json.Unmarshal(preview.Body.Bytes(), &previewResult) != nil || strings.Contains(previewResult.Data.HTML, "<script") || !strings.Contains(previewResult.Data.HTML, "<h3>Hello</h3>") {
		t.Fatalf("Markdown preview status/body = %d/%s", preview.Code, preview.Body.String())
	}
	updated := call(http.MethodPatch, base+"/about", `{"format":"md","body":"# Updated"}`, true)
	if updated.Code != http.StatusOK {
		t.Fatalf("update page status = %d, body=%s", updated.Code, updated.Body.String())
	}
	if got := call(http.MethodGet, base+"/about", "", true); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "Updated") {
		t.Fatalf("read updated page status/body = %d/%s", got.Code, got.Body.String())
	}
	if reset := call(http.MethodDelete, base+"/about", "", true); reset.Code != http.StatusOK || !strings.Contains(reset.Body.String(), `"reset":true`) {
		t.Fatalf("reset page status/body = %d/%s", reset.Code, reset.Body.String())
	}
	for _, tc := range []struct {
		method string
		path   string
		body   string
		status int
	}{
		{http.MethodGet, base + "/footer", "", http.StatusNotFound},
		{http.MethodPatch, base + "/footer", `{"format":"html","body":"<p>Footer</p>"}`, http.StatusNotFound},
		{http.MethodPost, base + "/footer/preview", `{"format":"html","body":"<p>Footer</p>"}`, http.StatusNotFound},
		{http.MethodPost, base + "/unknown/preview", `{"format":"md","body":"text"}`, http.StatusNotFound},
		{http.MethodPost, base + "/contact/preview", `{"format":"md","body":"text"}`, http.StatusBadRequest},
		{http.MethodPatch, base + "/about", `{"format":"invalid","body":"text"}`, http.StatusBadRequest},
		{http.MethodPost, base + "/about/preview", `{"format":"md","body":"text","unknown":true}`, http.StatusBadRequest},
		{http.MethodPost, base, "", http.StatusMethodNotAllowed},
	} {
		if response := call(tc.method, tc.path, tc.body, true); response.Code != tc.status {
			t.Errorf("%s %s status = %d, want %d; body=%s", tc.method, tc.path, response.Code, tc.status, response.Body.String())
		}
	}
}

func TestContactPageSettingsValidationAndEncryptedPersistence(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings map[string]any
		wantErr  string
	}{
		{"empty", nil, "contact settings are required"},
		{"enabled type", map[string]any{"enabled": "yes"}, "enabled must be a boolean"},
		{"captcha value", map[string]any{"captcha": "unknown"}, "captcha must be simple, recaptcha or hcaptcha"},
		{"site key length", map[string]any{"captcha_site_key": strings.Repeat("x", 2049)}, "captcha_site_key is invalid"},
		{"secret type", map[string]any{"captcha_secret_key": 9}, "captcha_secret_key is invalid"},
		{"secret length", map[string]any{"captcha_secret_key": strings.Repeat("x", 4097)}, "captcha_secret_key is invalid"},
		{"clear flag type", map[string]any{"clear_captcha_secret": "true"}, "clear_captcha_secret must be a boolean"},
		{"configured flag type", map[string]any{"captcha_secret_configured": "true"}, "captcha_secret_configured must be a boolean"},
		{"antispam type", map[string]any{"antispam": "honeypot"}, "antispam must be an object"},
		{"antispam key", map[string]any{"antispam": map[string]any{"unexpected": true}}, "unsupported contact antispam setting: unexpected"},
		{"top-level key", map[string]any{"unexpected": true}, "unsupported contact setting: unexpected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateContactPageSettings(tc.settings)
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("validateContactPageSettings() error = %v, want %q", err, tc.wantErr)
			}
		})
	}
	valid := map[string]any{
		"enabled": true, "captcha": "simple", "captcha_site_key": "site-key",
		"captcha_secret_key": "secret-value", "captcha_secret_configured": false,
		"clear_captcha_secret": false,
		"antispam":             map[string]any{"honeypot": true, "max_links": 2, "blocked_words": []any{"spam"}},
	}
	if err := validateContactPageSettings(valid); err != nil {
		t.Fatalf("validateContactPageSettings(valid) error = %v", err)
	}

	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	encryptionKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	srv := &Server{config: &config.Config{EncryptionKey: encryptionKey}}
	if err := srv.writeAdminContactPageSettings(valid); err != nil {
		t.Fatalf("writeAdminContactPageSettings() error = %v", err)
	}
	if srv.config.Server.ContactPage.Captcha != "simple" || srv.config.Server.ContactPage.CaptchaSiteKey != "site-key" ||
		srv.config.Server.ContactPage.CaptchaSecretKey != "secret-value" {
		t.Fatalf("contact page config after save = %+v", srv.config.Server.ContactPage)
	}
	pagesFile, err := os.ReadFile(filepath.Join(configDir, "server.d", "pages.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pagesFile), "max_links: 2") || strings.Contains(string(pagesFile), "secret-value") {
		t.Fatalf("page configuration did not persist safe settings separately: %s", pagesFile)
	}
	secretsFile, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretsFile), "secret-value") {
		t.Fatal("contact CAPTCHA secret was written in plaintext")
	}
	if err := srv.writeAdminContactPageSettings(map[string]any{
		"captcha": "hcaptcha", "captcha_site_key": "site-key", "clear_captcha_secret": true,
	}); err != nil {
		t.Fatalf("writeAdminContactPageSettings(clear secret) error = %v", err)
	}
	if srv.config.Server.ContactPage.Captcha != "simple" || srv.config.Server.ContactPage.CaptchaSecretKey != "" {
		t.Fatalf("contact provider did not fall back safely after clearing its secret: %+v", srv.config.Server.ContactPage)
	}
	if err := srv.writeAdminContactPageSettings(map[string]any{
		"captcha": "recaptcha", "captcha_site_key": "", "captcha_secret_key": "replacement-secret",
	}); err != nil {
		t.Fatalf("writeAdminContactPageSettings(missing site key) error = %v", err)
	}
	if srv.config.Server.ContactPage.Captcha != "simple" || srv.config.Server.ContactPage.CaptchaSecretKey != "replacement-secret" {
		t.Fatalf("contact provider did not fall back without a site key: %+v", srv.config.Server.ContactPage)
	}
	if err := srv.writeAdminContactPageSettings(map[string]any{
		"captcha": "recaptcha", "captcha_site_key": "replacement-site-key",
	}); err != nil {
		t.Fatalf("writeAdminContactPageSettings(complete provider) error = %v", err)
	}
	if srv.config.Server.ContactPage.Captcha != "recaptcha" || srv.config.Server.ContactPage.CaptchaSiteKey != "replacement-site-key" {
		t.Fatalf("complete contact CAPTCHA provider was not enabled: %+v", srv.config.Server.ContactPage)
	}
}

func TestAdminPageEditorRendersIndexAndFooterForm(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{ApplicationName: "TachyonCI", AdminPath: "administration", APIVersion: "v1"}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	account := &admin.Account{ID: 1, Username: "operator"}
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/server/administration/pages", "Managed pages"},
		{"/server/administration/pages/footer", "Footer"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, tc.path, nil)
			request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: account.ID, Username: account.Username}))
			response := httptest.NewRecorder()
			srv.handleAdminPageEditor(response, request)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), tc.want) {
				t.Fatalf("GET %s = %d %q", tc.path, response.Code, response.Body.String())
			}
		})
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/administration/pages?lang=fr", nil)
	frenchRequest = frenchRequest.WithContext(admin.WithContext(frenchRequest.Context(), account))
	frenchResponse := httptest.NewRecorder()
	srv.handleAdminPageEditor(frenchResponse, frenchRequest)
	if frenchResponse.Code != http.StatusOK || !strings.Contains(frenchResponse.Body.String(), "Pages gérées") || !strings.Contains(frenchResponse.Body.String(), "À propos") || !strings.Contains(frenchResponse.Body.String(), "Valeurs intégrées utilisées") {
		t.Fatalf("French admin pages index = %d %s", frenchResponse.Code, frenchResponse.Body.String())
	}
	for _, tc := range []struct {
		path string
		want []string
	}{
		{"/server/administration/pages/contact?lang=fr", []string{"Paramètres du formulaire de signalement", "Activer le formulaire de signalement", "Fournisseur de captcha", "Clé secrète du captcha"}},
		{"/server/administration/pages/help?lang=fr", []string{"Pages: Aide", "Format du contenu", "Consignes du projet MCP", "Enregistrer les consignes MCP"}},
	} {
		request := httptest.NewRequest(http.MethodGet, tc.path, nil)
		request = request.WithContext(admin.WithContext(request.Context(), account))
		response := httptest.NewRecorder()
		srv.handleAdminPageEditor(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", tc.path, response.Code, response.Body.String())
		}
		for _, want := range tc.want {
			if !strings.Contains(response.Body.String(), want) {
				t.Errorf("GET %s omitted French text %q", tc.path, want)
			}
		}
	}
}

func TestAdminPageEditorValidatesPreviewForms(t *testing.T) {
	if body, err := adminPageBodyFromForm("en: Hello\nfr: Bonjour\n", true); err != nil {
		t.Fatalf("parse translated page body: %v", err)
	} else if _, ok := body.(map[string]any); !ok {
		t.Fatalf("translated page body type = %T, want map", body)
	}
	if _, err := adminPageBodyFromForm("en: [invalid", true); err == nil {
		t.Fatal("adminPageBodyFromForm accepted invalid YAML")
	}
	if body, err := adminPageBodyFromForm("plain text", false); err != nil || body != "plain text" {
		t.Fatalf("plain page body = (%v, %v), want raw string", body, err)
	}

	t.Setenv("CONFIG_DIR", t.TempDir())
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{ApplicationName: "TachyonCI", AdminPath: "administration", APIVersion: "v1"}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	path := "/server/administration/pages/about"
	adminContext := func(request *http.Request) *http.Request {
		return request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "operator"}))
	}
	stale := httptest.NewRequest(http.MethodPost, path, strings.NewReader(url.Values{"action": {"save"}}.Encode()))
	stale.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	stale = adminContext(stale)
	staleResponse := httptest.NewRecorder()
	srv.handleAdminPageEditor(staleResponse, stale)
	if staleResponse.Code != http.StatusBadRequest {
		t.Fatalf("page save without CSRF = %d, want 400", staleResponse.Code)
	}

	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {token}, "action": {"preview"}, "format": {"md"}, "body": {"# Preview"}}
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = adminContext(request)
	response := httptest.NewRecorder()
	srv.handleAdminPageEditor(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Preview") {
		t.Fatalf("page preview = %d %q", response.Code, response.Body.String())
	}
}

func TestAdminPageContentValidationAndRendering(t *testing.T) {
	tests := []struct {
		name      string
		slug      string
		format    string
		body      any
		wantError string
		wantHTML  string
	}{
		{name: "contact content is prohibited", slug: "contact", format: "md", body: "text", wantError: "contact settings do not accept page content"},
		{name: "header must be HTML", slug: "header", format: "md", body: "text", wantError: "header and footer content must use html format"},
		{name: "format is restricted", slug: "about", format: "yaml", body: "text", wantError: "format must be md, html or txt"},
		{name: "body type is restricted", slug: "about", format: "txt", body: 42, wantError: "body must be a string or language map"},
		{name: "translation keys are required", slug: "about", format: "txt", body: map[string]any{"": "text"}, wantError: "language keys must not be empty"},
		{name: "translations must be text", slug: "about", format: "txt", body: map[string]any{"en": 42}, wantError: "each translated body must be text"},
		{name: "markdown renders headings", slug: "about", format: "md", body: "# Heading", wantHTML: "<h3>Heading</h3>"},
		{name: "plain text escapes markup", slug: "about", format: "txt", body: "<script>alert(1)</script>", wantHTML: "&lt;script&gt;"},
		{name: "HTML removes scripts", slug: "about", format: "html", body: "<p>safe</p><script>alert(1)</script>", wantHTML: "<p>safe</p>"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateAdminPageContent(test.slug, test.format, test.body)
			if test.wantHTML != "" {
				if err != nil {
					t.Fatalf("validate page: %v", err)
				}
				rendered, _, renderErr := renderAdminPagePreview(test.slug, test.format, test.body)
				if renderErr != nil || !strings.Contains(string(rendered), test.wantHTML) {
					t.Fatalf("render page = %q, %v; want substring %q", rendered, renderErr, test.wantHTML)
				}
				if strings.Contains(string(rendered), "<script>") {
					t.Fatalf("unsafe script survived sanitization: %q", rendered)
				}
				return
			}
			if err == nil || err.Error() != test.wantError {
				t.Fatalf("validate page error = %v, want %q", err, test.wantError)
			}
		})
	}

	if err := validateAdminPageBody(strings.Repeat("x", maxAdminPageBodyBytes+1)); err == nil {
		t.Fatal("oversized page body was accepted")
	}
	if got := rawAdminPageBody("plain"); got != "plain" {
		t.Fatalf("raw string body = %q", got)
	}
	if got := rawAdminPageBody(map[string]any{"en": "Hello"}); !strings.Contains(got, "Hello") {
		t.Fatalf("raw translated body = %q", got)
	}
	if _, _, err := renderAdminPagePreview("about", "unknown", "text"); err == nil {
		t.Fatal("unsupported preview format was accepted")
	}
}

func TestAdminPageEditorSavesAndResetsWithCSRF(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{ApplicationName: "TachyonCI", AdminPath: "administration", APIVersion: "v1"}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	account := &admin.Account{ID: 1, Username: "operator"}
	path := "/server/administration/pages/about"
	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	post := func(values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request = request.WithContext(admin.WithContext(request.Context(), account))
		response := httptest.NewRecorder()
		srv.handleAdminPageEditor(response, request)
		return response
	}

	invalid := post(url.Values{
		"csrf_token": {token}, "action": {"save"}, "format": {"unsupported"}, "body": {"not saved"},
	})
	if invalid.Code != http.StatusBadRequest || !strings.Contains(invalid.Body.String(), "format must be md, html or txt") {
		t.Fatalf("invalid page save = %d %q", invalid.Code, invalid.Body.String())
	}
	if stored, err := readAdminPage(managedAdminPage{Slug: "about", Title: "About"}); err != nil || stored.Exists {
		t.Fatalf("invalid page save changed stored content: exists=%t err=%v", stored.Exists, err)
	}

	saved := post(url.Values{
		"csrf_token": {token}, "action": {"save"}, "format": {"md"}, "body": {"# Saved through the form"},
	})
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != path+"?saved=1" {
		t.Fatalf("valid page save status/location = %d/%q", saved.Code, saved.Header().Get("Location"))
	}
	stored, err := readAdminPage(managedAdminPage{Slug: "about", Title: "About"})
	if err != nil || !stored.Exists || stored.Format != "md" || stored.Body != "# Saved through the form" {
		t.Fatalf("saved page = exists:%t format:%q body:%v err:%v", stored.Exists, stored.Format, stored.Body, err)
	}

	resetRequest := httptest.NewRequest(http.MethodPost, path+"/delete", strings.NewReader(url.Values{"csrf_token": {token}, "action": {"delete"}, "confirm": {"about"}}.Encode()))
	resetRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resetRequest = resetRequest.WithContext(admin.WithContext(resetRequest.Context(), account))
	reset := httptest.NewRecorder()
	srv.handleAdminPageEditor(reset, resetRequest)
	if reset.Code != http.StatusSeeOther || reset.Header().Get("Location") != path+"?saved=reset" {
		t.Fatalf("page reset status/location = %d/%q", reset.Code, reset.Header().Get("Location"))
	}
	stored, err = readAdminPage(managedAdminPage{Slug: "about", Title: "About"})
	if err != nil || stored.Exists {
		t.Fatalf("reset page still exists: exists=%t err=%v", stored.Exists, err)
	}

	request := httptest.NewRequest(http.MethodGet, path+"?saved=reset", nil)
	request = request.WithContext(admin.WithContext(request.Context(), account))
	response := httptest.NewRecorder()
	srv.handleAdminPageEditor(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Page content reset to its built-in default.") {
		t.Fatalf("reset notice = %d %q", response.Code, response.Body.String())
	}
}

func TestAdminProfilePageEnforcesIdentityPathAndCSRF(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "operator", "correct-horse-battery")
	withAccount := func(request *http.Request) *http.Request {
		return request.WithContext(admin.WithContext(request.Context(), account))
	}
	path := "/server/administration/operator/profile"
	get := httptest.NewRequest(http.MethodGet, path, nil)
	get = withAccount(get)
	page := httptest.NewRecorder()
	srv.handleAdminProfilePage(page, get)
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || !strings.Contains(page.Body.String(), account.Email) {
		t.Fatalf("matching administrator profile page = %d, %q", page.Code, page.Body.String())
	}
	unsupportedMethod := httptest.NewRequest(http.MethodPut, path, nil)
	unsupportedMethod = withAccount(unsupportedMethod)
	methodResponse := httptest.NewRecorder()
	srv.handleAdminProfilePage(methodResponse, unsupportedMethod)
	if methodResponse.Code != http.StatusMethodNotAllowed || methodResponse.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("profile PUT status/Allow = %d/%q", methodResponse.Code, methodResponse.Header().Get("Allow"))
	}

	wrongPath := httptest.NewRequest(http.MethodGet, "/server/administration/another-admin/profile", nil)
	wrongPath = withAccount(wrongPath)
	denied := httptest.NewRecorder()
	srv.handleAdminProfilePage(denied, wrongPath)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("mismatched profile path status = %d, want 403", denied.Code)
	}

	session := "profile-test-session"
	token, err := srv.csrfManager.GenerateToken("admin:" + session)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"action": {"unexpected"}, "csrf_token": {token}}
	post := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	post = withAccount(post)
	badAction := httptest.NewRecorder()
	srv.handleAdminProfilePage(badAction, post)
	if badAction.Code != http.StatusBadRequest || !strings.Contains(badAction.Body.String(), "Choose a valid profile action.") {
		t.Fatalf("unknown profile action response = %d, %q", badAction.Code, badAction.Body.String())
	}
}

func TestAdminTOTPLoginPageRequiresGETAndPartialSession(t *testing.T) {
	srv := &Server{}
	post := httptest.NewRecorder()
	srv.handleAdminTOTPLoginPage(post, httptest.NewRequest(http.MethodPost, "/server/auth/2fa", nil))
	if post.Code != http.StatusMethodNotAllowed || post.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("TOTP login POST status/Allow = %d/%q", post.Code, post.Header().Get("Allow"))
	}
	get := httptest.NewRecorder()
	srv.handleAdminTOTPLoginPage(get, httptest.NewRequest(http.MethodGet, "/server/auth/2fa", nil))
	if get.Code != http.StatusSeeOther || get.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("TOTP login without partial session = %d/%q", get.Code, get.Header().Get("Location"))
	}
}

func TestAdminMaintenancePageShowsDiagnosticsAndTestsDatabaseWithCSRF(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account, err := srv.adminService.CreatePrimary(context.Background(), srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "maintenance-steward", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create test administrator: %v", err)
	}
	session, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatalf("generate administrator session: %v", err)
	}
	path := "/server/administration/maintenance"
	get := httptest.NewRequest(http.MethodGet, path, nil)
	get.Header.Set("Accept", "text/html")
	get.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	page := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(page, get)
	if page.Code != http.StatusOK {
		t.Fatalf("GET maintenance page = %d: %s", page.Code, page.Body.String())
	}
	for _, expected := range []string{"Database self-healing", "Disk cleanup threshold", "Diagnostics and recovery"} {
		if !strings.Contains(page.Body.String(), expected) {
			t.Errorf("maintenance page is missing %q", expected)
		}
	}
	if strings.Contains(page.Body.String(), "not configured in this build") {
		t.Fatal("maintenance page still shows the placeholder")
	}

	if strings.Contains(page.Body.String(), "Test connection") || strings.Contains(page.Body.String(), "maintenance_connection_test") {
		t.Fatal("read-only maintenance page exposes a connection test action")
	}
	for _, pattern := range registeredPatterns(srv.router) {
		if pattern == "POST /server/administration/maintenance" {
			t.Fatal("read-only maintenance page has a POST route")
		}
	}
}

func TestAdminMetricsAndInfoPagesRenderLiveValues(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	collector := metrics.NewCollector()
	collector.RecordBuildQueued()
	collector.RecordAPIRequest("/api/v1/projects", http.StatusOK, 100*time.Millisecond)
	srv := &Server{
		config: &config.Config{
			Server:   config.ServerSettings{ApplicationName: "TachyonCI test", Mode: "test", AdminPath: "administration", APIVersion: "v1"},
			Database: config.DatabaseConfig{Type: "sqlite"},
		},
		templateRenderer: renderer,
		metricsCollector: collector,
		csrfManager:      NewCSRFManager(),
		startedAt:        time.Now().Add(-time.Minute),
	}
	account := &admin.Account{ID: 1, Username: "operator", Email: "operator@example.test"}
	for _, tc := range []struct {
		path    string
		handler http.HandlerFunc
		want    []string
	}{
		{"/server/administration/metrics", srv.handleAdminMetrics, []string{"Metrics", "Queued", "API"}},
		{"/server/administration/info", srv.handleAdminInfo, []string{"Server information", "sqlite", "TachyonCI test"}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req = req.WithContext(admin.WithContext(context.Background(), account))
			rec := httptest.NewRecorder()
			tc.handler(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET status = %d, body=%q", rec.Code, rec.Body.String())
			}
			for _, text := range tc.want {
				if !strings.Contains(rec.Body.String(), text) {
					t.Errorf("page does not contain %q", text)
				}
			}
			if tc.path == "/server/administration/info" {
				frenchRequest := httptest.NewRequest(http.MethodGet, tc.path+"?lang=fr", nil)
				frenchRequest = frenchRequest.WithContext(admin.WithContext(context.Background(), account))
				frenchResponse := httptest.NewRecorder()
				tc.handler(frenchResponse, frenchRequest)
				if frenchResponse.Code != http.StatusOK || !strings.Contains(frenchResponse.Body.String(), "Informations du serveur") || !strings.Contains(frenchResponse.Body.String(), "Système d’exploitation") {
					t.Fatalf("French server information page = %d %s", frenchResponse.Code, frenchResponse.Body.String())
				}
			}
		})
	}
}

func TestAdminMetricsAndInfoPagesRejectMutationMethods(t *testing.T) {
	srv := &Server{}
	for _, handler := range []http.HandlerFunc{srv.handleAdminMetrics, srv.handleAdminInfo} {
		req := httptest.NewRequest(http.MethodPost, "/server/administration", nil)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("POST status/Allow = %d/%q, want 405/GET", rec.Code, rec.Header().Get("Allow"))
		}
	}
}

func TestAdminSettingsNeverRendersConfigurationSecrets(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config: &config.Config{
			EncryptionKey: "settings-encryption-secret",
			WebhookSecret: "settings-webhook-secret",
			// trufflehog:ignore
			Database: config.DatabaseConfig{Type: "postgres", DSN: "postgres://private-user:private-password@db/private"}, // trufflehog:ignore
			Server:   config.ServerSettings{ApplicationName: "TachyonCI settings", AdminPath: "administration", APIVersion: "v1", Domain: "detected.example.test", CORS: "https://app.example.test"},
		},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/settings", nil)
	request = request.WithContext(admin.WithContext(context.Background(), &admin.Account{ID: 1, Username: "operator"}))
	response := httptest.NewRecorder()
	srv.handleAdminSettings(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET settings status = %d, body=%q", response.Code, response.Body.String())
	}
	for _, secret := range []string{"settings-encryption-secret", "settings-webhook-secret", "private-user", "private-password", "postgres://"} {
		if strings.Contains(response.Body.String(), secret) {
			t.Errorf("settings page exposed sensitive configuration value %q", secret)
		}
	}
	if !strings.Contains(response.Body.String(), "TachyonCI settings") || !strings.Contains(response.Body.String(), "postgres") || !strings.Contains(response.Body.String(), "Detected FQDN (reference only)</dt><dd>detected.example.test") {
		t.Fatal("settings page omitted configured values or the reference-only FQDN label")
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/administration/settings", nil)
	frenchRequest.Header.Set("Accept-Language", "fr")
	frenchRequest = frenchRequest.WithContext(admin.WithContext(context.Background(), &admin.Account{ID: 1, Username: "operator"}))
	frenchResponse := httptest.NewRecorder()
	srv.handleAdminSettings(frenchResponse, frenchRequest)
	if frenchResponse.Code != http.StatusOK || !strings.Contains(frenchResponse.Body.String(), "Paramètres") || !strings.Contains(frenchResponse.Body.String(), "FQDN détecté (référence uniquement)") {
		t.Fatalf("French settings page = %d %s", frenchResponse.Code, frenchResponse.Body.String())
	}
}

func TestAdminDashboardRendersLiveCountsAndRequiresAdministrator(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{ApplicationName: "TachyonCI dashboard", Mode: "test", AdminPath: "administration", APIVersion: "v1"}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
		projectService:   projects.NewService(db),
		buildService:     builds.NewService(db),
		userService:      users.NewService(db),
		nodeService:      nodes.NewService(db),
		metricsCollector: metrics.NewCollector(),
		requestStats:     &publicRequestStats{},
		startedAt:        time.Now().Add(-time.Hour),
	}
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(db), nil)
	if err := srv.auditService.Log(ctx, &audit.AuditEvent{Action: "settings.update", Username: "operator", Resource: "settings", Success: true}); err != nil {
		t.Fatal(err)
	}
	srv.metricsCollector.RecordAPIRequest("/api/v1/projects", http.StatusInternalServerError, time.Second)
	srv.requestStats.recordRequest(time.Now())
	path := "/server/administration"
	unauthorized := httptest.NewRecorder()
	srv.handleAdminDashboard(unauthorized, httptest.NewRequest(http.MethodGet, path, nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET status = %d, want 401", unauthorized.Code)
	}
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request = request.WithContext(admin.WithContext(ctx, &admin.Account{ID: 1, Username: "operator"}))
	response := httptest.NewRecorder()
	srv.handleAdminDashboard(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated GET status = %d, body=%q", response.Code, response.Body.String())
	}
	for _, expected := range []string{"Dashboard", "Projects", "Builds", "Users", "Online nodes", "Service status", "Uptime", "Requests in the last 24 hours", "API errors recorded", "Quick actions", "Recent activity", "settings.update", "Scheduled tasks", "Alerts"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("dashboard omitted %q", expected)
		}
	}
	for _, expected := range []string{`<div class="grid panel-grid">`, `<section class="panel" aria-labelledby="dashboard-status">`, `<section class="panel" aria-labelledby="dashboard-overview">`, `<section class="panel" aria-labelledby="dashboard-resources">`, `class="panel-title" id="dashboard-status"`, `class="panel-body"`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("dashboard omitted panel markup %q", expected)
		}
	}
	srv.maintenance.Store(true)
	frenchRequest := httptest.NewRequest(http.MethodGet, path, nil)
	frenchRequest.Header.Set("Accept-Language", "fr")
	frenchRequest = frenchRequest.WithContext(admin.WithContext(ctx, &admin.Account{ID: 1, Username: "operator"}))
	frenchResponse := httptest.NewRecorder()
	srv.handleAdminDashboard(frenchResponse, frenchRequest)
	if frenchResponse.Code != http.StatusOK {
		t.Fatalf("French dashboard status = %d, body=%q", frenchResponse.Code, frenchResponse.Body.String())
	}
	for _, expected := range []string{"Tableau de bord", "En maintenance", "Le serveur est en maintenance"} {
		if !strings.Contains(frenchResponse.Body.String(), expected) {
			t.Errorf("French dashboard omitted %q", expected)
		}
	}
	if strings.Contains(frenchResponse.Body.String(), "The server is in maintenance mode") {
		t.Fatal("French dashboard rendered the English maintenance alert")
	}
}

func TestDashboardTaskStatusUsesTranslations(t *testing.T) {
	for status, want := range map[string]string{"error": "Erreur", "failed": "Échec", "running": "En cours", "success": "Réussie"} {
		if got := dashboardTaskStatus("fr", status); got != want {
			t.Errorf("dashboardTaskStatus(fr, %q) = %q, want %q", status, got, want)
		}
	}
}

func TestAdminSectionPagesRenderOnlyForAuthenticatedAdministrators(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tokenStore := admin.NewSetupTokenStore(serverTempDir(t))
	adminService := admin.NewService(db, users.NewService(db), tokenStore)
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config: &config.Config{
			Server: config.ServerSettings{
				ApplicationName: "TachyonCI test", Mode: "test", Host: "127.0.0.1", Port: 64580,
				AdminPath: "administration", APIVersion: "v1",
				Backup: config.BackupConfig{Password: "configured-secret"},
				Footer: config.FooterConfig{CookieConsent: config.CookieConsentConfig{Enabled: true}},
			},
			Privacy: config.PrivacyConfig{HashReportIPs: true, ConsentPolicyVersion: "privacy-test-v1"},
		},
		db:               db,
		adminService:     adminService,
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	blocklists, err := blocklist.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.blocklistManager = blocklists
	adminAccount := &admin.Account{ID: 1, Username: "operator", Email: "operator@example.test"}
	for _, section := range adminSectionDefinitions {
		t.Run(section.Path, func(t *testing.T) {
			if section.Path == "/backup" {
				backupDir := t.TempDir()
				t.Setenv("BACKUP_DIR", backupDir)
				if err := os.WriteFile(filepath.Join(backupDir, "tachyonci_backup_2026-11-27_120000.tar.gz"), []byte("fixture"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(backupDir, "tachyonci_backup_2026-11-27_120000.tar.gz.enc"), []byte("encrypted-fixture"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			path := "/server/administration" + section.Path
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req = req.WithContext(admin.WithContext(context.Background(), adminAccount))
			rec := httptest.NewRecorder()
			if section.Path == "/security" {
				srv.handleAdminOperatorSecurityPage(rec, req)
			} else {
				srv.handleAdminSection(rec, req)
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("authenticated GET status = %d, body=%q", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), `class="page-title"`) || !strings.Contains(rec.Body.String(), section.Title) {
				t.Fatalf("rendered page is missing its title %q", section.Title)
			}
			if section.Path == "/network" {
				for _, expected := range []string{"127.0.0.1", "64580", "TLS enabled", "Tor hidden service", "I2P eepsite"} {
					if !strings.Contains(rec.Body.String(), expected) {
						t.Errorf("network overview does not contain %q", expected)
					}
				}
			}
			if section.Path == "/privacy" {
				for _, expected := range []string{"Hash IP addresses in security reports", "privacy-test-v1", "Show consent banner until acknowledged", "Save privacy settings"} {
					if !strings.Contains(rec.Body.String(), expected) {
						t.Errorf("privacy overview does not contain %q", expected)
					}
				}
			}
			if section.Path == "/security/auth" && (!strings.Contains(rec.Body.String(), "Local username and password") || !strings.Contains(rec.Body.String(), "/operator/profile/security")) {
				t.Fatal("authentication page did not show the current sign-in policy and TOTP management link")
			}
			if section.Path == "/security/allowlist" {
				for _, expected := range []string{"Check an IP address", `name="action" value="check"`, `name="csrf_token"`, "Authentication is still required"} {
					if !strings.Contains(rec.Body.String(), expected) {
						t.Errorf("allowlist page does not contain %q", expected)
					}
				}
			}
			if section.Path == "/network/geoip" {
				for _, expected := range []string{"GeoIP country filtering", `name="deny_countries"`, `name="allow_countries"`, `name="unknown_behavior"`, `name="tor_behavior"`, `name="content_restrictions"`, `name="presets"`, `name="csrf_token"`, "GeoIP database status", "Save country preset"} {
					if !strings.Contains(rec.Body.String(), expected) {
						t.Errorf("GeoIP page does not contain %q", expected)
					}
				}
				frenchRequest := httptest.NewRequest(http.MethodGet, path+"?lang=fr", nil)
				frenchRequest = frenchRequest.WithContext(admin.WithContext(context.Background(), adminAccount))
				frenchResponse := httptest.NewRecorder()
				srv.handleAdminSection(frenchResponse, frenchRequest)
				for _, expected := range []string{"Filtrage des pays GeoIP", "Enregistrer la politique GeoIP", "Comportement pour une localisation inconnue", "Restrictions de contenu (JSON)", "État des bases GeoIP"} {
					if !strings.Contains(frenchResponse.Body.String(), expected) {
						t.Errorf("French GeoIP page does not contain %q", expected)
					}
				}
			}
			if section.Path == "/maintenance" {
				for _, expected := range []string{"Database self-healing", "Diagnostics and recovery", "View service health"} {
					if !strings.Contains(rec.Body.String(), expected) {
						t.Errorf("maintenance page does not contain %q", expected)
					}
				}
				frenchRequest := httptest.NewRequest(http.MethodGet, path+"?lang=fr", nil)
				frenchRequest = frenchRequest.WithContext(admin.WithContext(context.Background(), adminAccount))
				frenchResponse := httptest.NewRecorder()
				srv.handleAdminSection(frenchResponse, frenchRequest)
				for _, expected := range []string{"Diagnostic et récupération", "Afficher l’état du service"} {
					if !strings.Contains(frenchResponse.Body.String(), expected) {
						t.Errorf("French maintenance page does not contain %q", expected)
					}
				}
			}
			if section.Path == "/compliance" {
				for _, expected := range []string{"Enabled standards", "Report a data breach", "Save breach report"} {
					if !strings.Contains(rec.Body.String(), expected) {
						t.Errorf("compliance page does not contain %q", expected)
					}
				}
				frenchRequest := httptest.NewRequest(http.MethodGet, path+"?lang=fr", nil)
				frenchRequest = frenchRequest.WithContext(admin.WithContext(context.Background(), adminAccount))
				frenchResponse := httptest.NewRecorder()
				srv.handleAdminSection(frenchResponse, frenchRequest)
				for _, expected := range []string{"Normes activées", "Signaler une violation de données", "Enregistrer le signalement"} {
					if !strings.Contains(frenchResponse.Body.String(), expected) {
						t.Errorf("French compliance page does not contain %q", expected)
					}
				}
			}
			if section.Path == "/network/blocklists" {
				for _, expected := range []string{"Blocklist settings", `name="action" value="save_settings"`, "/network/blocklists/update", "/network/blocklists/sources", `method="get"`, `name="csrf_token"`, "firehol_level1", "Source format"} {
					if !strings.Contains(rec.Body.String(), expected) {
						t.Errorf("blocklists page does not contain %q", expected)
					}
				}
			}
			if section.Path == "/backup" {
				for _, expected := range []string{"Test backup", "Test newest full backup and available incrementals", `id="backup-test-default-password"`, "Restore and restart server", `name="confirm"`, "Type RESTORE to confirm", `name="scheduled_backup_password"`, `name="csrf_token"`, "/backup/settings", `name="backup.schedule"`, `name="import.max_ratio"`, "/backup/password\"", `name="current_password"`, `name="confirm_password"`, `name="confirm_high" value="on"`} {
					if !strings.Contains(rec.Body.String(), expected) {
						t.Errorf("backup page does not contain %q", expected)
					}
				}
			}

			unauthenticated := httptest.NewRecorder()
			srv.handleAdminSection(unauthenticated, httptest.NewRequest(http.MethodGet, path, nil))
			if unauthenticated.Code != http.StatusUnauthorized {
				t.Errorf("unauthenticated GET status = %d, want %d", unauthenticated.Code, http.StatusUnauthorized)
			}
		})
	}
}

func TestAdminUpdateSectionOffersCSRFProtectedReleaseChannelForm(t *testing.T) {
	t.Setenv("CONFIG_DIR", serverTempDir(t))
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{ApplicationName: "TachyonCI test", AdminPath: "administration", Update: config.UpdateConfig{Branch: "stable"}}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	account := &admin.Account{ID: 1, Username: "operator", Email: "operator@example.test"}
	req := httptest.NewRequest(http.MethodGet, "/server/administration/updates", nil)
	req = req.WithContext(admin.WithContext(context.Background(), account))
	rec := httptest.NewRecorder()
	srv.handleAdminSection(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body=%q", rec.Code, rec.Body.String())
	}
	for _, expected := range []string{`method="post" action="/server/administration/updates"`, `name="csrf_token"`, `name="update.branch"`, `value="stable"`, `value="beta"`, `value="devel"`, `name="update.auto_install"`, `name="update.defer_days"`, `name="update.cli_min_version"`, `name="update.agent_min_version"`, `action="/server/administration/updates/check"`, `action="/server/administration/restart"`, `name="confirm"`} {
		if !strings.Contains(rec.Body.String(), expected) {
			t.Errorf("updates page does not contain %q", expected)
		}
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/administration/updates?lang=fr", nil)
	frenchRequest = frenchRequest.WithContext(admin.WithContext(context.Background(), account))
	frenchResponse := httptest.NewRecorder()
	srv.handleAdminSection(frenchResponse, frenchRequest)
	for _, expected := range []string{"Canal de publication", "Enregistrer les paramètres de mise à jour", "Redémarrer le serveur"} {
		if !strings.Contains(frenchResponse.Body.String(), expected) {
			t.Errorf("French updates page does not contain %q", expected)
		}
	}

	post := httptest.NewRequest(http.MethodPost, "/server/administration/updates", strings.NewReader("branch=beta"))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(admin.WithContext(context.Background(), account))
	denied := httptest.NewRecorder()
	srv.handleAdminSection(denied, post)
	if denied.Code != http.StatusBadRequest || !strings.Contains(denied.Body.String(), "form expired") {
		t.Fatalf("POST without CSRF = %d, body=%q; want a rejected stale form", denied.Code, denied.Body.String())
	}
	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{
		"csrf_token": {token}, "update.branch": {"beta"}, "update.auto_install": {"on"},
		"update.defer_days": {"7"}, "update.cli_min_version": {"20261202120000-beta"},
		"update.agent_min_version": {""},
	}
	save := httptest.NewRequest(http.MethodPost, "/server/administration/updates", strings.NewReader(values.Encode()))
	save.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	save = save.WithContext(admin.WithContext(context.Background(), account))
	saved := httptest.NewRecorder()
	srv.handleAdminSection(saved, save)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != "/server/administration/updates?saved=1" || srv.config.Server.Update.Branch != "beta" || !srv.config.Server.Update.AutoInstall || srv.config.Server.Update.DeferDays != 7 {
		t.Fatalf("save nested update settings = %d Location=%q body=%q settings=%+v", saved.Code, saved.Header().Get("Location"), saved.Body.String(), srv.config.Server.Update)
	}
}

func TestAdminBackupSettingsFormSavesValidatedRetentionAndHourlySchedule(t *testing.T) {
	t.Setenv("CONFIG_DIR", serverTempDir(t))
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config: &config.Config{Server: config.ServerSettings{
			ApplicationName: "TachyonCI test", AdminPath: "administration",
			Backup: config.BackupConfig{Enabled: true, Retention: config.BackupRetentionConfig{MaxBackups: 1, MaxTotalSize: "10%"}},
		}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	account := &admin.Account{ID: 1, Username: "operator"}
	csrfToken, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{
		"csrf_token": {csrfToken}, "backup.enabled": {"on"}, "backup.hourly_enabled": {"on"},
		"backup.schedule": {"0 2 * * *"}, "backup.retention.max_backups": {"3"},
		"backup.retention.keep_weekly": {"2"}, "backup.retention.keep_monthly": {"1"},
		"backup.retention.keep_yearly": {"0"}, "backup.retention.max_total_size": {"20%"},
		"import.max_archive_size": {"1G"}, "import.max_expanded_size": {"4G"},
		"import.max_files": {"10000"}, "import.max_file_size": {"512M"}, "import.max_ratio": {"100"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup/settings", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = request.WithContext(admin.WithContext(context.Background(), account))
	response := httptest.NewRecorder()
	srv.handleAdminSection(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Backup retention and schedule settings saved") {
		t.Fatalf("save backup settings = %d %s", response.Code, response.Body.String())
	}
	loaded, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Server.Backup.Enabled || !loaded.Server.Backup.HourlyEnabled || loaded.Server.Backup.Retention.MaxBackups != 3 || loaded.Server.Backup.Retention.KeepWeekly != 2 || loaded.Server.Backup.Retention.KeepMonthly != 1 || loaded.Server.Backup.Retention.MaxTotalSize != "20%" || !loaded.Server.Scheduler.Tasks["backup_hourly"].Enabled {
		t.Fatalf("loaded backup settings = %+v; scheduler=%+v", loaded.Server.Backup, loaded.Server.Scheduler.Tasks)
	}
}

func TestAdminBrandingSectionSavesThroughCSRFProtectedForm(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", serverTempDir(t))
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{ApplicationName: "Old name", Tagline: "Old tagline", AdminPath: "administration"}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	account := &admin.Account{ID: 1, Username: "operator", Email: "operator@example.test"}
	get := httptest.NewRequest(http.MethodGet, "/server/administration/branding", nil)
	get = get.WithContext(admin.WithContext(context.Background(), account))
	page := httptest.NewRecorder()
	srv.handleAdminSection(page, get)
	if page.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body=%q", page.Code, page.Body.String())
	}
	for _, expected := range []string{`action="/server/administration/branding"`, `name="csrf_token"`, `name="title"`, `name="tagline"`, `name="theme"`, `name="accent"`, `name="accent_enabled"`} {
		if !strings.Contains(page.Body.String(), expected) {
			t.Errorf("branding page does not contain %q", expected)
		}
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/administration/branding?lang=fr", nil)
	frenchRequest = frenchRequest.WithContext(admin.WithContext(context.Background(), account))
	frenchResponse := httptest.NewRecorder()
	srv.handleAdminSection(frenchResponse, frenchRequest)
	for _, expected := range []string{"Nom de l’application", "Thème par défaut", "Enregistrer la marque"} {
		if !strings.Contains(frenchResponse.Body.String(), expected) {
			t.Errorf("French branding page does not contain %q", expected)
		}
	}

	values := url.Values{"title": {"TachyonCI"}, "tagline": {"Build safer software"}, "theme": {"light"}, "accent": {"#123456"}, "accent_enabled": {"on"}}
	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	values.Set("csrf_token", token)
	post := httptest.NewRequest(http.MethodPost, "/server/administration/branding", strings.NewReader(values.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(admin.WithContext(context.Background(), account))
	result := httptest.NewRecorder()
	srv.handleAdminSection(result, post)
	if result.Code != http.StatusSeeOther || result.Header().Get("Location") != "/server/administration/branding?saved=1" {
		t.Fatalf("POST status/location = %d/%q, body=%q", result.Code, result.Header().Get("Location"), result.Body.String())
	}
	if srv.config.Server.ApplicationName != "TachyonCI" || srv.config.Server.Tagline != "Build safer software" {
		t.Fatalf("updated branding = %q / %q", srv.config.Server.ApplicationName, srv.config.Server.Tagline)
	}
	if srv.config.Server.UI.Theme != "light" || srv.config.Server.UI.Accent != "#123456" {
		t.Fatalf("updated UI settings = %+v", srv.config.Server.UI)
	}
	brandingFile, err := os.ReadFile(filepath.Join(os.Getenv("CONFIG_DIR"), "server.d", "branding.yml"))
	if err != nil || !strings.Contains(string(brandingFile), "theme: light") || !strings.Contains(string(brandingFile), "accent: '#123456'") {
		t.Fatalf("branding.yml = %q, error = %v", brandingFile, err)
	}
}

func TestAdminGeoIPPageSavesPolicyAndManagesPresetsWithoutJavaScript(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "geoip-operator", Email: "operator@example.test"}
	post := func(values url.Values) *httptest.ResponseRecorder {
		token, err := srv.csrfManager.GenerateToken("")
		if err != nil {
			t.Fatal(err)
		}
		values.Set("csrf_token", token)
		request := httptest.NewRequest(http.MethodPost, "/server/administration/network/geoip", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request = request.WithContext(admin.WithContext(context.Background(), account))
		response := httptest.NewRecorder()
		srv.handleAdminSection(response, request)
		return response
	}
	settings := post(url.Values{
		"action":         {"save"},
		"deny_countries": {"us, ca, US"}, "allow_countries": {"gb"},
		"unknown_behavior": {"block"}, "tor_behavior": {"allow"},
		"content_restrictions": {`{"US":["project:42"]}`}, "presets": {"north_america: US, CA"},
		"preset_name": {"trusted"}, "preset_source": {"allow"},
	})
	if settings.Code != http.StatusSeeOther || settings.Header().Get("Location") != "/server/administration/network/geoip?saved=1" {
		t.Fatalf("save GeoIP policy = %d Location=%q body=%s", settings.Code, settings.Header().Get("Location"), settings.Body.String())
	}
	if strings.Join(srv.config.Server.GeoIP.DenyCountries, ",") != "US,CA" || strings.Join(srv.config.Server.GeoIP.AllowCountries, ",") != "GB" {
		t.Fatalf("saved GeoIP policy = %+v", srv.config.Server.GeoIP)
	}
	if srv.config.Server.GeoIP.UnknownBehavior != "block" || srv.config.Server.GeoIP.TorBehavior != "allow" || strings.Join(srv.config.Server.GeoIP.ContentRestrictions["US"], ",") != "project:42" || strings.Join(srv.config.Server.GeoIP.Presets["trusted"], ",") != "GB" || strings.Join(srv.config.Server.GeoIP.Presets["north_america"], ",") != "US,CA" {
		t.Fatalf("saved GeoIP settings = %+v", srv.config.Server.GeoIP)
	}
	preset := post(url.Values{"action": {"save_preset"}, "preset_name": {"trusted"}, "preset_source": {"allow"}, "allow_countries": {"gb, ca"}})
	if preset.Code != http.StatusOK || !strings.Contains(preset.Body.String(), "Country preset saved") || strings.Join(srv.config.Server.GeoIP.Presets["trusted"], ",") != "GB,CA" {
		t.Fatalf("save GeoIP preset = %d body=%s settings=%+v", preset.Code, preset.Body.String(), srv.config.Server.GeoIP)
	}
	apply := post(url.Values{"action": {"apply_preset"}, "preset": {"trusted"}, "preset_target": {"deny"}})
	if apply.Code != http.StatusOK || !strings.Contains(apply.Body.String(), "Preset loaded into the form") || !strings.Contains(apply.Body.String(), `value="GB, CA"`) {
		t.Fatalf("apply GeoIP preset = %d body=%s", apply.Code, apply.Body.String())
	}
	invalid := post(url.Values{"action": {"apply_preset"}, "preset": {"missing"}, "preset_target": {"deny"}})
	if invalid.Code != http.StatusBadRequest || !strings.Contains(invalid.Body.String(), "Choose a saved country preset") {
		t.Fatalf("missing GeoIP preset = %d body=%s", invalid.Code, invalid.Body.String())
	}
	invalidPreset := post(url.Values{"action": {"save_preset"}, "preset_name": {"invalid name"}, "preset_source": {"deny"}, "deny_countries": {"US"}})
	if invalidPreset.Code != http.StatusBadRequest || srv.config.Server.GeoIP.Presets["invalid name"] != nil {
		t.Fatalf("invalid GeoIP preset persisted = %d body=%s settings=%+v", invalidPreset.Code, invalidPreset.Body.String(), srv.config.Server.GeoIP.Presets)
	}
}

func TestAdminSchedulerPageEnforcesAuthenticationCSRFAndTaskValidation(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	jobs, err := scheduler.NewWithDatabase(db, scheduler.Options{
		NodeID: "admin-page-test",
		RecordFailureAudit: func(_ context.Context, action string, task scheduler.Task, taskErr error) error {
			t.Errorf("unexpected scheduler failure audit %s for %s: %v", action, task.Name, taskErr)
			return nil
		},
		Tasks: []scheduler.Task{{ID: "cleanup", Name: "Cleanup", Schedule: "@hourly", Enabled: true, Run: func(context.Context) error { return nil }}},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{ApplicationName: "TachyonCI test", AdminPath: "administration"}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
		scheduler:        jobs,
	}
	account := &admin.Account{ID: 1, Username: "operator", Email: "operator@example.test"}

	unauthorized := httptest.NewRecorder()
	srv.handleAdminScheduler(unauthorized, httptest.NewRequest(http.MethodGet, "/server/administration/scheduler", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET status = %d, want 401", unauthorized.Code)
	}

	get := httptest.NewRequest(http.MethodGet, "/server/administration/scheduler?task=cleanup", nil)
	get = get.WithContext(admin.WithContext(context.Background(), account))
	page := httptest.NewRecorder()
	srv.handleAdminScheduler(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Cleanup") {
		t.Fatalf("authenticated GET = %d, body=%q", page.Code, page.Body.String())
	}
	if _, err := db.Exec(context.Background(), "UPDATE scheduler_tasks SET last_status = ? WHERE id = ?", "internal_unknown_state", "cleanup"); err != nil {
		t.Fatal(err)
	}
	unknownStatusRequest := httptest.NewRequest(http.MethodGet, "/server/administration/scheduler?task=cleanup&lang=fr", nil)
	unknownStatusRequest = unknownStatusRequest.WithContext(admin.WithContext(context.Background(), account))
	unknownStatusPage := httptest.NewRecorder()
	srv.handleAdminScheduler(unknownStatusPage, unknownStatusRequest)
	if unknownStatusPage.Code != http.StatusOK || !strings.Contains(unknownStatusPage.Body.String(), "État inconnu") || strings.Contains(unknownStatusPage.Body.String(), "internal_unknown_state") {
		t.Fatalf("unknown scheduler status was not safely localized: %d %s", unknownStatusPage.Code, unknownStatusPage.Body.String())
	}

	postScheduler := func(values url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/server/administration/scheduler", strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(admin.WithContext(context.Background(), account))
		rec := httptest.NewRecorder()
		srv.handleAdminScheduler(rec, req)
		return rec
	}
	stale := postScheduler(url.Values{"task_id": {"cleanup"}, "action": {"update"}})
	if stale.Code != http.StatusBadRequest || !strings.Contains(stale.Body.String(), "form expired") {
		t.Fatalf("POST without CSRF = %d, body=%q", stale.Code, stale.Body.String())
	}

	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	for _, values := range []url.Values{
		{"csrf_token": {token}, "task_id": {"missing"}, "action": {"enable"}},
		{"csrf_token": {token}, "task_id": {"cleanup"}, "action": {"update"}, "schedule": {"not a schedule"}, "enabled": {"true"}},
		{"csrf_token": {token}, "task_id": {"cleanup"}, "action": {"unknown"}},
	} {
		if got := postScheduler(values); got.Code != http.StatusBadRequest {
			t.Errorf("invalid scheduler POST status = %d, body=%q", got.Code, got.Body.String())
		}
	}

	method := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, "/server/administration/scheduler", nil)
	request = request.WithContext(admin.WithContext(context.Background(), account))
	srv.handleAdminScheduler(method, request)
	if method.Code != http.StatusMethodNotAllowed || method.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("PUT status/Allow = %d/%q", method.Code, method.Header().Get("Allow"))
	}
}
