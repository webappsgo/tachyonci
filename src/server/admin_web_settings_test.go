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
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
)

func TestAdminRobotsPageSavesAndPreviewsWithoutJavaScript(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "robots-operator"}
	get := httptest.NewRequest(http.MethodGet, "http://tachyonci.example/server/administration/web/robots", nil)
	get = get.WithContext(admin.WithContext(context.Background(), account))
	page := httptest.NewRecorder()
	srv.handleAdminSection(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `id="robots-preview"`) || !strings.Contains(page.Body.String(), "Disallow: /server/administration") {
		t.Fatalf("robots page status/body = %d/%s", page.Code, page.Body.String())
	}

	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {token},
		"allow":      {"/\n/api"},
		"deny":       {"/server/administration"},
	}
	post := httptest.NewRequest(http.MethodPost, "http://tachyonci.example/server/administration/web/robots", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(admin.WithContext(context.Background(), account))
	saved := httptest.NewRecorder()
	srv.handleAdminSection(saved, post)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != "/server/administration/web/robots?saved=1" {
		t.Fatalf("save robots settings = %d Location=%q body=%s", saved.Code, saved.Header().Get("Location"), saved.Body.String())
	}
	if strings.Join(srv.config.Server.Robots.Allow, ",") != "/,/api" || strings.Join(srv.config.Server.Robots.Deny, ",") != "/server/administration" {
		t.Fatalf("saved robots config = %+v", srv.config.Server.Robots)
	}
	data, err := os.ReadFile(filepath.Join(os.Getenv("CONFIG_DIR"), "server.d", "web.yml"))
	if err != nil || !strings.Contains(string(data), "robots:") || !strings.Contains(string(data), "- /api") {
		t.Fatalf("web.yml = %q, error=%v", data, err)
	}
}

func TestAdminBrandingPageEditsVerificationCodes(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "branding-operator"}
	get := httptest.NewRequest(http.MethodGet, "http://tachyonci.example/server/administration/branding", nil)
	get = get.WithContext(admin.WithContext(context.Background(), account))
	page := httptest.NewRecorder()
	srv.handleAdminSection(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="google"`) || !strings.Contains(page.Body.String(), `name="custom_property"`) {
		t.Fatalf("branding verification form = %d %s", page.Code, page.Body.String())
	}
	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {token}, "title": {"TachyonCI"}, "tagline": {"Build safely"}, "theme": {"dark"},
		"google": {"Valid_123"}, "bing": {"A1B2"}, "yandex": {"a1b2"}, "baidu": {"Verify123"},
		"pinterest": {"a1b2"}, "facebook": {"verify123"}, "custom_property": {"fb:app_id"}, "custom_content": {"123456"},
	}
	post := httptest.NewRequest(http.MethodPost, "http://tachyonci.example/server/administration/branding", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(admin.WithContext(context.Background(), account))
	saved := httptest.NewRecorder()
	srv.handleAdminSection(saved, post)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != "/server/administration/branding?saved=1" {
		t.Fatalf("save branding verification = %d Location=%q body=%s", saved.Code, saved.Header().Get("Location"), saved.Body.String())
	}
	if len(srv.config.Server.SEO.Verification) != 7 {
		t.Fatalf("saved verification tags = %+v", srv.config.Server.SEO.Verification)
	}
	removedPage := httptest.NewRecorder()
	srv.router.ServeHTTP(removedPage, httptest.NewRequest(http.MethodGet, "http://tachyonci.example/server/administration/seo", nil))
	if removedPage.Code == http.StatusOK || strings.HasSuffix(removedPage.Header().Get("Location"), "/seo") {
		t.Fatalf("removed SEO page is still served: status=%d Location=%q", removedPage.Code, removedPage.Header().Get("Location"))
	}
}

func TestAdminRobotsAPIAuthenticationValidationAndPreview(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.URLDomains = []string{"tachyonci.test"}
	srv.refreshURLResolver()
	account := &admin.Account{ID: 1, Username: "robots-operator"}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://tachyonci.example"+path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req = req.WithContext(admin.WithContext(req.Context(), account))
		response := httptest.NewRecorder()
		srv.handleAdminRobotsAPI(response, req)
		return response
	}
	base := "/api/v1/server/administration/web/robots"
	defaultPreview := request(http.MethodGet, base+"/preview", "")
	var previewData struct {
		Data struct {
			Preview string `json:"preview"`
		} `json:"data"`
	}
	if defaultPreview.Code != http.StatusOK || json.Unmarshal(defaultPreview.Body.Bytes(), &previewData) != nil {
		t.Fatalf("default robots preview API = %d body=%s", defaultPreview.Code, defaultPreview.Body.String())
	}
	allow, deny := srv.robotsRules()
	wantPreview := robotsDocumentWithSitemapURL(srv.BuildURL(httptest.NewRequest(http.MethodGet, "http://tachyonci.example/robots.txt", nil), "/sitemap.xml"), allow, deny)
	if previewData.Data.Preview != wantPreview {
		t.Fatalf("default robots preview differs from public rules: got %q want %q", previewData.Data.Preview, wantPreview)
	}
	unauthorized := httptest.NewRecorder()
	srv.router.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, base, nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous robots API status = %d body=%s", unauthorized.Code, unauthorized.Body.String())
	}
	updated := request(http.MethodPatch, base, `{"allow":["/","/api"],"deny":["/private"]}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "Disallow: /private") {
		t.Fatalf("update robots API = %d body=%s", updated.Code, updated.Body.String())
	}
	preview := request(http.MethodGet, base+"/preview", "")
	var result struct {
		Data struct {
			Preview string `json:"preview"`
		} `json:"data"`
	}
	if preview.Code != http.StatusOK || json.Unmarshal(preview.Body.Bytes(), &result) != nil || !strings.Contains(result.Data.Preview, "Sitemap: http://tachyonci.test/sitemap.xml") {
		t.Fatalf("robots preview API = %d body=%s", preview.Code, preview.Body.String())
	}
	invalid := request(http.MethodPatch, base, `{"allow":["relative"],"deny":[]}`)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid robots settings status = %d body=%s", invalid.Code, invalid.Body.String())
	}
}

func TestAdminSecurityTxtPageSavesContactExpiryAndPreview(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "security-operator"}
	get := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/server/administration/web/security", nil)
	get = get.WithContext(admin.WithContext(context.Background(), account))
	page := httptest.NewRecorder()
	srv.handleAdminSection(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `id="security-txt-preview"`) || !strings.Contains(page.Body.String(), "security@tachyonci.test") {
		t.Fatalf("security.txt page status/body = %d/%s", page.Code, page.Body.String())
	}
	expires := time.Now().UTC().AddDate(0, 3, 0).Format("2006-01-02")
	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {token}, "email": {"report@example.test"}, "expires": {expires}}
	post := httptest.NewRequest(http.MethodPost, "http://tachyonci.test/server/administration/web/security", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(admin.WithContext(context.Background(), account))
	saved := httptest.NewRecorder()
	srv.handleAdminSection(saved, post)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != "/server/administration/web/security?saved=1" {
		t.Fatalf("save security.txt settings = %d Location=%q body=%s", saved.Code, saved.Header().Get("Location"), saved.Body.String())
	}
	if srv.config.Server.Contact.Security.Email != "report@example.test" || securityExpiryDate(srv.config.Server.Security.Expires) != expires {
		t.Fatalf("saved security.txt config = contact %q expiry %q", srv.config.Server.Contact.Security.Email, srv.config.Server.Security.Expires)
	}
}

func TestAdminSecurityTxtAPIContactProjectionAndPreview(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "security-operator"}
	base := "/api/v1/server/administration/web/security"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "http://tachyonci.test"+path, strings.NewReader(body))
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		request = request.WithContext(admin.WithContext(request.Context(), account))
		response := httptest.NewRecorder()
		srv.handleAdminSecurityTxtAPI(response, request)
		return response
	}
	expires := time.Now().UTC().AddDate(0, 4, 0).Truncate(time.Minute).Format(time.RFC3339)
	updated := call(http.MethodPatch, base, `{"contact":["mailto:api-security@example.test"],"expires":"`+expires+`"}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "api-security@example.test") {
		t.Fatalf("update security.txt API = %d body=%s", updated.Code, updated.Body.String())
	}
	preview := call(http.MethodGet, base+"/preview", "")
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "Contact: mailto:api-security@example.test") || !strings.Contains(preview.Body.String(), "Expires:") {
		t.Fatalf("security.txt preview API = %d body=%s", preview.Code, preview.Body.String())
	}
	invalid := call(http.MethodPatch, base, `{"contact":["https://example.test/server/contact?security_id=wrong"]}`)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid generated contact status = %d body=%s", invalid.Code, invalid.Body.String())
	}
}

func TestAdminWellKnownMetadataAndPreview(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "well-known-operator"}
	request := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/api/v1/server/administration/web/well-known", nil)
	request = request.WithContext(admin.WithContext(request.Context(), account))
	metadata := httptest.NewRecorder()
	srv.handleAdminWellKnownAPI(metadata, request)
	if metadata.Code != http.StatusOK || !strings.Contains(metadata.Body.String(), `"/.well-known/security.txt"`) || !strings.Contains(metadata.Body.String(), `"/.well-known/llms.txt"`) {
		t.Fatalf("well-known metadata = %d %s", metadata.Code, metadata.Body.String())
	}
	patchRequest := httptest.NewRequest(http.MethodPatch, "http://tachyonci.test/api/v1/server/administration/web/well-known", nil)
	patchRequest = patchRequest.WithContext(admin.WithContext(patchRequest.Context(), account))
	patchResponse := httptest.NewRecorder()
	srv.handleAdminWellKnownAPI(patchResponse, patchRequest)
	if patchResponse.Code != http.StatusMethodNotAllowed || patchResponse.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("well-known metadata PATCH = %d allow=%q", patchResponse.Code, patchResponse.Header().Get("Allow"))
	}
	previewRequest := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/api/v1/server/administration/web/well-known/preview/security.txt", nil)
	previewRequest.SetPathValue("name", "security.txt")
	previewRequest = previewRequest.WithContext(admin.WithContext(previewRequest.Context(), account))
	preview := httptest.NewRecorder()
	srv.handleAdminWellKnownAPI(preview, previewRequest)
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "Expires:") {
		t.Fatalf("well-known security.txt preview = %d %s", preview.Code, preview.Body.String())
	}
	unknownRequest := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/api/v1/server/administration/web/well-known/preview/unsupported", nil)
	unknownRequest.SetPathValue("name", "unsupported")
	unknownRequest = unknownRequest.WithContext(admin.WithContext(unknownRequest.Context(), account))
	unknown := httptest.NewRecorder()
	srv.handleAdminWellKnownAPI(unknown, unknownRequest)
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown well-known preview status = %d body=%s", unknown.Code, unknown.Body.String())
	}
}

func TestAdminWellKnownPageShowsImplementedEntriesAndPreviews(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "well-known-page-operator"}
	request := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/server/administration/web/well-known", nil)
	request = request.WithContext(admin.WithContext(request.Context(), account))
	response := httptest.NewRecorder()
	srv.handleAdminSection(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "/.well-known/security.txt") || !strings.Contains(response.Body.String(), "Rendered preview") || !strings.Contains(response.Body.String(), "Expires:") {
		t.Fatalf("well-known admin page = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminWebSettingsFormAndAPI(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "web-operator"}
	get := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/server/administration/web", nil)
	get = get.WithContext(admin.WithContext(context.Background(), account))
	page := httptest.NewRecorder()
	srv.handleAdminSection(page, get)
	for _, fragment := range []string{`name="cors"`, `name="honor_sec_gpc"`, `name="honor_dnt"`, `name="healthz_root_enabled"`, `name="reports_sample_rate"`, `name="rate_limit_per_minute"`, `name="rate_limit_per_ip_burst"`} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), fragment) {
			t.Fatalf("web settings page missing %q: status=%d", fragment, page.Code)
		}
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/server/administration/web?lang=fr", nil)
	frenchRequest = frenchRequest.WithContext(admin.WithContext(context.Background(), account))
	frenchPage := httptest.NewRecorder()
	srv.handleAdminSection(frenchPage, frenchRequest)
	for _, fragment := range []string{"Accès inter-origines", "Signaux de confidentialité", "Enregistrer les paramètres Web"} {
		if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), fragment) {
			t.Fatalf("French web settings page missing %q: %d %s", fragment, frenchPage.Code, frenchPage.Body.String())
		}
	}
	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {token}, "cors": {"https://frontend.example.test"},
		"honor_sec_gpc": {"0", "1"}, "honor_dnt": {"0"},
		"reports_sample_rate": {"0.5"}, "rate_limit_per_minute": {"120"}, "rate_limit_per_ip_burst": {"20"},
	}
	post := httptest.NewRequest(http.MethodPost, "http://tachyonci.test/server/administration/web", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(admin.WithContext(context.Background(), account))
	saved := httptest.NewRecorder()
	srv.handleAdminSection(saved, post)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != "/server/administration/web?saved=1" {
		t.Fatalf("save web settings = %d Location=%q body=%s", saved.Code, saved.Header().Get("Location"), saved.Body.String())
	}
	if !srv.config.Server.HonorSecGPC || srv.config.Server.HonorDNT || srv.config.Server.CORS != "https://frontend.example.test" || srv.config.Server.CSP.ReportsSampleRate != 0.5 {
		t.Fatalf("runtime web settings = %+v", currentWebAdminSettings(srv))
	}
	apiRequest := httptest.NewRequest(http.MethodPatch, "http://tachyonci.test/api/v1/server/administration/web", strings.NewReader(`{"cors":"","honor_dnt":true,"healthz":{"root":{"enabled":true}}}`))
	apiRequest.Header.Set("Content-Type", "application/json")
	apiRequest = apiRequest.WithContext(admin.WithContext(context.Background(), account))
	apiResponse := httptest.NewRecorder()
	srv.handleAdminWebSettingsAPI(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), `"honor_dnt":true`) || !strings.Contains(apiResponse.Body.String(), `"reports_sample_rate":0.5`) || !strings.Contains(apiResponse.Body.String(), `"healthz":{"root":{"enabled":true}}`) || !strings.Contains(apiResponse.Body.String(), `"well_known":[`) {
		t.Fatalf("update web settings API = %d body=%s", apiResponse.Code, apiResponse.Body.String())
	}
	getAPI := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/api/v1/server/administration/web", nil)
	getAPI = getAPI.WithContext(admin.WithContext(context.Background(), account))
	response := httptest.NewRecorder()
	srv.handleAdminWebSettingsAPI(response, getAPI)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"cors":""`) || !strings.Contains(response.Body.String(), `"healthz":{"root":{"enabled":true}}`) || !srv.config.Server.HonorDNT || !srv.config.Server.HealthzRootEnabled {
		t.Fatalf("read web settings API = %d body=%s", response.Code, response.Body.String())
	}
}
