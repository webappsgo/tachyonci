package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/common/i18n"
)

func TestAboutPageUsesBrandingAndRequiredAttribution(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.config.Server.Tagline = "Build safer software"
	server.config.Server.BrandingDescription = "A configured product description."

	recorder := httptest.NewRecorder()
	server.handleServerAbout(recorder, httptest.NewRequest(http.MethodGet, "/server/about", nil))
	body := recorder.Body.String()
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /server/about status = %d, body=%q", recorder.Code, body)
	}
	for _, expected := range []string{
		"Build safer software",
		"A configured product description.",
		"<a href=\"https://db-ip.com/\">IP geolocation provided by DB-IP.</a>",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("About page is missing %q", expected)
		}
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/about?lang=fr", nil)
	frenchPage := httptest.NewRecorder()
	server.handleServerAbout(frenchPage, frenchRequest)
	if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), "Géolocalisation IP fournie par DB-IP.") {
		t.Fatalf("French About page attribution = %d %s", frenchPage.Code, frenchPage.Body.String())
	}
	for _, unsupported := range []string{"CodeFresh", "1000+ build nodes", "project types and generate a pipeline"} {
		if strings.Contains(body, unsupported) {
			t.Errorf("About page contains unsupported capability claim %q", unsupported)
		}
	}
}

func TestAboutAPIUsesLocalizedConfiguredContentContract(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.config.Server.TaglineTranslations = map[string]string{"fr": "Construire des logiciels plus sûrs"}
	server.config.Server.BrandingDescriptionTranslations = map[string]string{"fr": "Description configurée du produit."}

	recorder := httptest.NewRecorder()
	server.handleServerAboutAPI(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/server/about?lang=fr", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/server/about status = %d, body=%q", recorder.Code, recorder.Body.String())
	}
	var response struct {
		OK   bool           `json:"ok"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode About API response: %v", err)
	}
	if !response.OK {
		t.Fatal("About API response is not successful")
	}
	if len(response.Data) != 3 {
		t.Fatalf("About API fields = %v, want title, content, and format", response.Data)
	}
	content, _ := response.Data["content"].(string)
	if !strings.Contains(content, "Construire des logiciels plus sûrs") || !strings.Contains(content, "Description configurée du produit.") {
		t.Errorf("About API content did not use the requested language and branding: %q", content)
	}
	if response.Data["format"] != "markdown" {
		t.Errorf("About API format = %v, want markdown", response.Data["format"])
	}
	for _, key := range []string{
		"about.title", "about.full_title", "about.tagline", "about.description_title", "about.description",
		"about.features_title", "about.feature_projects", "about.feature_builds",
		"about.feature_security", "about.version_title", "about.links_title",
		"about.source_link", "about.help_link", "about.attribution_title",
		"about.license_prefix", "about.license_name", "about.additional_information",
	} {
		for _, language := range []string{"en", "de", "es", "fr", "it", "ar"} {
			if value := i18n.T(language, key); value == "" || value == key {
				t.Errorf("locale %s is missing About translation %s", language, key)
			}
		}
	}
}

func TestPublicServerInformationAPIsUseRouteRegistry(t *testing.T) {
	server := newRouterIntegrationServer(t)
	want := map[string]string{
		"GET /api/v1/server/about":   "getApiV1ServerAbout",
		"GET /api/v1/server/privacy": "getApiV1ServerPrivacy",
		"GET /api/v1/server/terms":   "getApiV1ServerTerms",
		"GET /api/v1/server/dpo":     "getApiV1ServerDpo",
	}
	registered := make(map[string]bool, len(want))
	for _, route := range server.routeRegistry.MountedRoutes() {
		key := route.Method + " " + route.Path
		operationID, expected := want[key]
		if !expected {
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "none" || !route.Listed || route.Internal || route.OperationID != operationID {
			t.Errorf("public route %q metadata = %+v", key, route)
		}
		registered[key] = true
	}
	for key := range want {
		if !registered[key] {
			t.Errorf("public server information API %q is absent from RouteRegistry", key)
		}
	}
	for _, path := range []string{
		"/api/v1/server/about", "/api/v1/server/privacy", "/api/v1/server/terms", "/api/v1/server/dpo",
	} {
		response := httptest.NewRecorder()
		server.server.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Errorf("GET %s returned %d: %s", path, response.Code, response.Body.String())
		}
	}
}
