package server

import (
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestServeOpenAPIJSONAddsValidatedRequestOrigin(t *testing.T) {
	settings := &config.Config{}
	settings.Server.Domain = "openapi.example.test"
	settings.Server.TLSEnabled = true
	settings.Server.BaseURL = "/edge"
	registry := NewRouteRegistry(http.NewServeMux(), nil)
	if err := registry.Add(Route{
		Method: http.MethodGet, Kind: string(RouteClassAPI), Path: "/api/v1/server/swagger",
		OperationID: "getOpenapi", Summary: "Get the OpenAPI document", Auth: "none", Listed: true,
		Handler: func(http.ResponseWriter, *http.Request) {},
	}); err != nil {
		t.Fatalf("register OpenAPI route fixture: %v", err)
	}
	server := &Server{config: settings, routeRegistry: registry}
	request := httptest.NewRequest(http.MethodGet, "https://openapi.example.test/api/v1/server/swagger", nil)
	response := httptest.NewRecorder()

	server.serveOpenAPIJSON(response, request)

	if response.Code != 200 {
		t.Fatalf("OpenAPI response status = %d, want 200", response.Code)
	}
	if got := response.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("Cache-Control = %q, want private, no-store", got)
	}
	var document struct {
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode OpenAPI response: %v", err)
	}
	if len(document.Servers) != 1 || document.Servers[0].URL != "https://openapi.example.test/edge" {
		t.Fatalf("OpenAPI servers = %#v", document.Servers)
	}
}

func TestSwaggerUIUsesTheServedOpenAPIEndpointWithBaseURL(t *testing.T) {
	server := newRouterIntegrationServer(t)
	server.config.Server.BaseURL = "/edge"
	server.refreshURLResolver()
	request := httptest.NewRequest(http.MethodGet, "/edge/server/docs/swagger", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.HTTPHandler().ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("Swagger UI status = %d, want 200", response.Code)
	}
	pageHTML := html.UnescapeString(response.Body.String())
	if !strings.Contains(pageHTML, `url: "\/edge\/api\/v1\/server\/swagger"`) {
		t.Fatal("Swagger UI does not load the versioned OpenAPI endpoint with the request base path")
	}
	if !strings.Contains(pageHTML, `class="theme-dark"`) || !strings.Contains(pageHTML, `/edge/static/css/swagger-theme.css?v=`) {
		t.Fatal("Swagger UI does not receive its default theme class and generated stylesheet")
	}

	request = httptest.NewRequest(http.MethodGet, "/edge/server/docs/swagger", nil)
	request.Header.Set("Accept", "text/html")
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	response = httptest.NewRecorder()
	server.HTTPHandler().ServeHTTP(response, request)
	pageHTML = html.UnescapeString(response.Body.String())
	if response.Code != http.StatusOK || !strings.Contains(pageHTML, `class="theme-light"`) {
		t.Fatalf("Swagger UI theme cookie response = %d, themed root absent: %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/edge/server/docs/graphql", nil)
	request.Header.Set("Accept", "text/html")
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	response = httptest.NewRecorder()
	server.HTTPHandler().ServeHTTP(response, request)
	pageHTML = html.UnescapeString(response.Body.String())
	if response.Code != http.StatusOK || !strings.Contains(pageHTML, `class="theme-light"`) || !strings.Contains(pageHTML, `/edge/static/css/graphql-theme.css?v=`) {
		t.Fatalf("GraphiQL themed page response = %d: %s", response.Code, response.Body.String())
	}
}
