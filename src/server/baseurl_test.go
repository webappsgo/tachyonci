package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestBaseURLMiddlewareStripsConfiguredPrefix(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{BaseURL: "/myproject"}}}
	handler := server.BaseURLMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := baseURLFromRequest(r, "/"); got != "/myproject" {
			t.Errorf("request base URL = %q, want /myproject", got)
		}
		_, _ = w.Write([]byte(r.URL.Path))
	}))
	for _, test := range []struct {
		requestPath string
		status      int
		body        string
	}{
		{requestPath: "/myproject", status: http.StatusOK, body: "/"},
		{requestPath: "/myproject/server/healthz", status: http.StatusOK, body: "/server/healthz"},
		{requestPath: "/server/healthz", status: http.StatusNotFound, body: "404 page not found\n"},
	} {
		request := httptest.NewRequest(http.MethodGet, test.requestPath, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status || response.Body.String() != test.body {
			t.Errorf("%s -> (%d, %q), want (%d, %q)", test.requestPath, response.Code, response.Body.String(), test.status, test.body)
		}
	}
}

func TestBaseURLMiddlewareTrustsOnlyConfiguredProxyHeaders(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		BaseURL:        "/configured",
		TrustedProxies: config.TrustedProxyConfig{Additional: []string{"127.0.0.0/8"}},
	}}}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(baseURLFromRequest(r, "/") + " " + r.URL.Path))
	})
	handler := server.TrustedProxyMiddleware(server.BaseURLMiddleware(inner))

	trusted := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	trusted.RemoteAddr = "127.0.0.1:8080"
	trusted.Header.Set("X-Forwarded-Prefix", "/edge")
	trustedResponse := httptest.NewRecorder()
	handler.ServeHTTP(trustedResponse, trusted)
	if got := trustedResponse.Body.String(); got != "/edge /server/healthz" {
		t.Fatalf("trusted forwarded prefix response = %q", got)
	}

	untrusted := httptest.NewRequest(http.MethodGet, "/configured/server/healthz", nil)
	untrusted.Header.Set("X-Forwarded-Prefix", "/spoof")
	untrustedResponse := httptest.NewRecorder()
	handler.ServeHTTP(untrustedResponse, untrusted)
	if got := untrustedResponse.Body.String(); got != "/configured /server/healthz" {
		t.Fatalf("untrusted forwarded prefix response = %q", got)
	}
}

func TestBaseURLMiddlewarePrefixesSameOriginRedirects(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{BaseURL: "/myproject"}}}
	handler := server.BaseURLMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/server/about", http.StatusSeeOther)
	}))
	request := httptest.NewRequest(http.MethodGet, "/myproject/server/login", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("Location"); got != "/myproject/server/about" {
		t.Fatalf("redirect Location = %q, want /myproject/server/about", got)
	}
}

func TestTemplateRendererPrefixesGeneratedAssetAndPathHelpers(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	data := struct {
		PageData
		OperatorContent string
	}{PageData: PageData{Title: "About TachyonCI", SiteName: "TachyonCI", BaseURL: "/edge"}}
	err = renderer.Render(response, "layout/public.tmpl", "page/about.tmpl", data)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`/edge/static/`, `/edge/`, `/edge/server/help`} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("rendered prefixed page does not contain %q", want)
		}
	}
}
