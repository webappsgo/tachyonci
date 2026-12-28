package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync"
	"testing"

	"github.com/webappsgo/tachyonci/src/common/urlresolve"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestBuildURLUsesOneAtomicResolverSnapshot(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		URLDomains: []string{"alpha.example.test"}, BaseURL: "/alpha",
	}}}
	server.initializeURLResolver()
	request := httptest.NewRequest(http.MethodGet, "http://alpha.example.test/", nil)
	var workers sync.WaitGroup
	workers.Add(5)
	go func() {
		defer workers.Done()
		for index := range 500 {
			if index%2 == 0 {
				server.config.Server.URLDomains = []string{"alpha.example.test"}
				server.config.Server.BaseURL = "/alpha"
			} else {
				server.config.Server.URLDomains = []string{"beta.example.test"}
				server.config.Server.BaseURL = "/beta"
			}
			server.refreshURLResolver()
		}
	}()
	for range 4 {
		go func() {
			defer workers.Done()
			for range 500 {
				got := server.BuildURL(request, "/path")
				if got != "http://alpha.example.test/alpha/path" && got != "http://beta.example.test/beta/path" {
					t.Errorf("BuildURL observed a mixed resolver snapshot: %q", got)
					return
				}
			}
		}()
	}
	workers.Wait()
}

func TestFallbackURLHostnameUsesConfiguredAndSystemSourcesInOrder(t *testing.T) {
	addresses := []netip.Addr{
		netip.MustParseAddr("192.168.1.10"),
		netip.MustParseAddr("203.0.113.8"),
		netip.MustParseAddr("2001:4860:4860::8888"),
	}
	for _, test := range []struct {
		name, want string
		domains    []string
		system     string
		hostname   string
	}{
		{name: "configured domain first", domains: []string{"public.example"}, system: "system.example", hostname: "env.example", want: "public.example"},
		{name: "system hostname before environment", system: "system.example", hostname: "env.example", want: "system.example"},
		{name: "environment after invalid system hostname", system: "localhost", hostname: "env.example", want: "env.example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := fallbackURLHostname(test.domains, test.system, test.hostname, addresses); got != test.want {
				t.Fatalf("fallbackURLHostname() = %q, want %q", got, test.want)
			}
		})
	}
	if got := fallbackURLHostname(nil, "localhost", "", addresses); got != "2001:4860:4860::8888" {
		t.Fatalf("public address fallback = %q", got)
	}
}

func TestURLResolverUsesTrustedProxySchemeBeforeListenerTLS(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		TLSEnabled:     true,
		TrustedProxies: config.TrustedProxyConfig{Additional: []string{"127.0.0.0/8"}},
	}}}
	request := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	request.RemoteAddr = "127.0.0.1:8080"
	request.Header.Set("X-Forwarded-Proto", "http")
	server.TrustedProxyMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := server.requestScheme(r); got != "http" {
			t.Errorf("trusted forwarded scheme = %q, want http", got)
		}
	})).ServeHTTP(httptest.NewRecorder(), request)
}

func TestURLResolverUsesConnectionTLSInsteadOfTLSConfiguration(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{TLSEnabled: true}}}
	request := httptest.NewRequest(http.MethodGet, "http://public.example/", nil)
	if got := server.requestScheme(request); got != "http" {
		t.Fatalf("plain connection with TLS enabled resolved scheme %q, want http", got)
	}
	request = httptest.NewRequest(http.MethodGet, "https://public.example/", nil)
	if got := server.requestScheme(request); got != "https" {
		t.Fatalf("TLS connection resolved scheme %q, want https", got)
	}
}

func TestBuildURLStripsDefaultPortsAndCORSHonorsInferredDomainWildcard(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		URLDomains: []string{"example.com", "www.example.com"}, CORS: "*",
	}}}
	for _, test := range []struct {
		requestURL string
		want       string
	}{
		{requestURL: "http://example.com:80/", want: "http://example.com/"},
		{requestURL: "https://example.com:443/", want: "https://example.com/"},
	} {
		request := httptest.NewRequest(http.MethodGet, test.requestURL, nil)
		if got := server.BuildURL(request, "/"); got != test.want {
			t.Errorf("BuildURL(%q) = %q, want %q", test.requestURL, got, test.want)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	request.Header.Set("Origin", "https://api.example.com")
	response := httptest.NewRecorder()
	server.CORSMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(response, request)
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "https://api.example.com" {
		t.Fatalf("inferred wildcard CORS origin = %q", got)
	}
}

func TestUntrustedForwardedPortCannotChangeGeneratedURL(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		URLDomains: []string{"public.example"},
	}}}
	request := httptest.NewRequest(http.MethodGet, "http://public.example/", nil)
	request.Header.Set("X-Forwarded-Port", "9443")
	if got := server.BuildURL(request, "/security"); got != "http://public.example/security" {
		t.Fatalf("untrusted forwarded port changed URL to %q", got)
	}
	request.RemoteAddr = "127.0.0.1:8080"
	request.Header.Set("X-Forwarded-Host", "public.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	server.config.Server.TrustedProxies = config.TrustedProxyConfig{Additional: []string{"127.0.0.0/8"}}
	server.TrustedProxyMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := server.BuildURL(r, "/security"); got != "https://public.example:9443/security" {
			t.Errorf("trusted forwarded port URL = %q", got)
		}
	})).ServeHTTP(httptest.NewRecorder(), request)
}

func TestBuildURLResolvesListenerPortAfterHostValidation(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		Port: 8080, HTTPSPort: 8443, TLSEnabled: true,
		URLDomains: []string{"public.example"},
	}}}
	request := httptest.NewRequest(http.MethodGet, "http://untrusted.example/security", nil)
	if got := server.BuildURL(request, "/security"); got != "http://public.example:8080/security" {
		t.Fatalf("configured host fallback URL = %q", got)
	}
	request = httptest.NewRequest(http.MethodGet, "https://untrusted.example/security", nil)
	if got := server.BuildURL(request, "/security"); got != "https://public.example:8443/security" {
		t.Fatalf("configured HTTPS listener fallback URL = %q", got)
	}
	request.Host = "public.example:9443"
	if got := server.BuildURL(request, "/security"); got != "https://public.example:9443/security" {
		t.Fatalf("explicit Host port URL = %q", got)
	}
}

func TestSecurityReportURLsUseValidatedBuildURL(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		Domain: "reference.example", URLDomains: []string{"public.example"}, BaseURL: "/edge", APIVersion: "v1",
	}}}
	request := httptest.NewRequest(http.MethodGet, "https://public.example/edge/health", nil)
	reportURL, nelURL := securityReportURLs(server, request)
	if reportURL != "https://public.example/edge/api/v1/server/reports/default" || nelURL != "https://public.example/edge/api/v1/server/reports/nel" {
		t.Fatalf("security reporting URLs = %q, %q", reportURL, nelURL)
	}
	server.config.Server.URLDomains = nil
	request = httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	reportURL, nelURL = securityReportURLs(server, request)
	fallback, _ := urlresolve.ResolveHostname("", systemURLHostname(), os.Getenv("HOSTNAME"), false, interfacePublicURLAddresses())
	wantReportURL, wantNELURL := "/edge/api/v1/server/reports/default", "/edge/api/v1/server/reports/nel"
	if fallback != "" {
		wantReportURL = "http://" + fallback + "/edge/api/v1/server/reports/default"
		wantNELURL = "http://" + fallback + "/edge/api/v1/server/reports/nel"
	}
	if reportURL != wantReportURL || nelURL != wantNELURL {
		t.Fatalf("fallback security reporting URLs = %q, %q, want %q, %q", reportURL, nelURL, wantReportURL, wantNELURL)
	}
}

func TestMCPSameOriginDoesNotUseReferenceFQDN(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{Domain: "reference.example"}}}
	request := httptest.NewRequest(http.MethodPost, "https://request.example/api/mcp", nil)
	request.Header.Set("Origin", "https://reference.example")
	if server.mcpOriginAllowed(request) {
		t.Fatal("MCP accepted the reference-only server.fqdn as an origin")
	}
}
