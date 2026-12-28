package server

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/common/urlresolve"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/securitykey"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestWellKnownURLResolutionAndSecurityContact(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		Domain: "reference.example", URLDomains: []string{"configured.example"}, Contact: config.ContactConfig{Security: config.ContactRoleConfig{Email: "security@example.test"}},
	}}}
	req := httptest.NewRequest(http.MethodGet, "http://client.example/path", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	if got := server.requestScheme(req); got != "http" {
		t.Fatalf("requestScheme() trusted an unverified header: %q", got)
	}
	if got := server.requestHost(req); got != "configured.example" || server.BuildURL(req, "/security") != "http://configured.example/security" {
		t.Fatalf("request URL resolution = host %q, URL %q", got, server.BuildURL(req, "/security"))
	}
	if got := server.securityContactEmail(req); got != "security@example.test" {
		t.Fatalf("configured security contact = %q", got)
	}
	server.config.Server.Contact.Security.Email = ""
	if got := server.securityContactEmail(req); got != "" {
		t.Fatalf("explicitly empty security contact = %q, want omitted", got)
	}
	req.TLS = &tls.ConnectionState{}
	if got := server.requestScheme(req); got != "https" {
		t.Fatalf("TLS request scheme = %q", got)
	}
}

func TestWellKnownOperatorFilesOverrideGeneratedRequiredEntries(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("DATA_DIR", dataDir)
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(dataDir, "web", ".well-known")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"security.txt": "Contact: mailto:override@example.test\n", "llms.txt": "# Operator guide\n"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if override, ok := readWellKnownOverride("security.txt"); !ok || string(override) != "Contact: mailto:override@example.test\n" {
		t.Fatalf("readWellKnownOverride(security.txt) = %q, %t", override, ok)
	}
	server := &Server{config: &config.Config{Server: config.ServerSettings{ApplicationName: "Generated"}}}
	security := httptest.NewRecorder()
	server.handleSecurityTxt(security, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil))
	if got := security.Body.String(); got != "Contact: mailto:override@example.test\n" {
		t.Fatalf("security.txt override = %q", got)
	}
	llms := httptest.NewRecorder()
	server.handleLLMsTxt(llms, httptest.NewRequest(http.MethodGet, "/.well-known/llms.txt", nil))
	if got := llms.Body.String(); got != "# Operator guide\n" {
		t.Fatalf("llms.txt override = %q", got)
	}
	metadata := server.wellKnownMetadata()
	if metadata[0]["source"] != "operator_file" || metadata[1]["source"] != "operator_file" {
		t.Fatalf("override metadata = %#v", metadata)
	}
	if err := os.Remove(filepath.Join(directory, "security.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dataDir, "web", ".well-known", "llms.txt"), filepath.Join(directory, "security.txt")); err != nil {
		t.Fatal(err)
	}
	if _, ok := readWellKnownOverride("security.txt"); ok {
		t.Fatal("well-known override accepted a symlink")
	}
}

func TestWellKnownURLResolutionUsesTrustedForwardedHeaders(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{Domain: "reference.example", URLDomains: []string{"public.example"}}}}
	req := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	req.RemoteAddr = "127.0.0.1:8080"
	req.Header.Set("X-Forwarded-Host", "public.example")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Port", "443")
	called := false
	server.TrustedProxyMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		called = true
		if got := server.BuildURL(r, "/security"); got != "https://public.example/security" {
			t.Errorf("trusted forwarded URL = %q", got)
		}
	})).ServeHTTP(httptest.NewRecorder(), req)
	if !called {
		t.Fatal("trusted-proxy middleware did not invoke handler")
	}
	forged := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	forged.Header.Set("X-Forwarded-Host", "attacker.example")
	forged.Header.Set("X-Forwarded-Proto", "https")
	if got := server.BuildURL(forged, "/"); got != "http://public.example/" {
		t.Fatalf("untrusted forwarded URL = %q", got)
	}
}

func TestHostAllowedInfersOnlySharedExplicitDomainWildcard(t *testing.T) {
	for _, test := range []struct {
		name   string
		domain string
		host   string
		want   bool
	}{
		{name: "shared base with subdomain", domain: "example.co.uk,www.example.co.uk", host: "api.example.co.uk", want: true},
		{name: "exact single domain", domain: "example.co.uk", host: "example.co.uk", want: true},
		{name: "single domain does not infer wildcard", domain: "example.co.uk", host: "api.example.co.uk", want: false},
		{name: "unrelated suffix does not infer wildcard", domain: "example.co.uk,www.other.co.uk", host: "api.example.co.uk", want: false},
		{name: "wildcard excludes suffix itself", domain: "www.example.co.uk,api.example.co.uk", host: "example.co.uk", want: false},
		{name: "all invalid entries fail closed", domain: "bad/path,not a host", host: "api.example.co.uk", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := &Server{config: &config.Config{Server: config.ServerSettings{Domain: "reference.example", URLDomains: strings.Split(test.domain, ",")}}}
			if got := server.hostAllowed(test.host); got != test.want {
				t.Fatalf("hostAllowed(%q) with DOMAIN=%q = %t, want %t", test.host, test.domain, got, test.want)
			}
		})
	}
}

func TestBuildURLUsesFallbackSourcesWithoutInventingLocalhost(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{}}}
	request := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	fallback, _ := urlresolve.ResolveHostname("", systemURLHostname(), os.Getenv("HOSTNAME"), false, interfacePublicURLAddresses())
	want := "/security"
	if fallback != "" {
		want = "http://" + fallback + "/security"
	}
	if got := server.BuildURL(request, "/security"); got != want {
		t.Fatalf("BuildURL fallback = %q, want %q", got, want)
	}
	if strings.Contains(server.BuildURL(request, "/security"), "localhost") {
		t.Fatal("BuildURL exposed localhost")
	}
}

func TestBuildStartupURLUsesConfiguredListenerAndBasePath(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		URLDomains: []string{"ci.example.com"}, Port: 8080, BaseURL: "/edge",
	}}}
	if got, ok := server.BuildStartupURL("/server/setup"); !ok || got != "http://ci.example.com:8080/edge/server/setup" {
		t.Fatalf("HTTP startup URL = %q, %t", got, ok)
	}
	server.config.Server.TLSEnabled = true
	server.config.Server.HTTPSPort = 443
	if got, ok := server.BuildStartupURL("/server/setup"); !ok || got != "https://ci.example.com/edge/server/setup" {
		t.Fatalf("HTTPS startup URL = %q, %t", got, ok)
	}
}

func TestBuildStartupURLPrefersValidatedPublicOrigin(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		URLDomains: []string{"fallback.example.test"}, PublicOrigin: "https://links.example.test:8443",
		Port: 8080, BaseURL: "/edge",
	}}}
	if got, ok := server.BuildStartupURL("/server/auth/activate"); !ok || got != "https://links.example.test:8443/edge/server/auth/activate" {
		t.Fatalf("startup URL = %q, %t", got, ok)
	}
}

func TestBuildURLUsesRequestHostAndNeverServerFQDN(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{Domain: "reference.example"}}}
	request := httptest.NewRequest(http.MethodGet, "https://public.example/security", nil)
	if got := server.BuildURL(request, "/security"); got != "https://public.example/security" {
		t.Fatalf("BuildURL used server.fqdn instead of request Host: %q", got)
	}
	request.Host = "localhost"
	fallback, _ := urlresolve.ResolveHostname("", systemURLHostname(), os.Getenv("HOSTNAME"), false, interfacePublicURLAddresses())
	want := "/security"
	if fallback != "" {
		want = "https://" + fallback + "/security"
	}
	if got := server.BuildURL(request, "/security"); got != want {
		t.Fatalf("BuildURL fallback after invalid Host = %q, want %q", got, want)
	}
	if strings.Contains(server.BuildURL(request, "/security"), "reference.example") {
		t.Fatal("BuildURL used reference-only server.fqdn")
	}
}

func TestSecurityTxtAndLLMsTxtResponses(t *testing.T) {
	server := &Server{installationSecret: []byte("01234567890123456789012345678901"), config: &config.Config{Server: config.ServerSettings{
		APIVersion: "v1", ApplicationName: "TachyonCI", Tagline: "Build with confidence",
		Security: config.SecurityContactConfig{ReportURL: "https://security.example/report", Expires: "2030-01-01T00:00:00Z"},
		Contact: config.ContactConfig{
			Security: config.ContactRoleConfig{Email: "security@tachyonci.example"},
			General:  config.ContactRoleConfig{Email: "api@example.test"},
		},
	}}}
	req := httptest.NewRequest(http.MethodGet, "http://tachyonci.example/.well-known/security.txt", nil)
	rec := httptest.NewRecorder()
	server.handleSecurityTxt(rec, req)
	for _, value := range []string{"Contact: https://security.example/report", "Contact: mailto:security@tachyonci.example", "Policy: http://tachyonci.example/server/security/policy", "Expires: 2030-01-01T00:00:00Z"} {
		if !strings.Contains(rec.Body.String(), value) {
			t.Errorf("security.txt missing %q: %s", value, rec.Body.String())
		}
	}
	if !strings.Contains(rec.Body.String(), "Contact: http://tachyonci.example/server/contact?security_id=") {
		t.Fatalf("security.txt did not publish the instance report URL: %s", rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("security.txt Content-Type = %q", rec.Header().Get("Content-Type"))
	}
	post := httptest.NewRecorder()
	server.handleSecurityTxt(post, httptest.NewRequest(http.MethodPost, "/.well-known/security.txt", nil))
	if post.Code != http.StatusMethodNotAllowed || post.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("security.txt POST = %d, Allow %q", post.Code, post.Header().Get("Allow"))
	}
	llms := httptest.NewRecorder()
	server.handleLLMsTxt(llms, httptest.NewRequest(http.MethodGet, "http://tachyonci.example/llms.txt", nil))
	for _, value := range []string{"# TachyonCI", "> Build with confidence", "Base URL: http://tachyonci.example/api/v1", "Security: security@tachyonci.example"} {
		if !strings.Contains(llms.Body.String(), value) {
			t.Errorf("llms.txt missing %q: %s", value, llms.Body.String())
		}
	}
	if strings.Contains(llms.Body.String(), "/server/contact") || !strings.Contains(llms.Body.String(), "API issues: api@example.test") {
		t.Errorf("llms.txt must use the configured general contact email: %s", llms.Body.String())
	}
	notFound := httptest.NewRecorder()
	server.handleWellKnown(notFound, httptest.NewRequest(http.MethodGet, "/.well-known/unknown", nil))
	if notFound.Code != http.StatusNotFound {
		t.Fatalf("unknown well-known path status = %d", notFound.Code)
	}
}

func TestSecurityTxtPublishesPGPEncryptionURLWhenKeyExists(t *testing.T) {
	manager, err := securitykey.NewManager(t.TempDir(), []byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Generate("TachyonCI Security <security@example.test>"); err != nil {
		t.Fatal(err)
	}
	server := &Server{
		config:             &config.Config{Server: config.ServerSettings{APIVersion: "v1", Domain: "tachyonci.example"}},
		securityKeyManager: manager,
	}
	request := httptest.NewRequest(http.MethodGet, "https://tachyonci.example/.well-known/security.txt", nil)
	if got := server.securityTxtDocument(request); !strings.Contains(got, "Encryption: https://tachyonci.example/.well-known/pgp-key.asc\n") {
		t.Fatalf("security.txt did not publish the PGP key URL: %s", got)
	}
}

func TestWellKnownChangePasswordRoutesByAuthenticationState(t *testing.T) {
	server := newRouterIntegrationServerWithUsers(t, true)
	request := httptest.NewRequest(http.MethodGet, "/.well-known/change-password", nil)
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusFound || response.Header().Get("Location") != "/server/auth/password/forgot" {
		t.Fatalf("anonymous change-password redirect = %d Location=%q", response.Code, response.Header().Get("Location"))
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("change-password cache headers = %q/%q", response.Header().Get("Cache-Control"), response.Header().Get("Pragma"))
	}

	user, err := server.userService.Register(context.Background(), &users.CreateUserRequest{Username: "change-password-user", Email: "change-password@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, "/.well-known/change-password", nil)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, user))
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusFound || response.Header().Get("Location") != "/users/security/password" {
		t.Fatalf("authenticated change-password redirect = %d Location=%q", response.Code, response.Header().Get("Location"))
	}

	request = httptest.NewRequest(http.MethodGet, "/users/security/password", nil)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, user))
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Change password") {
		t.Fatalf("authenticated password page = %d body=%q", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/.well-known/change-password", nil)
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("change-password unsupported method = %d Allow=%q", response.Code, response.Header().Get("Allow"))
	}
	disabledServer := newRouterIntegrationServerWithUsers(t, false)
	disabledResponse := httptest.NewRecorder()
	disabledServer.router.ServeHTTP(disabledResponse, httptest.NewRequest(http.MethodGet, "/.well-known/change-password", nil))
	if disabledResponse.Code != http.StatusNotFound {
		t.Fatalf("change-password route with accounts disabled = %d, want 404", disabledResponse.Code)
	}
}

func TestSecurityIDValidatesCurrentAndPreviousWindow(t *testing.T) {
	server := &Server{installationSecret: []byte("01234567890123456789012345678901")}
	now := time.Unix(3*int64(securityIDWindow.Seconds())+12, 0)
	currentWindow := now.Unix() / int64(securityIDWindow.Seconds())
	for _, window := range []int64{currentWindow, currentWindow - 1} {
		id := server.securityIDForWindow(window)
		gotWindow, valid := server.validateSecurityID(id, now)
		if !valid || gotWindow != window {
			t.Errorf("validateSecurityID(%q) = (%d, %t); want (%d, true)", id, gotWindow, valid, window)
		}
	}
	oldID := server.securityIDForWindow(currentWindow - 2)
	if _, valid := server.validateSecurityID(oldID, now); valid {
		t.Fatal("validateSecurityID accepted an id older than the previous window")
	}
	if _, valid := server.validateSecurityID("", now); valid {
		t.Fatal("validateSecurityID accepted an empty id")
	}
	withoutSecret := &Server{}
	if withoutSecret.securityIDAt(now) != "" {
		t.Fatal("securityIDAt generated a token without an installation secret")
	}
}

func TestSecurityIDAcceptsPreviousInstallationSecretOnlyDuringGrace(t *testing.T) {
	current := []byte("01234567890123456789012345678901")
	previous := []byte("abcdefghijklmnopqrstuvwxyzABCDEF")
	now := time.Unix(10*int64(securityIDWindow.Seconds())+12, 0).UTC()
	window := now.Unix() / int64(securityIDWindow.Seconds())
	oldServer := &Server{installationSecret: previous}
	oldID := oldServer.securityIDForWindow(window - 1)
	server := &Server{
		installationSecret: current, installationSecretPrevious: previous,
		installationSecretPreviousUntil: now.Add(time.Hour),
	}
	if got, valid := server.validateSecurityID(oldID, now); !valid || got != window-1 {
		t.Fatalf("previous-key security ID = (%d, %t), want (%d, true)", got, valid, window-1)
	}
	server.installationSecretPreviousUntil = now
	if _, valid := server.validateSecurityID(oldID, now); valid {
		t.Fatal("previous-key security ID remained valid after its grace period")
	}
}
