package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/identity"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestRegisteredAdministratorGETAPIsFailWithoutServerErrors(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account, err := srv.adminService.CreatePrimary(context.Background(), srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "route-coverage-admin", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create API test administrator: %v", err)
	}
	token, err := srv.adminService.CreateLoginAPIToken(context.Background(), account.ID)
	if err != nil {
		t.Fatalf("create API test token: %v", err)
	}
	parameter := regexp.MustCompile(`\{[^}]+\}`)
	for _, route := range srv.routeRegistry.MountedRoutes() {
		if route.Kind != string(RouteClassAPI) || route.Auth != "operator" || route.Method != http.MethodGet {
			continue
		}
		// Cluster identity accepts the cluster key and requires shared remote state.
		if route.Path == "/api/v1/server/cluster/identity" {
			continue
		}
		path := strings.ReplaceAll(route.Path, "{admin_path}", srv.config.Server.AdminPath)
		path = strings.ReplaceAll(path, "{admin_username}", account.Username)
		path = parameter.ReplaceAllString(path, "coverage-missing")
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Header.Set("Authorization", "Bearer "+token.Token)
			request.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			srv.server.Handler.ServeHTTP(response, request)
			if response.Code == http.StatusServiceUnavailable && strings.Contains(route.Path, "/scheduler") && srv.scheduler == nil {
				return
			}
			if response.Code == http.StatusUnauthorized || response.Code == http.StatusForbidden || response.Code >= http.StatusInternalServerError {
				t.Fatalf("registered GET route %s returned %d: %s", route.Path, response.Code, response.Body.String())
			}
		})
	}
}

func TestRegisteredOwnerGETAPIsFailWithoutServerErrors(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "route-coverage-user", Email: "route-coverage-user@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create API test user: %v", err)
	}
	token, err := srv.userService.CreateLoginAPIToken(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("create API test user token: %v", err)
	}
	parameter := regexp.MustCompile(`\{[^}]+\}`)
	for _, route := range srv.routeRegistry.MountedRoutes() {
		if route.Kind != string(RouteClassAPI) || route.Auth != "owner" || route.Method != http.MethodGet {
			continue
		}
		if route.Path == "/api/v1/audit/events" && !srv.auditService.IsEnabled() {
			continue
		}
		// Administrator token management requires an admin token, not an owner token.
		if route.Path == "/api/v1/server/administration/security/tokens" {
			continue
		}
		path := strings.ReplaceAll(route.Path, "{api_version}", srv.config.Server.APIVersion)
		path = strings.ReplaceAll(path, "{admin_path}", srv.config.Server.AdminPath)
		path = parameter.ReplaceAllString(path, "coverage-missing")
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Header.Set("Authorization", "Bearer "+token.Token)
			request.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			srv.server.Handler.ServeHTTP(response, request)
			if response.Code == http.StatusUnauthorized || response.Code >= http.StatusInternalServerError {
				t.Fatalf("registered owner GET route %s returned %d: %s", route.Path, response.Code, response.Body.String())
			}
		})
	}
}

// These routes exercise the public API authentication boundary, including
// deprecated token sources that must not authorize a request.
func TestProtectedAPIRoutesRejectMissingBearerCredentials(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	paths := []string{
		"/api/v1/projects",
		"/api/v1/builds/1",
		"/api/v1/users/tokens",
		"/api/v1/users/settings",
		"/api/v1/users/settings/privacy",
		"/api/v1/users/settings/appearance",
		"/api/v1/notifications",
		"/api/v1/credentials/user",
		"/api/v1/server/administration/nodes",
		"/api/v1/audit/status",
		"/api/v1/compliance/config",
		"/api/v1/server/administration/security/tokens",
		"/api/v1/server/administration/users/invites",
		"/api/v1/server/administration/backup",
		"/api/v1/server/administration/backup/settings",
		"/api/v1/server/administration/backup/test",
		"/api/v1/server/administration/backup/restore",
		"/api/v1/server/administration/backup/example.tar.gz",
		"/api/v1/server/administration/backup/example.tar.gz/download",
		"/api/v1/server/administration/email",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path+"?token=must-not-authenticate", nil)
			request.Header.Set("X-API-Token", "must-not-authenticate")
			request.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			srv.server.Handler.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("GET %s = %d, want 401: %s", path, response.Code, response.Body.String())
			}
			if strings.Contains(response.Body.String(), "must-not-authenticate") {
				t.Errorf("response echoed an ignored credential: %s", response.Body.String())
			}
		})
	}
}

// Browser session cookies must not silently become API credentials for either
// regular-user or server-administrator endpoints.
func TestAPIAuthenticationDoesNotUseBrowserSessionCookies(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	setupToken := srv.TakeSetupTokenForConsole()
	account, err := srv.adminService.CreatePrimary(context.Background(), setupToken, admin.CreateRequest{
		Username: "coverage-steward", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create administrator: %v", err)
	}
	adminCookie, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatalf("generate administrator cookie: %v", err)
	}
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "coverage-user", Email: "coverage-user@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	userCookie, err := srv.authManager.GenerateToken(user)
	if err != nil {
		t.Fatalf("generate user cookie: %v", err)
	}
	for _, tc := range []struct {
		name   string
		path   string
		cookie *http.Cookie
	}{
		{name: "user cookie on user API", path: "/api/v1/users/tokens", cookie: &http.Cookie{Name: users.AuthCookieName, Value: userCookie}},
		{name: "user cookie on admin API", path: "/api/v1/server/administration/security/tokens", cookie: &http.Cookie{Name: users.AuthCookieName, Value: userCookie}},
		{name: "admin cookie on admin API", path: "/api/v1/server/administration/security/tokens", cookie: &http.Cookie{Name: admin.AdminCookieName, Value: adminCookie}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, tc.path, nil)
			request.AddCookie(tc.cookie)
			response := httptest.NewRecorder()
			srv.server.Handler.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("GET %s with browser cookie = %d, want 401: %s", tc.path, response.Code, response.Body.String())
			}
		})
	}
}

func TestOIDCAPollEnforcesPendingExpiryAndOneTimeConsumption(t *testing.T) {
	srv := &Server{}
	const requestID = "coverage-oidc-request"
	transaction := &oidcAPITransaction{provider: "corp", protocol: "oidc", nonce: "nonce", verifier: "verifier", expires: time.Now().Add(time.Minute)}
	oidcAPITransactions.Store(requestID, transaction)
	t.Cleanup(func() { oidcAPITransactions.Delete(requestID) })

	poll := func(path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		request.SetPathValue("provider", "corp")
		response := httptest.NewRecorder()
		srv.handleOIDCAPIPoll(response, request)
		return response
	}
	body := `{"request_id":"coverage-oidc-request"}`
	if response := poll("/api/v1/server/auth/oidc/corp/callback", body); response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), "pending") {
		t.Fatalf("pending OIDC poll = %d %s", response.Code, response.Body.String())
	}
	const mismatchID = "coverage-oidc-protocol-mismatch"
	misbound := &oidcAPITransaction{provider: "corp", protocol: "oidc", expires: time.Now().Add(time.Minute)}
	oidcAPITransactions.Store(mismatchID, misbound)
	t.Cleanup(func() { oidcAPITransactions.Delete(mismatchID) })
	if response := poll("/api/v1/server/auth/saml/corp/exchange", `{"request_id":"coverage-oidc-protocol-mismatch"}`); response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "INVALID_REQUEST") {
		t.Fatalf("wrong-protocol poll = %d, want 400 INVALID_REQUEST: %s", response.Code, response.Body.String())
	}

	transaction.mu.Lock()
	transaction.session = &externalSession{Kind: "user", Username: "linked-user", Token: "one-time-token"}
	transaction.mu.Unlock()
	if response := poll("/api/v1/server/auth/oidc/corp/callback", body); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "one-time-token") {
		t.Fatalf("completed OIDC poll = %d %s", response.Code, response.Body.String())
	}
	if response := poll("/api/v1/server/auth/oidc/corp/callback", body); response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "INVALID_REQUEST") {
		t.Fatalf("reused OIDC poll = %d, want 400 INVALID_REQUEST: %s", response.Code, response.Body.String())
	}

	const expiredID = "coverage-oidc-expired"
	oidcAPITransactions.Store(expiredID, &oidcAPITransaction{provider: "corp", protocol: "oidc", expires: time.Now().Add(-time.Second)})
	defer oidcAPITransactions.Delete(expiredID)
	expired := poll("/api/v1/server/auth/oidc/corp/callback", `{"request_id":"coverage-oidc-expired"}`)
	if expired.Code != http.StatusBadRequest || !strings.Contains(expired.Body.String(), "INVALID_REQUEST") {
		t.Fatalf("expired OIDC poll = %d, want 400 INVALID_REQUEST: %s", expired.Code, expired.Body.String())
	}
}

func TestExternalIdentityHandlersFailClosedAndServeLocalSAMLMetadata(t *testing.T) {
	const idpMetadata = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/entity"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/login"/></IDPSSODescriptor></EntityDescriptor>`
	registry, err := identity.NewProviderRegistry([]identity.Provider{
		{Type: identity.ProviderOIDC, Name: "oidc-corp", DisplayName: "OIDC", Enabled: true, OIDC: &identity.OIDCConfig{Issuer: "https://idp.example", ClientID: "client", ClientSecret: "secret"}},
		{Type: identity.ProviderLDAP, Name: "ldap-corp", DisplayName: "LDAP", Enabled: true, LDAP: &identity.LDAPConfig{Server: "ldap://127.0.0.1:389", BaseDN: "dc=example,dc=test", UserFilter: "(uid={username})", TLSMode: "none"}},
		{Type: identity.ProviderSAML, Name: "saml-corp", DisplayName: "SAML", Enabled: true, SAML: &identity.SAMLConfig{IDPMetadataXML: idpMetadata, SPEntityID: "https://tachyonci.example.test/saml/metadata", ACSURL: "https://tachyonci.example.test/server/auth/saml/saml-corp/acs"}},
		{Type: identity.ProviderSAML, Name: "saml-bad", DisplayName: "Bad SAML", Enabled: true, SAML: &identity.SAMLConfig{IDPMetadataXML: `<EntityDescriptor/>`, SPEntityID: "https://tachyonci.example.test/saml/bad", ACSURL: "https://tachyonci.example.test/server/auth/saml/saml-bad/acs"}},
	})
	if err != nil {
		t.Fatalf("create provider registry: %v", err)
	}
	srv := &Server{config: &config.Config{Server: config.ServerSettings{AdminPath: "administration"}}, identityProviders: registry}

	unknownOIDC := httptest.NewRecorder()
	unknownOIDCRequest := httptest.NewRequest(http.MethodGet, "/server/auth/oidc/missing", nil)
	unknownOIDCRequest.SetPathValue("provider", "missing")
	srv.handleOIDCStart(unknownOIDC, unknownOIDCRequest)
	if unknownOIDC.Code != http.StatusNotFound {
		t.Fatalf("unknown OIDC provider = %d, want 404", unknownOIDC.Code)
	}
	callback := httptest.NewRecorder()
	callbackRequest := httptest.NewRequest(http.MethodGet, "/server/auth/oidc/oidc-corp/callback?state=state", nil)
	callbackRequest.SetPathValue("provider", "oidc-corp")
	srv.handleOIDCCallback(callback, callbackRequest)
	if callback.Code != http.StatusBadRequest || !strings.Contains(callback.Body.String(), "The identity response is invalid.") {
		t.Fatalf("OIDC callback without state cookie = %d %s", callback.Code, callback.Body.String())
	}
	apiOIDCStart := httptest.NewRecorder()
	apiOIDCRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/oidc/oidc-corp", nil)
	apiOIDCRequest.SetPathValue("provider", "oidc-corp")
	srv.handleOIDCStart(apiOIDCStart, apiOIDCRequest)
	if apiOIDCStart.Code != http.StatusBadGateway {
		t.Fatalf("OIDC start without canonical public URL = %d, want 502", apiOIDCStart.Code)
	}

	ldap := httptest.NewRecorder()
	ldapRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/ldap/ldap-corp", strings.NewReader(`{"username":"","password":""}`))
	ldapRequest.SetPathValue("provider", "ldap-corp")
	srv.handleLDAPLogin(ldap, ldapRequest)
	if ldap.Code != http.StatusUnauthorized || !strings.Contains(ldap.Body.String(), "Identity sign-in failed.") {
		t.Fatalf("LDAP login with empty credentials = %d %s", ldap.Code, ldap.Body.String())
	}

	samlStart := httptest.NewRecorder()
	samlStartRequest := httptest.NewRequest(http.MethodGet, "/server/auth/saml/saml-corp", nil)
	samlStartRequest.SetPathValue("provider", "saml-corp")
	srv.handleSAMLStart(samlStart, samlStartRequest)
	if samlStart.Code != http.StatusFound || !strings.HasPrefix(samlStart.Header().Get("Location"), "https://idp.example/login?") {
		t.Fatalf("SAML start = %d location=%q body=%s", samlStart.Code, samlStart.Header().Get("Location"), samlStart.Body.String())
	}
	var stateCookieFound bool
	for _, cookie := range samlStart.Result().Cookies() {
		if cookie.Name == "saml_state_saml-corp" && cookie.HttpOnly && cookie.Value != "" {
			stateCookieFound = true
		}
	}
	if !stateCookieFound {
		t.Fatal("SAML start did not set its HTTP-only state cookie")
	}
	metadata := httptest.NewRecorder()
	metadataRequest := httptest.NewRequest(http.MethodGet, "/server/auth/saml/saml-corp/metadata", nil)
	metadataRequest.SetPathValue("provider", "saml-corp")
	srv.handleSAMLMetadata(metadata, metadataRequest)
	if metadata.Code != http.StatusOK || !strings.Contains(metadata.Body.String(), "https://tachyonci.example.test/saml/metadata") || !strings.HasPrefix(metadata.Header().Get("Content-Type"), "application/samlmetadata+xml") {
		t.Fatalf("SAML metadata = %d content-type=%q body=%s", metadata.Code, metadata.Header().Get("Content-Type"), metadata.Body.String())
	}
	badMetadata := httptest.NewRecorder()
	badMetadataRequest := httptest.NewRequest(http.MethodGet, "/server/auth/saml/saml-bad/metadata", nil)
	badMetadataRequest.SetPathValue("provider", "saml-bad")
	srv.handleSAMLMetadata(badMetadata, badMetadataRequest)
	if badMetadata.Code != http.StatusBadGateway {
		t.Fatalf("invalid inline SAML metadata = %d, want 502", badMetadata.Code)
	}
}
