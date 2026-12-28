package server

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/identity"
)

const identityProviderTestMetadata = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.test/entity"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/login"/></IDPSSODescriptor></EntityDescriptor>`

func TestIdentityProviderRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := []string{
		"GET /api/v1/server/administration/security/auth/saml/providers",
		"POST /api/v1/server/administration/security/auth/saml/providers",
		"GET /api/v1/server/administration/security/auth/saml/providers/{provider}",
		"PATCH /api/v1/server/administration/security/auth/saml/providers/{provider}",
		"DELETE /api/v1/server/administration/security/auth/saml/providers/{provider}",
		"POST /api/v1/server/administration/security/auth/saml/providers/{provider}/test",
		"GET /api/v1/server/administration/security/auth/saml/providers/{provider}/metadata",
		"POST /api/v1/server/administration/security/auth/saml/providers/{provider}/certificate",
		"GET /server/administration/security/auth/saml",
		"GET /server/administration/security/auth/saml/new",
		"POST /server/administration/security/auth/saml/new",
		"GET /server/administration/security/auth/saml/{provider}",
		"POST /server/administration/security/auth/saml/{provider}",
		"POST /server/administration/security/auth/saml/{provider}/enabled",
		"POST /server/administration/security/auth/saml/{provider}/test",
		"POST /server/administration/security/auth/saml/{provider}/remove",
		"POST /server/administration/security/auth/saml/{provider}/certificate",
		"GET /server/administration/security/auth/saml/{provider}/metadata",
	}
	registered := make(map[string]Route, len(want))
	for _, route := range srv.routeRegistry.Routes() {
		registered[route.Method+" "+route.Path] = route
	}
	for _, key := range want {
		route, ok := registered[key]
		if !ok {
			t.Errorf("identity-provider route %q is absent from RouteRegistry", key)
			continue
		}
		wantAuth := "operator"
		if strings.HasSuffix(key, "/metadata") && strings.HasPrefix(key, "GET /server/") {
			wantAuth = "none"
		}
		if route.Auth != wantAuth || route.Listed || route.Internal {
			t.Errorf("operator identity-provider route %q has visibility/auth %+v", key, route)
		}
		if strings.HasPrefix(route.Path, "/api/") && route.Kind != string(RouteClassAPI) {
			t.Errorf("identity-provider API route %q has kind %q", key, route.Kind)
		}
	}
	for _, key := range []string{
		"POST /server/administration/security/auth/saml",
		"GET /server/administration/security/auth/saml/{provider}/enabled",
		"GET /server/administration/security/auth/saml/{provider}/test",
		"GET /server/administration/security/auth/saml/{provider}/remove",
		"POST /server/administration/security/auth/saml/{provider}/metadata",
	} {
		if _, ok := registered[key]; ok {
			t.Errorf("unsupported identity-provider route %q is registered", key)
		}
	}
}

func TestIdentityProviderPageActionsRequireValidProviderAndCSRF(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	if err := srv.identityProviders.Create(testSAMLIdentityProvider()); err != nil {
		t.Fatal(err)
	}
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "identity-provider-session"})
		token, err := srv.csrfManager.GenerateToken(sessionID(request))
		if err != nil {
			t.Fatal(err)
		}
		values.Set("csrf_token", token)
		request.Body = io.NopCloser(strings.NewReader(values.Encode()))
		request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "operator", Role: "admin"}))
		response := httptest.NewRecorder()
		srv.handleIdentityProviderPageAction(response, request, identity.ProviderSAML, "enabled")
		return response
	}
	invalid := post("/server/administration/security/auth/saml/new/enabled", url.Values{"enabled": {"1"}})
	if invalid.Code != http.StatusNotFound {
		t.Fatalf("invalid provider action status = %d, want 404", invalid.Code)
	}
	response := post("/server/administration/security/auth/saml/work/enabled", url.Values{"enabled": {"0"}})
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/security/auth/saml/work" {
		t.Fatalf("disable provider status/location = %d/%q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	provider, err := srv.identityProviders.Get(identity.ProviderSAML, "work")
	if err != nil || provider.Enabled {
		t.Fatalf("disabled provider = (%v, %v), want disabled", provider.Enabled, err)
	}
}

func TestSAMLPageCertificateActionRequiresCSRFAndRedirects(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	if err := srv.identityProviders.Create(testSAMLIdentityProvider()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/security/auth/saml/work/certificate", nil)
	request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "identity-provider-session"})
	token, err := srv.csrfManager.GenerateToken(sessionID(request))
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("mode", "generate"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("csrf_token", token); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request.Body = io.NopCloser(bytes.NewReader(body.Bytes()))
	request.Header.Set("Content-Type", writer.FormDataContentType())
	request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "operator", Role: "admin"}))
	response := httptest.NewRecorder()
	srv.handleIdentityProviderCertificatePage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/security/auth/saml/work" {
		t.Fatalf("certificate action status/location = %d/%q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	provider, err := srv.identityProviders.Get(identity.ProviderSAML, "work")
	if err != nil || provider.SAML.SPCertificatePEM == "" || provider.SAML.SPPrivateKeyPEM == "" {
		t.Fatalf("certificate action did not store generated keypair: provider=%+v error=%v", provider.SAML, err)
	}
}

func TestSAMLMetadataAPIUsesProviderAndReturnsXML(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	if err := srv.identityProviders.Create(testSAMLIdentityProvider()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/auth/saml/providers/work/metadata", nil)
	request.SetPathValue("provider", "work")
	response := httptest.NewRecorder()
	srv.handleSAMLMetadataAPI(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/samlmetadata+xml; charset=utf-8" {
		t.Fatalf("metadata response = %d/%q: %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "EntityDescriptor") || !strings.Contains(response.Body.String(), "https://sp.example.test/saml/work") {
		t.Fatalf("metadata response omitted service-provider XML: %s", response.Body.String())
	}
}

func TestSAMLKeypairAPIRegeneratesAndUploadsMatchingPair(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	if err := srv.identityProviders.Create(testSAMLIdentityProvider()); err != nil {
		t.Fatal(err)
	}
	post := func(body []byte, contentType string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/auth/saml/providers/work/certificate", bytes.NewReader(body))
		request.SetPathValue("provider", "work")
		request.Header.Set("Content-Type", contentType)
		response := httptest.NewRecorder()
		srv.handleIdentityProviderCertificateAPI(response, request)
		return response
	}
	generated := post([]byte(`{"mode":"generate"}`), "application/json")
	if generated.Code != http.StatusOK {
		t.Fatalf("generate keypair = %d: %s", generated.Code, generated.Body.String())
	}
	var publicResponse map[string]any
	if err := json.Unmarshal(generated.Body.Bytes(), &publicResponse); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(generated.Body.String(), "sp_private_key_pem") {
		t.Fatal("keypair response exposed the private key")
	}
	created, err := srv.identityProviders.Get(identity.ProviderSAML, "work")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair([]byte(created.SAML.SPCertificatePEM), []byte(created.SAML.SPPrivateKeyPEM)); err != nil {
		t.Fatalf("generated keypair is invalid: %v", err)
	}
	oldCertificate, oldPrivateKey := created.SAML.SPCertificatePEM, created.SAML.SPPrivateKeyPEM
	certificate, privateKey, err := identity.GenerateSAMLSPKeypair(0)
	if err != nil {
		t.Fatal(err)
	}
	upload := func(cert, key string) *httptest.ResponseRecorder {
		t.Helper()
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		if err := writer.WriteField("mode", "upload"); err != nil {
			t.Fatal(err)
		}
		for field, value := range map[string]string{"certificate": cert, "private_key": key} {
			part, err := writer.CreateFormFile(field, field+".pem")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := part.Write([]byte(value)); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return post(body.Bytes(), writer.FormDataContentType())
	}
	if response := upload(certificate, oldPrivateKey); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched uploaded keypair = %d: %s", response.Code, response.Body.String())
	}
	unchanged, err := srv.identityProviders.Get(identity.ProviderSAML, "work")
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.SAML.SPCertificatePEM != oldCertificate || unchanged.SAML.SPPrivateKeyPEM != oldPrivateKey {
		t.Fatal("mismatched uploaded keypair changed the stored provider")
	}
	if response := upload(certificate, privateKey); response.Code != http.StatusOK {
		t.Fatalf("matching uploaded keypair = %d: %s", response.Code, response.Body.String())
	}
	updated, err := srv.identityProviders.Get(identity.ProviderSAML, "work")
	if err != nil {
		t.Fatal(err)
	}
	if updated.SAML.SPCertificatePEM != certificate || updated.SAML.SPPrivateKeyPEM != privateKey {
		t.Fatal("matching uploaded keypair was not stored")
	}
}

func testSAMLIdentityProvider() identity.Provider {
	return identity.Provider{
		Type: identity.ProviderSAML, Name: "work", DisplayName: "Work SAML", Enabled: true,
		SAML: &identity.SAMLConfig{
			IDPMetadataXML: identityProviderTestMetadata,
			SPEntityID:     "https://sp.example.test/saml/work",
			ACSURL:         "https://sp.example.test/server/auth/saml/work/acs",
		},
	}
}
