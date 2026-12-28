package identity

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/go-ldap/ldap/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/supatype/saml"
)

func TestProviderValidationRejectsUnsafeAndIncompleteDefinitions(t *testing.T) {
	tests := []Provider{
		{Type: ProviderOIDC, Name: "with spaces", DisplayName: "Login", OIDC: &OIDCConfig{Issuer: "https://idp.example", ClientID: "tachyonci", ClientSecret: "secret"}},
		{Type: ProviderOIDC, Name: "login", DisplayName: "Login", OIDC: &OIDCConfig{Issuer: "http://idp.example", ClientID: "tachyonci", ClientSecret: "secret"}},
		{Type: ProviderLDAP, Name: "directory", DisplayName: "Directory", LDAP: &LDAPConfig{Server: "ldap://192.0.2.1:389", BaseDN: "dc=example,dc=com", UserFilter: "(uid={username})", TLSMode: "none"}},
		{Type: ProviderLDAP, Name: "directory", DisplayName: "Directory", LDAP: &LDAPConfig{Server: "ldaps://directory.example:636", BaseDN: "dc=example,dc=com", UserFilter: "(uid=*)", TLSMode: "ldaps"}},
		{Type: ProviderSAML, Name: "sso", DisplayName: "SAML", SAML: &SAMLConfig{IDPMetadataURL: "http://idp.example/metadata", SPEntityID: "https://sp.example/entity", ACSURL: "https://sp.example/acs"}},
		{Type: ProviderOIDC, Name: "login", DisplayName: "Login", UsernameResolution: UsernameResolution{Mode: "overwrite"}, OIDC: &OIDCConfig{Issuer: "https://idp.example", ClientID: "tachyonci", ClientSecret: "secret"}},
		{Type: "other", Name: "login", DisplayName: "Login"},
	}
	for i, provider := range tests {
		if err := provider.Validate(); !errors.Is(err, ErrInvalidProvider) {
			t.Errorf("invalid provider %d: Validate() error = %v, want ErrInvalidProvider", i, err)
		}
	}
	validLocal := Provider{Type: ProviderLDAP, Name: "directory", DisplayName: "Directory", LDAP: &LDAPConfig{Server: "ldap://127.0.0.1:389", BaseDN: "dc=example,dc=com", UserFilter: "(uid={username})", TLSMode: "none"}}
	if err := validLocal.Validate(); err != nil {
		t.Fatalf("local plaintext LDAP should be allowed: %v", err)
	}
}

func TestOIDCBackchannelLogoutVerifiesClaimsAndSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token",
				"jwks_uri": server.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "logout-key",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}),
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewOIDCClient(context.Background(), "corp", OIDCConfig{
		Issuer: server.URL, ClientID: "tachyonci", ClientSecret: "secret", ClockSkew: time.Minute,
	}, "https://tachyonci.example/callback", server.Client())
	if err != nil {
		t.Fatalf("NewOIDCClient() error = %v", err)
	}
	sign := func(claims jwt.MapClaims) string {
		t.Helper()
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "logout-key"
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	base := jwt.MapClaims{
		"iss": server.URL, "aud": "tachyonci", "iat": time.Now().Unix(), "jti": "logout-once", "sid": "idp-session",
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}
	valid := sign(base)
	claims, err := client.VerifyBackchannelLogout(context.Background(), valid)
	if err != nil || claims.Session != "idp-session" || claims.TokenID != "logout-once" {
		t.Fatalf("VerifyBackchannelLogout() = %#v, %v", claims, err)
	}
	withNonce := jwt.MapClaims{}
	for name, value := range base {
		withNonce[name] = value
	}
	withNonce["nonce"] = "forbidden"
	if _, err := client.VerifyBackchannelLogout(context.Background(), sign(withNonce)); err == nil {
		t.Fatal("logout token containing nonce was accepted")
	}
	parts := strings.Split(valid, ".")
	if len(parts) != 3 {
		t.Fatal("signed test token has an invalid shape")
	}
	parts[2] = base64.RawURLEncoding.EncodeToString([]byte("invalid-signature"))
	if _, err := client.VerifyBackchannelLogout(context.Background(), strings.Join(parts, ".")); err == nil {
		t.Fatal("logout token with invalid signature was accepted")
	}
}

func TestOIDCDiscoveryAuthorizationAndLogoutURL(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"issuer":"` + server.URL + `","authorization_endpoint":"` + server.URL + `/authorize","token_endpoint":"` + server.URL + `/token","jwks_uri":"` + server.URL + `/keys"}`))
	}))
	defer server.Close()
	client, err := NewOIDCClient(context.Background(), "test-idp", OIDCConfig{Issuer: server.URL, ClientID: "tachyonci", ClientSecret: "secret"}, "https://tachyonci.example/callback", server.Client())
	if err != nil {
		t.Fatalf("NewOIDCClient() error = %v", err)
	}
	state, nonce, verifier := strings.Repeat("s", 16), strings.Repeat("n", 16), strings.Repeat("v", 43)
	authURL, err := client.AuthorizationURL(state, nonce, verifier)
	if err != nil {
		t.Fatalf("AuthorizationURL() error = %v", err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	if query.Get("state") != state || query.Get("nonce") != nonce || query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") == "" {
		t.Fatalf("authorization URL missing state, nonce or S256 PKCE: %s", authURL)
	}
	if _, err := client.AuthorizationURL("short", nonce, verifier); err == nil {
		t.Fatal("short state was accepted")
	}
	if _, err := client.AuthorizationURL(state, nonce, "short"); err == nil {
		t.Fatal("short PKCE verifier was accepted")
	}
	if _, err := NewOIDCClient(context.Background(), "test-idp", OIDCConfig{Issuer: server.URL, ClientID: "tachyonci", ClientSecret: "secret"}, "http://tachyonci.example/callback", server.Client()); !errors.Is(err, ErrInvalidProvider) {
		t.Fatalf("insecure callback error = %v, want ErrInvalidProvider", err)
	}
	logout, err := OIDCLogoutURL("https://idp.example/logout?keep=value", "id-token", "https://tachyonci.example/signed-out", "state")
	if err != nil {
		t.Fatal(err)
	}
	logoutURL, err := url.Parse(logout)
	if err != nil {
		t.Fatal(err)
	}
	if logoutURL.Query().Get("keep") != "value" || logoutURL.Query().Get("id_token_hint") != "id-token" || logoutURL.Query().Get("state") != "state" {
		t.Fatalf("logout URL lost query values: %s", logout)
	}
	if _, err := OIDCLogoutURL("http://idp.example/logout", "", "", ""); err == nil {
		t.Fatal("insecure logout endpoint was accepted")
	}
}

func TestOIDCIdentityClaimsHonorMappingAndTypes(t *testing.T) {
	got := identityFromClaims(ProviderOIDC, "work", map[string]any{
		"sub": json.Number("42"), "preferred_username": []any{"mapped-user"}, "email": "person@example.test",
		"name": "Person", "groups": []any{"engineering", 7, "admins"},
	}, map[string]string{"subject": "sub", "username": "preferred_username", "groups": "groups"})
	if got.Subject != "42" || got.Username != "mapped-user" || got.Email != "person@example.test" || got.Name != "Person" || len(got.Groups) != 2 || got.Groups[1] != "admins" {
		t.Fatalf("claims were not mapped to identity: %#v", got)
	}
}

func TestSAMLMetadataAndRequestDecoding(t *testing.T) {
	metadata := []byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/entity"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/login"/></IDPSSODescriptor></EntityDescriptor>`)
	parsed, err := ParseSAMLMetadata(metadata)
	if err != nil || parsed.EntityID != "https://idp.example/entity" {
		t.Fatalf("ParseSAMLMetadata() = %#v, %v", parsed, err)
	}
	if _, err := ParseSAMLMetadata([]byte(`<EntityDescriptor/>`)); err == nil {
		t.Fatal("metadata without IdP descriptor was accepted")
	}
	if _, err := FetchSAMLMetadata(context.Background(), nil, "http://idp.example/metadata"); err == nil {
		t.Fatal("non-HTTPS metadata URL was accepted")
	}
	message := []byte("<LogoutRequest/>")
	plain, err := decodeSAMLMessage(base64.StdEncoding.EncodeToString(message), false)
	if err != nil || !bytes.Equal(plain, message) {
		t.Fatalf("plain message decode = %q, %v", plain, err)
	}
	var compressed bytes.Buffer
	writer, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(message); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	inflated, err := decodeSAMLMessage(base64.StdEncoding.EncodeToString(compressed.Bytes()), true)
	if err != nil || !bytes.Equal(inflated, message) {
		t.Fatalf("compressed message decode = %q, %v", inflated, err)
	}
	if _, err := decodeSAMLMessage("not-base64", false); err == nil {
		t.Fatal("invalid base64 was accepted")
	}
	if _, err := decodeSAMLMessage(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), (1<<20)+1)), false); err == nil {
		t.Fatal("oversized SAML message was accepted")
	}
}

func TestSAMLLogoutParsingRejectsMalformedInputsAndDuplicateIDs(t *testing.T) {
	slo, _ := url.Parse("https://sp.example/slo")
	service := &SAMLServiceProvider{Config: SAMLConfig{SLOEnabled: true}, SP: &saml.ServiceProvider{SloURL: *slo}}
	if _, err := service.ParseLogoutRequest(httptest.NewRequest(http.MethodGet, slo.String(), nil)); err == nil {
		t.Fatal("LogoutRequest without message was accepted")
	}
	if _, err := service.ParseLogoutRequest(httptest.NewRequest(http.MethodGet, slo.String()+"?SAMLRequest=a&SAMLRequest=b", nil)); err == nil {
		t.Fatal("duplicate LogoutRequest parameters were accepted")
	}
	if _, err := service.ParseLogoutRequest(httptest.NewRequest(http.MethodPut, slo.String(), nil)); err == nil {
		t.Fatal("unsupported method was accepted")
	}
	post := httptest.NewRequest(http.MethodPost, slo.String(), strings.NewReader("SAMLRequest=not-base64"))
	if _, err := service.ParseLogoutRequest(post); err == nil {
		t.Fatal("invalid encoded LogoutRequest was accepted")
	}
	if _, err := readSAMLRequestForm(httptest.NewRequest(http.MethodGet, slo.String()+"?bad=%zz", nil)); err == nil {
		t.Fatal("malformed form encoding was accepted")
	}
	if _, err := readSAMLRequestForm(httptest.NewRequest(http.MethodPost, slo.String(), strings.NewReader("SAMLRequest=%zz"))); err == nil {
		t.Fatal("malformed POST form was accepted")
	}
	if _, err := rawSAMLQueryValues("%zz"); err == nil {
		t.Fatal("malformed query escape was accepted")
	}
	if _, _, err := samlRedirectHash("http://weak.example/signature"); err == nil {
		t.Fatal("unsupported redirect signature algorithm was accepted")
	}
	document := etree.NewDocument()
	if err := document.ReadFromString(`<LogoutRequest ID="_same"><Nested ID="_same"/></LogoutRequest>`); err != nil {
		t.Fatal(err)
	}
	if err := ensureUniqueSAMLRequestID(document, document.Root()); err == nil {
		t.Fatal("duplicate XML IDs were accepted")
	}
	if err := ensureUniqueSAMLRequestID(document, etree.NewElement("LogoutRequest")); err == nil {
		t.Fatal("missing XML ID was accepted")
	}
}

func TestLDAPTransportMappingAndThrottleHelpers(t *testing.T) {
	auth, err := NewLDAPAuthenticator("directory", LDAPConfig{
		Server: "ldap://127.0.0.1:389", BaseDN: "dc=example,dc=com", UserFilter: "(uid={username})", TLSMode: "none",
		Attributes: map[string]string{"email": "mail", "empty": ""},
	})
	if err != nil {
		t.Fatal(err)
	}
	if attrs := auth.userAttributes(); len(attrs) != 1 || attrs[0] != "mail" {
		t.Fatalf("configured attributes = %#v", attrs)
	}
	if err := auth.UpdateConfig(LDAPConfig{Server: "invalid", BaseDN: "dc=example,dc=com", UserFilter: "(uid={username})", TLSMode: "ldaps"}); !errors.Is(err, ErrInvalidProvider) {
		t.Fatalf("invalid update error = %v", err)
	}
	if err := auth.UpdateConfig(LDAPConfig{Server: "ldaps://directory.example:636", BaseDN: "dc=example,dc=com", UserFilter: "(uid={username})", TLSMode: "ldaps"}); err != nil {
		t.Fatalf("valid update failed: %v", err)
	}
	if attrs := auth.userAttributes(); len(attrs) != 4 {
		t.Fatalf("default attributes = %#v", attrs)
	}
	if err := validateLDAPTransportURL("ldaps://directory.example:636", "starttls"); !errors.Is(err, ErrInvalidProvider) {
		t.Fatalf("transport mismatch error = %v", err)
	}
	if _, _, err := auth.validateReferral("https://directory.example/dc%3Dexample"); err == nil {
		t.Fatal("unsupported referral scheme was accepted")
	}
	if _, _, err := auth.searchWithReferrals("ldaps://directory.example:636", (*ldap.SearchRequest)(nil), map[string]struct{}{"ldaps://directory.example:636": {}}, 0); err == nil {
		t.Fatal("referral cycle was accepted")
	}
	if _, err := auth.Authenticate(" ", "password"); err == nil {
		t.Fatal("empty username was accepted")
	}
	if _, err := auth.Authenticate("person", ""); err == nil {
		t.Fatal("empty password was accepted")
	}
	if ldapIdentityKey(" Person ") != ldapIdentityKey("person") {
		t.Fatal("throttle key is not normalized")
	}
	entries := appendUniqueLDAPEntries([]*ldap.Entry{{DN: "CN=Person,DC=example"}}, []*ldap.Entry{{DN: "cn=person,dc=EXAMPLE"}, {DN: "uid=other,dc=example"}})
	if len(entries) != 2 {
		t.Fatalf("entry merge retained duplicates: %#v", entries)
	}
	groups := mergeLDAPGroups([]string{"engineering"}, []string{"engineering", "admins"})
	if len(groups) != 2 || groups[1] != "admins" {
		t.Fatalf("group merge = %#v", groups)
	}
}

func TestLDAPFailureWindowExpiresAndCanBeCleared(t *testing.T) {
	auth, err := NewLDAPAuthenticator("directory", LDAPConfig{Server: "ldap://127.0.0.1:389", BaseDN: "dc=example,dc=com", UserFilter: "(uid={username})", TLSMode: "none"})
	if err != nil {
		t.Fatal(err)
	}
	key := ldapIdentityKey("person")
	now := time.Now()
	for range 5 {
		auth.recordIdentityFailure(key, now)
	}
	if !auth.identityBlocked(key, now) {
		t.Fatal("identity was not throttled")
	}
	if auth.identityBlocked(key, now.Add(16*time.Minute)) {
		t.Fatal("expired failure window remained blocked")
	}
	auth.recordIdentityFailure(key, now.Add(17*time.Minute))
	auth.clearIdentityFailures(key)
	if auth.identityBlocked(key, now.Add(17*time.Minute)) {
		t.Fatal("cleared failure window remained blocked")
	}
}

func TestSAMLServiceProviderMetadataAndAuthenticationRequest(t *testing.T) {
	const document = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/entity"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/login"/></IDPSSODescriptor></EntityDescriptor>`
	metadata, err := ParseSAMLMetadata([]byte(document))
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewSAMLServiceProvider("work", SAMLConfig{
		SPEntityID: "https://tachyonci.example/saml/metadata", ACSURL: "https://tachyonci.example/saml/acs",
	}, metadata, http.DefaultClient)
	if err != nil {
		t.Fatalf("NewSAMLServiceProvider() error = %v", err)
	}
	if service.Config.SPPrivateKeyPEM == "" || service.Config.SPCertificatePEM == "" {
		t.Fatal("service provider did not generate its SP key pair")
	}
	published, err := service.Metadata()
	if err != nil || published.EntityID != "https://tachyonci.example/saml/metadata" {
		t.Fatalf("Metadata() = %#v, %v", published, err)
	}
	stagedCertificate, _, err := GenerateSAMLSPKeypair(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	service.Config.SPCertificatePEMNext = stagedCertificate
	published, err = service.Metadata()
	if err != nil {
		t.Fatalf("Metadata() with staged certificate = %v", err)
	}
	stagedBlock, _ := pem.Decode([]byte(stagedCertificate))
	if stagedBlock == nil {
		t.Fatal("staged certificate PEM did not decode")
	}
	stagedPublished := false
	for _, descriptor := range published.SPSSODescriptors {
		for _, key := range descriptor.KeyDescriptors {
			for _, certificate := range key.KeyInfo.X509Data.X509Certificates {
				if certificate.Data == base64.StdEncoding.EncodeToString(stagedBlock.Bytes) {
					stagedPublished = true
				}
			}
		}
	}
	if !stagedPublished {
		t.Fatal("metadata does not publish the staged certificate during overlap")
	}
	if _, _, err := service.Begin("short"); err == nil {
		t.Fatal("short relay state was accepted")
	}
	redirect, requestID, err := service.Begin(strings.Repeat("r", 20))
	if err != nil {
		t.Fatalf("Begin() error = %v", err)
	}
	parsed, err := url.Parse(redirect)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Host != "idp.example" || parsed.Query().Get("SAMLRequest") == "" || parsed.Query().Get("RelayState") != strings.Repeat("r", 20) || requestID == "" {
		t.Fatalf("authentication redirect is incomplete: %s, request ID %q", redirect, requestID)
	}
}
