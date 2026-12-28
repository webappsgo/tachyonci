package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/identity"
)

func TestExternalProviderChooserUsesRequestedLocale(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	for _, name := range []string{"ldap-one", "ldap-two"} {
		if err := srv.identityProviders.Create(identity.Provider{
			Type: identity.ProviderLDAP, Name: name, DisplayName: name, Enabled: true,
			LDAP: &identity.LDAPConfig{Server: "ldap://127.0.0.1:389", BaseDN: "dc=example,dc=test", UserFilter: "(uid={username})", TLSMode: "none"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/ldap?lang=fr", nil)
	response := httptest.NewRecorder()
	srv.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /server/auth/ldap status = %d, want %d", response.Code, http.StatusOK)
	}
	body := response.Body.String()
	for _, want := range []string{"Choisir un fournisseur d’identité", "ldap-one", "ldap-two"} {
		if !strings.Contains(body, want) {
			t.Errorf("localized chooser missing %q", want)
		}
	}
}

func TestExternalIdentityErrorUsesRequestedLocale(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/auth/oidc/provider?lang=fr", nil)
	response := httptest.NewRecorder()
	externalIdentityHTTPError(response, request, http.StatusBadGateway, "provider_unavailable")
	if response.Code != http.StatusBadGateway {
		t.Fatalf("external identity error status = %d, want %d", response.Code, http.StatusBadGateway)
	}
	if !strings.Contains(response.Body.String(), "Le fournisseur d’identité est indisponible.") {
		t.Fatalf("external identity error is not localized: %s", response.Body.String())
	}
}
