package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestAdminSSLPageUsesRequestedLocaleForTemplateAndNotice(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{AdminPath: "administration", APIVersion: "v1"}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/ssl?saved=1&lang=fr", nil)
	request.Header.Set("Accept-Language", "fr")
	request = request.WithContext(admin.WithContext(context.Background(), &admin.Account{ID: 1, Username: "operator"}))
	response := httptest.NewRecorder()
	srv.handleAdminSSLPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("French SSL page status = %d, body=%q", response.Code, response.Body.String())
	}
	for _, expected := range []string{"Paramètres SSL/TLS", "État du certificat", "Type de défi", "Défi HTTP-01", "Paramètres SSL enregistrés."} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("French SSL page omitted %q", expected)
		}
	}
	if strings.Contains(response.Body.String(), "SSL settings saved.") {
		t.Fatal("French SSL page rendered the English save notice")
	}
}

func TestChangedDNSCredentialNamesReturnsSortedNamesWithoutValues(t *testing.T) {
	before := map[string]string{"CF_DNS_API_TOKEN": "old-secret", "KEEP": "same"}
	after := map[string]string{"CF_DNS_API_TOKEN": "new-secret", "NEW": "new-value"}
	got := changedDNSCredentialNames(before, after)
	want := []string{"CF_DNS_API_TOKEN", "KEEP", "NEW"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changedDNSCredentialNames() = %v, want %v", got, want)
	}
	for _, secret := range []string{"old-secret", "new-secret", "same", "new-value"} {
		for _, name := range got {
			if name == secret {
				t.Fatalf("credential value %q leaked as a variable name", secret)
			}
		}
	}
}

func TestMergeDNSCredentialPatchHonorsClearAndRemovals(t *testing.T) {
	oldToken, newSecret := "old-secret", "new-secret"
	if got := mergeDNSCredentialPatch(map[string]string{"CF_DNS_API_TOKEN": oldToken}, map[string]*string{"NEW_SECRET": &newSecret}, true); len(got) != 0 {
		t.Fatalf("clear patch retained or added credentials: %#v", got)
	}
	got := mergeDNSCredentialPatch(map[string]string{"REMOVE_ME": "old-secret", "KEEP_ME": "keep-secret"}, map[string]*string{"REMOVE_ME": nil, "NEW_SECRET": &newSecret}, false)
	if len(got) != 2 || got["NEW_SECRET"] != newSecret || got["KEEP_ME"] != "keep-secret" {
		t.Fatalf("merged credential patch = %#v", got)
	}
}

func TestDNSCredentialVariablesExposeOnlyConfiguredNames(t *testing.T) {
	got := dnsCredentialVariables("cloudflare", map[string]string{"CF_DNS_API_TOKEN": "secret-value"})
	if len(got) != 3 {
		t.Fatalf("dnsCredentialVariables() = %#v", got)
	}
	configured := false
	for _, item := range got {
		if item.Name == "CF_DNS_API_TOKEN" && item.Set {
			configured = true
		}
	}
	if !configured {
		t.Fatalf("dnsCredentialVariables() omitted configured credential status: %#v", got)
	}
}

func TestSSLErrorClassSanitizesProviderErrors(t *testing.T) {
	got := sslErrorClass(assertError("challenge failed using secret-value"))
	if got != "challenge_failed" {
		t.Fatalf("sslErrorClass() = %q, want challenge_failed", got)
	}
}

type testError string

func (e testError) Error() string { return string(e) }

func assertError(message string) error { return testError(message) }
