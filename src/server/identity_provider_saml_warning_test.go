package server

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/identity"
)

func TestSAMLIdentityProviderPageRendersDisabledProviderWarning(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatalf("NewTemplateRenderer() error = %v", err)
	}
	certificatePEM, _, err := identity.GenerateSAMLSPKeypair(24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(certificatePEM))
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(certificate.Raw)
	wantFingerprint := hex.EncodeToString(fingerprint[:])
	gotFingerprint, gotExpiry := samlSPCertificateSummary(identity.Provider{SAML: &identity.SAMLConfig{SPCertificatePEM: certificatePEM}})
	if gotFingerprint != wantFingerprint || gotExpiry != certificate.NotAfter.UTC().Format(time.RFC3339) {
		t.Fatalf("SAML certificate summary = (%q, %q), want (%q, %q)", gotFingerprint, gotExpiry, wantFingerprint, certificate.NotAfter.UTC().Format(time.RFC3339))
	}
	for _, test := range []struct{ language, warning, heading string }{
		{language: "en", warning: "This provider is disabled because its configuration needs attention.", heading: "Current SP certificate"},
		{language: "fr", warning: "Ce fournisseur est désactivé car sa configuration doit être vérifiée.", heading: "Certificat SP actuel"},
	} {
		data := identityProviderPageData{
			PageData: PageData{
				Title: "Identity providers", PageClass: "page-admin-identity-provider",
				Lang: test.language, Dir: "ltr", Theme: "dark", SiteName: "TachyonCI",
			},
			Kind: "saml", Provider: "work", ConfigJSON: "{}",
			Warning:                      "identity_provider_admin.disabled_warning",
			SAMLSPCertificateFingerprint: gotFingerprint, SAMLSPCertificateExpiry: gotExpiry,
		}
		response := httptest.NewRecorder()
		if err := renderer.Render(response, "layout/admin.tmpl", "admin/identity_providers.tmpl", data); err != nil {
			t.Fatalf("render SAML provider page: %v", err)
		}
		body := response.Body.String()
		if !strings.Contains(body, `class="alert alert-warning" role="alert"`) || !strings.Contains(body, test.warning) || !strings.Contains(body, gotFingerprint) || !strings.Contains(body, gotExpiry) || !strings.Contains(body, test.heading) || strings.Contains(body, "operator-managed SP key files could not be loaded") {
			t.Fatalf("SAML page did not render a safe localized disabled-provider warning for %s: %s", test.language, body)
		}
	}
}

func TestIdentityProviderAdminPageUsesRequestedLanguage(t *testing.T) {
	server := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/auth/oidc?lang=fr", nil)
	request.Header.Set("Accept", "text/html")
	request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "operator", Role: "admin"}))
	response := httptest.NewRecorder()
	server.handleIdentityProviderPage(response, request, "oidc")
	for _, expected := range []string{`<html lang="fr"`, "Fournisseurs d’identité", "Aucun fournisseur n’est configuré.", "Ajouter un fournisseur"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("French identity provider page missing %q (status %d): %s", expected, response.Code, response.Body.String())
		}
	}
}
