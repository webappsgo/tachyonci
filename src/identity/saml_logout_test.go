package identity

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"testing"
	"time"

	dsig "github.com/russellhaering/goxmldsig"
	"github.com/supatype/saml"
)

func TestParseSignedRedirectLogoutRequestAndRejectReplay(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test IdP"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{"idp.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	metadata := &saml.EntityDescriptor{
		EntityID: "https://idp.example/entity",
		IDPSSODescriptors: []saml.IDPSSODescriptor{{SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{KeyDescriptors: []saml.KeyDescriptor{{
			KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(der)}}}},
		}}}}}},
	}
	sloURL, _ := url.Parse("https://sp.example/server/auth/saml/work/slo/callback")
	service := &SAMLServiceProvider{
		Config:      SAMLConfig{SLOEnabled: true, ClockSkew: time.Minute},
		SP:          &saml.ServiceProvider{SloURL: *sloURL, IDPMetadata: metadata},
		ReplayCache: NewMemoryReplayCache(),
	}
	message := []byte(fmt.Sprintf(`<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_logout-1" Version="2.0" IssueInstant="%s" Destination="%s"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://idp.example/entity</saml:Issuer><saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">subject-1</saml:NameID><samlp:SessionIndex>session-1</samlp:SessionIndex></samlp:LogoutRequest>`, now.Format(time.RFC3339), sloURL.String()))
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
	requestValue := base64.StdEncoding.EncodeToString(compressed.Bytes())
	algorithm := dsig.RSASHA256SignatureMethod
	signed := "SAMLRequest=" + url.QueryEscape(requestValue) + "&SigAlg=" + url.QueryEscape(algorithm)
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	rawQuery := signed + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(signature))
	request, err := http.NewRequest(http.MethodGet, "https://sp.example/server/auth/saml/work/slo/callback?"+rawQuery, nil)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := service.ParseLogoutRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	if identity.NameID != "subject-1" || identity.RequestID != "_logout-1" || len(identity.SessionIndexes) != 1 || identity.SessionIndexes[0] != "session-1" {
		t.Fatalf("parsed logout identity is incomplete: %#v", identity)
	}
	if _, err := service.ParseLogoutRequest(request); err == nil {
		t.Fatal("replayed LogoutRequest was accepted")
	}
}
