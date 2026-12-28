package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProviderRegistryDisablesOnlySAMLProviderWithMissingKeyFiles(t *testing.T) {
	autoGenerate := false
	samlProvider := Provider{
		Type: ProviderSAML, Name: "work-saml", DisplayName: "Work SAML", Enabled: true,
		SAML: &SAMLConfig{
			AutoGenerateCert: &autoGenerate,
			SPCertPath:       "missing-sp.crt",
			SPKeyPath:        "missing-sp.key",
			IDPMetadataXML:   "<EntityDescriptor/>",
			SPEntityID:       "https://sp.example.test/entity",
			ACSURL:           "https://sp.example.test/acs",
		},
	}
	oidcProvider := Provider{
		Type: ProviderOIDC, Name: "work-oidc", DisplayName: "Work OIDC", Enabled: true,
		OIDC: &OIDCConfig{Issuer: "https://idp.example.test", ClientID: "tachyonci", ClientSecret: "test-secret"},
	}

	registry, err := NewProviderRegistry([]Provider{samlProvider, oidcProvider})
	if err != nil {
		t.Fatalf("NewProviderRegistry() error = %v; missing SAML key files must not stop startup", err)
	}
	disabled, err := registry.Get(ProviderSAML, samlProvider.Name)
	if err != nil {
		t.Fatal(err)
	}
	if disabled.Enabled {
		t.Fatal("SAML provider remained enabled without its operator-managed key files")
	}
	if !disabled.ConfiguredEnabled {
		t.Fatal("registry lost the provider's configured enabled state")
	}
	if !strings.Contains(disabled.DisabledReason, "missing-sp.crt") {
		t.Fatalf("disabled reason %q does not identify the missing certificate path", disabled.DisabledReason)
	}
	other, err := registry.Get(ProviderOIDC, oidcProvider.Name)
	if err != nil {
		t.Fatal(err)
	}
	if !other.Enabled {
		t.Fatal("missing SAML files disabled an unrelated OIDC provider")
	}
}

func TestProviderRegistryDisablesSAMLProviderWithMismatchedKeypair(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certificate, _, err := GenerateSAMLSPKeypair(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, privateKey, err := GenerateSAMLSPKeypair(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "sp.crt"), []byte(certificate), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "sp.key"), []byte(privateKey), 0o600); err != nil {
		t.Fatal(err)
	}
	autoGenerate := false
	provider := Provider{
		Type: ProviderSAML, Name: "work-saml", DisplayName: "Work SAML", Enabled: true,
		SAML: &SAMLConfig{
			AutoGenerateCert: &autoGenerate,
			SPCertPath:       "sp.crt",
			SPKeyPath:        "sp.key",
			IDPMetadataXML:   "<EntityDescriptor/>",
			SPEntityID:       "https://sp.example.test/entity",
			ACSURL:           "https://sp.example.test/acs",
		},
	}

	registry, err := NewProviderRegistry([]Provider{provider})
	if err != nil {
		t.Fatalf("NewProviderRegistry() error = %v; an invalid SAML keypair must not stop startup", err)
	}
	disabled, err := registry.Get(ProviderSAML, provider.Name)
	if err != nil {
		t.Fatal(err)
	}
	if disabled.Enabled || !disabled.ConfiguredEnabled {
		t.Fatalf("mismatched keypair provider state = enabled:%t configured:%t; want false/true", disabled.Enabled, disabled.ConfiguredEnabled)
	}
	if !strings.Contains(disabled.DisabledReason, "certificate and private key are invalid") {
		t.Fatalf("mismatched keypair disabled reason = %q", disabled.DisabledReason)
	}
}
