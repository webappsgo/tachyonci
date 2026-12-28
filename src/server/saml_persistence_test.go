package server

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/identity"
	"gopkg.in/yaml.v3"
)

func TestPersistOperatorManagedSAMLKeypairKeepsPEMOutOfConfiguration(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CONFIG_DIR", root)
	cert, key, err := identity.GenerateSAMLSPKeypair(10 * 365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(root, "sp.crt")
	keyPath := filepath.Join(root, "sp.key")
	if err := os.WriteFile(certPath, []byte(cert), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secrets.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	autoGenerate := false
	registry, err := identity.NewProviderRegistry([]identity.Provider{{
		Type: identity.ProviderSAML, Name: "work", DisplayName: "Work", Enabled: true,
		SAML: &identity.SAMLConfig{
			AutoGenerateCert: &autoGenerate, SPCertPath: certPath, SPKeyPath: keyPath,
			IDPMetadataXML: "<EntityDescriptor/>", SPEntityID: "https://tachyonci.example.test/saml/work",
			ACSURL: "https://tachyonci.example.test/server/auth/saml/work/acs",
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{identityProviders: registry, config: &config.Config{EncryptionKey: "test-only-encryption-key"}}
	if err := srv.persistIdentityProviders(identity.ProviderSAML); err != nil {
		t.Fatal(err)
	}
	serverConfig, err := os.ReadFile(filepath.Join(root, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretsConfig, err := os.ReadFile(filepath.Join(root, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"server.yml": serverConfig, "secrets.yml": secretsConfig} {
		if strings.Contains(string(data), key) || strings.Contains(string(data), "sp_private_key_pem") {
			t.Fatalf("%s persisted operator-managed private key material: %s", name, data)
		}
	}
	if !strings.Contains(string(serverConfig), "sp_key_path") || !strings.Contains(string(serverConfig), "sp_cert_path") {
		t.Fatalf("server.yml did not preserve the operator PEM paths: %s", serverConfig)
	}
}

func TestScheduledSAMLRotationPersistsStagedKeyEncrypted(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CONFIG_DIR", root)
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secrets.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	certificate, privateKey, err := identity.GenerateSAMLSPKeypair(12 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	autoGenerate := true
	registry, err := identity.NewProviderRegistry([]identity.Provider{{
		Type: identity.ProviderSAML, Name: "work", DisplayName: "Work SSO", Enabled: true,
		SAML: &identity.SAMLConfig{
			AutoGenerateCert: &autoGenerate, CertExpiryDays: 10,
			IDPMetadataXML: `<EntityDescriptor/>`, SPEntityID: "https://sp.example/entity", ACSURL: "https://sp.example/acs",
			SPCertificatePEM: certificate, SPPrivateKeyPEM: privateKey,
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	encryptionKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	srv := &Server{identityProviders: registry, config: &config.Config{EncryptionKey: encryptionKey}}
	if err := srv.rotateSAMLProviders(t.Context(), now); err != nil {
		t.Fatalf("rotate SAML provider: %v", err)
	}
	current, err := registry.Get(identity.ProviderSAML, "work")
	if err != nil || current.SAML.SPCertificatePEMNext == "" || current.SAML.SPPrivateKeyPEMNext == "" {
		t.Fatalf("staged provider = (%+v, %v)", current.SAML, err)
	}
	serverYAML, err := os.ReadFile(filepath.Join(root, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretsYAML, err := os.ReadFile(filepath.Join(root, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), current.SAML.SPPrivateKeyPEMNext) || strings.Contains(string(secretsYAML), current.SAML.SPPrivateKeyPEMNext) || !strings.Contains(string(secretsYAML), "enc:v1:") {
		t.Fatal("staged private key was not kept encrypted in secrets.yml")
	}
	var stored struct {
		Server struct {
			Auth struct {
				SAML struct {
					Providers []struct {
						SAML struct {
							CertificatePEMNext string `yaml:"sp_certificate_pem_next"`
						} `yaml:"saml"`
					} `yaml:"providers"`
				} `yaml:"saml"`
			} `yaml:"auth"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(serverYAML, &stored); err != nil {
		t.Fatal(err)
	}
	if len(stored.Server.Auth.SAML.Providers) != 1 || stored.Server.Auth.SAML.Providers[0].SAML.CertificatePEMNext != current.SAML.SPCertificatePEMNext {
		t.Fatal("staged public certificate was not persisted in server.yml")
	}
}
