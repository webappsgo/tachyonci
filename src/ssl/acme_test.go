package ssl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
)

func TestNewManagerValidatesSettingsWithoutNetwork(t *testing.T) {
	responders := NewChallengeResponders()
	valid := ACMEConfig{
		ConfigDir:         t.TempDir(),
		Email:             "admin@example.test",
		Domains:           []string{" example.test "},
		HTTP01Provider:    responders.HTTP01Provider(),
		TLSALPN01Provider: responders.TLSALPN01Provider(),
	}
	manager, err := NewManager(valid)
	if err != nil || manager == nil {
		t.Fatalf("NewManager(valid) = %v, %v", manager, err)
	}
	if manager.config.Challenge != ChallengeHTTP01 || manager.config.Domains[0] != "example.test" {
		t.Fatalf("normalized ACME config = %+v", manager.config)
	}

	cases := []struct {
		name string
		edit func(*ACMEConfig)
	}{
		{"missing directory", func(cfg *ACMEConfig) { cfg.ConfigDir = " " }},
		{"missing email", func(cfg *ACMEConfig) { cfg.Email = " " }},
		{"missing domain", func(cfg *ACMEConfig) { cfg.Domains = nil }},
		{"invalid domain", func(cfg *ACMEConfig) { cfg.Domains = []string{"bad/path"} }},
		{"missing HTTP provider", func(cfg *ACMEConfig) { cfg.HTTP01Provider = nil }},
		{"missing TLS provider", func(cfg *ACMEConfig) { cfg.Challenge = ChallengeTLSALPN01; cfg.TLSALPN01Provider = nil }},
		{"missing DNS provider", func(cfg *ACMEConfig) { cfg.Challenge = ChallengeDNS01 }},
		{"unsupported challenge", func(cfg *ACMEConfig) { cfg.Challenge = "unsupported" }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			cfg := valid
			cfg.Domains = append([]string(nil), valid.Domains...)
			test.edit(&cfg)
			if _, err := NewManager(cfg); err == nil {
				t.Fatal("NewManager accepted invalid settings")
			}
		})
	}
	if providers := DNSProviders(); len(providers) == 0 {
		t.Fatal("DNSProviders returned no compiled providers")
	}
}

func TestValidACMEDomain(t *testing.T) {
	cases := []struct {
		domain string
		valid  bool
	}{
		{"example.test", true}, {"*.example.test", true}, {"192.0.2.1", true},
		{"", false}, {"*.192.0.2.1", false}, {"example..test", false},
		{"-bad.example", false}, {"bad-.example", false}, {"example.test/path", false},
		{"example.test:443", false}, {strings.Repeat("a", 64) + ".test", false},
	}
	for _, test := range cases {
		t.Run(test.domain, func(t *testing.T) {
			if got := validACMEDomain(test.domain); got != test.valid {
				t.Fatalf("validACMEDomain(%q) = %v, want %v", test.domain, got, test.valid)
			}
		})
	}
}

func TestChallengeRespondersServeAndCleanChallenges(t *testing.T) {
	responders := NewChallengeResponders()
	provider := responders.HTTP01Provider()
	if err := provider.Present(context.Background(), "example.test", "token", "token.authorization"); err != nil {
		t.Fatal(err)
	}
	handler := responders.HTTPHandler()
	request := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/token", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "token.authorization" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("HTTP challenge response = %d, %q, %v", response.Code, response.Body.String(), response.Header())
	}
	for _, path := range []string{"/.well-known/acme-challenge/", "/.well-known/acme-challenge/token/extra"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound {
			t.Errorf("challenge path %q returned %d", path, response.Code)
		}
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/.well-known/acme-challenge/token", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("non-GET challenge returned %d", response.Code)
	}
	if err := provider.CleanUp(context.Background(), "example.test", "token", "token.authorization"); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("cleaned HTTP challenge returned %d", response.Code)
	}

	tlsProvider := responders.TLSALPN01Provider()
	if err := tlsProvider.Present(context.Background(), "EXAMPLE.TEST.", "", "token.thumbprint"); err != nil {
		t.Fatal(err)
	}
	if certificate, handled, err := responders.TLSCertificate(nil); err != nil || handled || certificate != nil {
		t.Fatalf("nil ClientHello = %v, %v, %v", certificate, handled, err)
	}
	if certificate, handled, err := responders.TLSCertificate(&tls.ClientHelloInfo{ServerName: "example.test"}); err != nil || handled || certificate != nil {
		t.Fatalf("ordinary TLS handshake = %v, %v, %v", certificate, handled, err)
	}
	if certificate, handled, err := responders.TLSCertificate(&tls.ClientHelloInfo{ServerName: "example.test", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol}}); err != nil || !handled || certificate == nil {
		t.Fatalf("ACME TLS handshake = %v, %v, %v", certificate, handled, err)
	}
	if err := tlsProvider.CleanUp(context.Background(), "EXAMPLE.TEST.", "", ""); err != nil {
		t.Fatal(err)
	}
	if certificate, handled, err := responders.TLSCertificate(&tls.ClientHelloInfo{ServerName: "example.test", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol}}); err != nil || !handled || certificate != nil {
		t.Fatalf("cleaned ACME TLS handshake = %v, %v, %v", certificate, handled, err)
	}
}

func TestACMEAccountAndAtomicCertificateFiles(t *testing.T) {
	dir := t.TempDir()
	accountPath := filepath.Join(dir, "account.key")
	account, err := loadOrCreateAccount(accountPath, "admin@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if account.GetEmail() != "admin@example.test" || account.GetPrivateKey() == nil || account.GetRegistration() != nil {
		t.Fatalf("new ACME account = %+v", account)
	}
	info, err := os.Stat(accountPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("account key mode = %v, %v", info, err)
	}
	loaded, err := loadOrCreateAccount(accountPath, "next@example.test")
	if err != nil || loaded.GetEmail() != "next@example.test" || loaded.GetPrivateKey() == nil {
		t.Fatalf("loaded ACME account = %+v, %v", loaded, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.key"), []byte("invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateAccount(filepath.Join(dir, "bad.key"), "admin@example.test"); err == nil {
		t.Fatal("invalid existing account key was accepted")
	}

	certPEM, keyPEM := testACMECertificate(t)
	managed := filepath.Join(dir, "managed")
	if err := writeCertificatePair(managed, certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	for filename, mode := range map[string]os.FileMode{"fullchain.pem": 0o644, "privkey.pem": 0o600} {
		info, err := os.Stat(filepath.Join(managed, filename))
		if err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s mode = %v, %v; want %04o", filename, info, err, mode)
		}
	}
	if err := writeCertificatePair(filepath.Join(dir, "empty"), nil, keyPEM); err == nil {
		t.Fatal("empty certificate pair was accepted")
	}
	_, otherKeyPEM := testACMECertificate(t)
	if err := writeCertificatePair(filepath.Join(dir, "mismatch"), certPEM, otherKeyPEM); err == nil {
		t.Fatal("mismatched certificate pair was accepted")
	}
	parentFile := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(parentFile, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(filepath.Join(parentFile, "child"), []byte("data"), 0o600); err == nil {
		t.Fatal("atomic write under a regular file succeeded")
	}
	existingDirectory := filepath.Join(dir, "existing-directory")
	if err := os.Mkdir(existingDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(existingDirectory, []byte("data"), 0o600); err == nil {
		t.Fatal("atomic write replaced an existing directory")
	}
}

func TestManagerKeepsCurrentLocalAndManagedCertificates(t *testing.T) {
	for _, source := range []struct {
		name string
		path string
	}{
		{"local", filepath.Join("ssl", "local")},
		{"managed", filepath.Join("ssl", "letsencrypt")},
	} {
		t.Run(source.name, func(t *testing.T) {
			configDir := t.TempDir()
			domain := "keep-current.invalid"
			certDir := filepath.Join(configDir, source.path, domain)
			certPEM, keyPEM := testACMECertificateFor(t, domain, time.Now().Add(60*24*time.Hour))
			if err := os.MkdirAll(certDir, 0o700); err != nil {
				t.Fatal(err)
			}
			certName, keyName := "cert.pem", "key.pem"
			if source.name == "managed" {
				certName, keyName = "fullchain.pem", "privkey.pem"
			}
			if err := os.WriteFile(filepath.Join(certDir, certName), certPEM, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(certDir, keyName), keyPEM, 0o600); err != nil {
				t.Fatal(err)
			}
			manager, err := NewManager(ACMEConfig{
				ConfigDir: configDir, Email: "admin@example.test", Domains: []string{domain},
				HTTP01Provider: NewChallengeResponders().HTTP01Provider(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if renewed, err := manager.RenewIfDue(context.Background()); err != nil || renewed {
				t.Fatalf("RenewIfDue() = %v, %v", renewed, err)
			}
			active, err := manager.EnsureCertificate(context.Background())
			if err != nil || active.Pair.Leaf == nil {
				t.Fatalf("EnsureCertificate() = %+v, %v", active, err)
			}
			if source.name == "managed" && active.Source != SourceLetsEncrypt {
				t.Fatalf("managed certificate source = %q", active.Source)
			}
		})
	}
}

func testACMECertificate(t *testing.T) ([]byte, []byte) {
	return testACMECertificateFor(t, "example.test", time.Now().Add(24*time.Hour))
}

func testACMECertificateFor(t *testing.T, domain string, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestACMEDNSCredentialValidationRestoresEnvironmentAndRedacts(t *testing.T) {
	const key = "TACHYONCI_ACME_TEST_CREDENTIAL"
	t.Setenv(key, "original")
	if err := ValidateDNSProvider("not-a-real-provider", map[string]string{key: "secret-value"}); err == nil || strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("invalid provider error is missing or leaked its credential: %v", err)
	}
	if got := os.Getenv(key); got != "original" {
		t.Fatalf("DNS provider environment = %q, want original", got)
	}
	if err := ValidateDNSProvider("cloudflare", map[string]string{"invalid-name": "value"}); err == nil {
		t.Fatal("invalid credential environment variable name was accepted")
	}
	if err := ValidateDNSProvider("cloudflare", map[string]string{"TACHYONCI_ACME_TEST_CREDENTIAL": "bad\x00value"}); err == nil {
		t.Fatal("credential with NUL byte was accepted")
	}
	if err := ValidateDNSProvider("", nil); err == nil {
		t.Fatal("empty provider name was accepted")
	}
}

func TestRedactACMEErrorMasksCredentialValues(t *testing.T) {
	err := redactError(context.DeadlineExceeded, nil)
	if !strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
		t.Fatalf("redacted error = %v", err)
	}
	err = redactError(errors.New("failed with secret-value"), map[string]string{"TOKEN": "secret-value"})
	if strings.Contains(err.Error(), "secret-value") || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("credential was not redacted: %v", err)
	}
}
