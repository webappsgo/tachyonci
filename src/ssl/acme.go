package ssl

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/providers/dns"
	"github.com/go-acme/lego/v5/registration"
)

const (
	ChallengeHTTP01    = "http-01"
	ChallengeTLSALPN01 = "tls-alpn-01"
	ChallengeDNS01     = "dns-01"
)

var (
	dnsEnvironmentMu sync.Mutex
	dnsVariableName  = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
)

// ACMEConfig contains already-decrypted credentials. Callers must never log,
// persist, or return this value. Account and certificate files are stored by
// Manager under its private data directory.
type ACMEConfig struct {
	ConfigDir         string
	Email             string
	Domains           []string
	Challenge         string
	DNSProvider       string
	Credentials       map[string]string
	HTTP01Provider    challenge.Provider
	TLSALPN01Provider challenge.Provider
}

// Manager issues and renews app-managed certificates with lego.
type Manager struct {
	config ACMEConfig
}

// DNSProviders returns the provider identifiers compiled into lego.
func DNSProviders() []string {
	return dns.GetProviderCodes()
}

// ValidateDNSProvider constructs a DNS provider without changing DNS records.
func ValidateDNSProvider(name string, credentials map[string]string) error {
	_, err := newDNSProvider(name, credentials)
	return err
}

// NewManager validates required settings and, for DNS-01, the provider
// credentials without contacting the DNS provider or ACME server.
func NewManager(cfg ACMEConfig) (*Manager, error) {
	cfg.ConfigDir = strings.TrimSpace(cfg.ConfigDir)
	cfg.Email = strings.TrimSpace(cfg.Email)
	cfg.DNSProvider = strings.ToLower(strings.TrimSpace(cfg.DNSProvider))
	cfg.Challenge = strings.ToLower(strings.TrimSpace(cfg.Challenge))
	if cfg.ConfigDir == "" {
		return nil, errors.New("ACME configuration directory is required")
	}
	if cfg.Email == "" {
		return nil, errors.New("ACME account email is required")
	}
	if len(cfg.Domains) == 0 {
		return nil, errors.New("at least one ACME domain is required")
	}
	for i, domain := range cfg.Domains {
		cfg.Domains[i] = strings.TrimSpace(domain)
		if !validACMEDomain(cfg.Domains[i]) {
			return nil, errors.New("ACME domains must be non-empty host names")
		}
	}
	if cfg.Challenge == "" {
		cfg.Challenge = ChallengeHTTP01
	}
	switch cfg.Challenge {
	case ChallengeHTTP01:
		if cfg.HTTP01Provider == nil {
			return nil, errors.New("HTTP-01 requires the shared server HTTP challenge responder")
		}
	case ChallengeTLSALPN01:
		if cfg.TLSALPN01Provider == nil {
			return nil, errors.New("TLS-ALPN-01 requires the shared server TLS challenge responder")
		}
	case ChallengeDNS01:
		if cfg.DNSProvider == "" {
			return nil, errors.New("DNS provider is required for DNS-01")
		}
		if err := ValidateDNSProvider(cfg.DNSProvider, cfg.Credentials); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported ACME challenge type %q", cfg.Challenge)
	}
	return &Manager{config: cfg}, nil
}

// Issue obtains a certificate using the configured challenge and atomically
// replaces the managed certificate files after validating the returned pair.
func (m *Manager) Issue(ctx context.Context) (Certificate, error) {
	client, err := m.client(ctx)
	if err != nil {
		return Certificate{}, err
	}
	request := certificate.ObtainRequest{Domains: append([]string(nil), m.config.Domains...), KeyType: certcrypto.EC256, Bundle: true}
	result, err := client.Certificate.Obtain(ctx, request)
	if err != nil {
		return Certificate{}, redactError(err, m.config.Credentials)
	}
	dir := filepath.Join(m.config.ConfigDir, "ssl", "letsencrypt", m.config.Domains[0])
	if err := writeCertificatePair(dir, result.Certificate, result.PrivateKey); err != nil {
		return Certificate{}, err
	}
	return LoadConfigured(filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"), m.config.Domains[0], time.Now())
}

// RenewIfDue renews an app-managed certificate when it has 30 or fewer days
// remaining. System and local certificates are never renewed by this manager.
func (m *Manager) RenewIfDue(ctx context.Context) (bool, error) {
	current, _, err := Resolve(m.config.ConfigDir, m.config.Domains[0], time.Now())
	if err != nil {
		_, err := m.Issue(ctx)
		return err == nil, err
	}
	if current.Source != SourceLetsEncrypt {
		return false, nil
	}
	if time.Until(current.Pair.Leaf.NotAfter) > 30*24*time.Hour {
		return false, nil
	}
	_, err = m.Issue(ctx)
	return err == nil, err
}

// CurrentCertificate returns the certificate currently selected for the
// manager's first configured domain without changing its renewal state.
func (m *Manager) CurrentCertificate() (Certificate, error) {
	if m == nil || len(m.config.Domains) == 0 {
		return Certificate{}, errors.New("ACME domain is unavailable")
	}
	certificate, _, err := Resolve(m.config.ConfigDir, m.config.Domains[0], time.Now())
	return certificate, err
}

// EnsureCertificate returns the active certificate, issuing an app-managed
// certificate when none is available and renewing it inside its renewal window.
func (m *Manager) EnsureCertificate(ctx context.Context) (Certificate, error) {
	if _, err := m.RenewIfDue(ctx); err != nil {
		return Certificate{}, err
	}
	certificate, _, err := Resolve(m.config.ConfigDir, m.config.Domains[0], time.Now())
	if err == nil {
		return certificate, nil
	}
	return LoadConfigured(
		filepath.Join(m.config.ConfigDir, "ssl", "letsencrypt", m.config.Domains[0], "fullchain.pem"),
		filepath.Join(m.config.ConfigDir, "ssl", "letsencrypt", m.config.Domains[0], "privkey.pem"),
		m.config.Domains[0], time.Now(),
	)
}

func validACMEDomain(domain string) bool {
	domain = strings.TrimSpace(domain)
	if domain == "" || strings.ContainsAny(domain, "/\\\x00: ") {
		return false
	}
	name := strings.TrimPrefix(domain, "*.")
	if name == "" || strings.Contains(name, "*") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	if net.ParseIP(name) != nil {
		return !strings.HasPrefix(domain, "*.")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return len(name) <= 253
}

func (m *Manager) client(ctx context.Context) (*lego.Client, error) {
	account, err := loadOrCreateAccount(filepath.Join(m.config.ConfigDir, "ssl", "letsencrypt", "account.key"), m.config.Email)
	if err != nil {
		return nil, err
	}
	clientConfig := lego.NewConfig(account)
	client, err := lego.NewClient(clientConfig)
	if err != nil {
		return nil, fmt.Errorf("create ACME client: %w", err)
	}
	switch m.config.Challenge {
	case ChallengeDNS01:
		provider, err := newDNSProvider(m.config.DNSProvider, m.config.Credentials)
		if err != nil {
			return nil, err
		}
		if err := client.Challenge.SetDNS01Provider(provider); err != nil {
			return nil, fmt.Errorf("configure DNS-01 provider: %w", err)
		}
	case ChallengeHTTP01:
		if err := client.Challenge.SetHTTP01Provider(m.config.HTTP01Provider); err != nil {
			return nil, fmt.Errorf("configure HTTP-01 provider: %w", err)
		}
	case ChallengeTLSALPN01:
		if err := client.Challenge.SetTLSALPN01Provider(m.config.TLSALPN01Provider); err != nil {
			return nil, fmt.Errorf("configure TLS-ALPN-01 provider: %w", err)
		}
	}
	registrationInfo, err := client.Registration.ResolveAccountByKey(ctx)
	if err != nil || registrationInfo == nil {
		registrationInfo, err = client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("register ACME account: %w", redactError(err, m.config.Credentials))
		}
	}
	account.Registration = registrationInfo
	return client, nil
}

func newDNSProvider(name string, credentials map[string]string) (challenge.Provider, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("DNS provider name is required")
	}
	for key := range credentials {
		if !dnsVariableName.MatchString(key) {
			return nil, fmt.Errorf("invalid DNS provider environment variable name %q", key)
		}
		if strings.ContainsRune(credentials[key], '\x00') {
			return nil, fmt.Errorf("DNS provider variable %s contains an invalid value", key)
		}
	}
	dnsEnvironmentMu.Lock()
	defer dnsEnvironmentMu.Unlock()
	type previousValue struct {
		value string
		found bool
	}
	previous := make(map[string]previousValue, len(credentials))
	for key := range credentials {
		value, found := os.LookupEnv(key)
		previous[key] = previousValue{value: value, found: found}
	}
	defer func() {
		for key, prior := range previous {
			if prior.found {
				_ = os.Setenv(key, prior.value)
			} else {
				_ = os.Unsetenv(key)
			}
		}
	}()
	for key, value := range credentials {
		if err := os.Setenv(key, value); err != nil {
			return nil, fmt.Errorf("set DNS provider variable %s: %w", key, err)
		}
	}
	provider, err := dns.NewDNSChallengeProviderByName(strings.ToLower(strings.TrimSpace(name)))
	if err != nil {
		return nil, redactError(err, credentials)
	}
	return provider, nil
}

type acmeAccount struct {
	Email        string
	Registration *acme.ExtendedAccount
	key          crypto.Signer
}

func (u *acmeAccount) GetEmail() string                       { return u.Email }
func (u *acmeAccount) GetRegistration() *acme.ExtendedAccount { return u.Registration }
func (u *acmeAccount) GetPrivateKey() crypto.Signer           { return u.key }

func loadOrCreateAccount(path, email string) (*acmeAccount, error) {
	keyData, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(keyData)
		if block == nil {
			return nil, errors.New("ACME account key is invalid")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("ACME account key is invalid")
		}
		key, ok := parsed.(crypto.Signer)
		if !ok {
			return nil, errors.New("ACME account key has an unsupported type")
		}
		return &acmeAccount{Email: email, key: key}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read ACME account key: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ACME account key: %w", err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode ACME account key: %w", err)
	}
	if err := writePrivateFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})); err != nil {
		return nil, err
	}
	return &acmeAccount{Email: email, key: key}, nil
}

func writeCertificatePair(dir string, certPEM, keyPEM []byte) error {
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return errors.New("ACME returned an empty certificate or private key")
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return errors.New("ACME returned a certificate and private key that do not match")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create managed certificate directory: %w", err)
	}
	if err := writePrivateFile(filepath.Join(dir, "privkey.pem"), keyPEM); err != nil {
		return err
	}
	if err := writePublicFile(filepath.Join(dir, "fullchain.pem"), certPEM); err != nil {
		return err
	}
	return nil
}

func writePrivateFile(path string, data []byte) error {
	return writeAtomicFile(path, data, 0o600)
}

func writePublicFile(path string, data []byte) error {
	return writeAtomicFile(path, data, 0o644)
}

func writeAtomicFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create secure certificate directory: %w", err)
	}
	temp, err := os.CreateTemp(dir, ".acme-*.tmp")
	if err != nil {
		return fmt.Errorf("create certificate staging file: %w", err)
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(mode); err != nil {
		_ = temp.Close()
		return fmt.Errorf("secure certificate staging file: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write certificate staging file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync certificate staging file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close certificate staging file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("install certificate file: %w", err)
	}
	return nil
}

func redactError(err error, credentials map[string]string) error {
	message := err.Error()
	for key, value := range credentials {
		if value != "" {
			message = strings.ReplaceAll(message, value, "[redacted]")
		}
		if strings.Contains(strings.ToLower(message), strings.ToLower(value)) && value != "" {
			message = strings.ReplaceAll(message, key+"=", key+"=[redacted]")
		}
	}
	return errors.New(message)
}
