package database

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

func loadDatabaseCA(filename string) (*x509.CertPool, error) {
	filename = strings.TrimSpace(filename)
	if filename == "" {
		return nil, nil
	}
	resolved, err := resolveDatabaseSSLFile(filename, "db.ssl_ca")
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		return nil, fmt.Errorf("read db.ssl_ca certificate file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("db.ssl_ca contains no valid PEM certificates")
	}
	return pool, nil
}

func loadDatabaseClientCertificate(certFilename, keyFilename string) (*tls.Certificate, error) {
	certFilename = strings.TrimSpace(certFilename)
	keyFilename = strings.TrimSpace(keyFilename)
	if certFilename == "" && keyFilename == "" {
		return nil, nil
	}
	if certFilename == "" || keyFilename == "" {
		return nil, fmt.Errorf("db.ssl_cert and db.ssl_key must be configured together")
	}
	certPath, err := resolveDatabaseSSLFile(certFilename, "db.ssl_cert")
	if err != nil {
		return nil, err
	}
	keyPath, err := resolveDatabaseSSLFile(keyFilename, "db.ssl_key")
	if err != nil {
		return nil, err
	}
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load database client certificate and key: %w", err)
	}
	return &certificate, nil
}

func resolveDatabaseSSLFile(filename, setting string) (string, error) {
	base, err := filepath.Abs(paths.SSLDir())
	if err != nil {
		return "", fmt.Errorf("resolve configured SSL directory: %w", err)
	}
	if !filepath.IsAbs(filename) {
		filename = filepath.Join(base, filename)
	}
	filename, err = filepath.Abs(filename)
	if err != nil {
		return "", fmt.Errorf("resolve %s path: %w", setting, err)
	}
	rel, err := filepath.Rel(base, filename)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%s must name a file inside the configured SSL directory", setting)
	}
	info, err := os.Lstat(filename)
	if err != nil {
		return "", fmt.Errorf("read %s file: %w", setting, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%s must name a regular file", setting)
	}
	baseReal, err := filepath.EvalSymlinks(base)
	if err != nil {
		return "", fmt.Errorf("resolve configured SSL directory: %w", err)
	}
	filenameReal, err := filepath.EvalSymlinks(filename)
	if err != nil {
		return "", fmt.Errorf("resolve %s file: %w", setting, err)
	}
	realRel, err := filepath.Rel(baseReal, filenameReal)
	if err != nil || realRel == ".." || strings.HasPrefix(realRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%s must resolve inside the configured SSL directory", setting)
	}
	return filename, nil
}

func databaseTLSConfig(pool *x509.CertPool, serverName string) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: serverName}
}

func dbCAConfigured(cfg config.DatabaseConfig) bool {
	return strings.TrimSpace(cfg.SSLCa) != "" && cfg.Type != "libsql" && cfg.Type != "turso"
}

func configuredSSLMode(cfg config.DatabaseConfig) string {
	if mode := strings.ToLower(strings.TrimSpace(cfg.SSLMode)); mode != "" {
		return mode
	}
	if parsed, err := url.Parse(cfg.DSN); err == nil && parsed.Scheme != "" {
		if mode := strings.ToLower(parsed.Query().Get("sslmode")); mode != "" {
			return mode
		}
		if mode := strings.ToLower(parsed.Query().Get("encrypt")); mode != "" {
			if mode == "false" || mode == "disable" {
				return "disable"
			}
			return "require"
		}
		if mode := strings.ToLower(parsed.Query().Get("ssl")); mode != "" {
			return mysqlSSLMode(mode)
		}
		if mode := strings.ToLower(parsed.Query().Get("tls")); mode != "" {
			return mysqlSSLMode(mode)
		}
		if mode := strings.ToLower(parsed.Query().Get("trustservercertificate")); mode != "" {
			if mode == "true" {
				return "require"
			}
			return "verify-full"
		}
	}
	for _, pattern := range []*regexp.Regexp{
		regexp.MustCompile(`(?i)(?:^|[\s?&;])sslmode[= ]+([^\s&;]+)`),
		regexp.MustCompile(`(?i)(?:^|[\s?&;])encrypt[= ]+([^\s&;]+)`),
		regexp.MustCompile(`(?i)(?:^|[\s?&;])(?:ssl|tls)[= ]+([^\s&;]+)`),
		regexp.MustCompile(`(?i)(?:^|[\s?&;])trustservercertificate[= ]+([^\s&;]+)`),
	} {
		if match := pattern.FindStringSubmatch(cfg.DSN); len(match) == 2 {
			value := strings.ToLower(strings.Trim(match[1], "'\"{}"))
			if value == "false" || value == "disable" || value == "disabled" {
				return "disable"
			}
			if strings.Contains(strings.ToLower(pattern.String()), "trustservercertificate") {
				if value == "true" {
					return "require"
				}
				return "verify-full"
			}
			if strings.Contains(strings.ToLower(pattern.String()), "encrypt") {
				if value == "true" || value == "mandatory" || value == "yes" || value == "1" {
					return "require"
				}
			}
			if strings.Contains(strings.ToLower(pattern.String()), "(?:ssl|tls)") {
				return mysqlSSLMode(value)
			}
			return value
		}
	}
	return ""
}

func mysqlSSLMode(value string) string {
	switch strings.ToLower(value) {
	case "false", "disabled", "disable", "0":
		return "disable"
	case "optional", "preferred", "prefer":
		return "prefer"
	case "skip-verify":
		return "skip-verify"
	case "true", "required", "require", "1":
		return "require"
	default:
		return strings.ToLower(value)
	}
}

func caMode(cfg config.DatabaseConfig) (mode string, err error) {
	mode = configuredSSLMode(cfg)
	if mode == "disable" {
		return mode, fmt.Errorf("db.ssl_ca cannot be used with db.sslmode=disable")
	}
	if mode == "" {
		mode = "verify-full"
	}
	return mode, nil
}

func verifyChainWithoutHostname(pool *x509.CertPool) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("database server did not present a certificate")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("parse database server certificate: %w", err)
		}
		intermediates := x509.NewCertPool()
		for _, raw := range rawCerts[1:] {
			cert, err := x509.ParseCertificate(raw)
			if err != nil {
				return fmt.Errorf("parse database intermediate certificate: %w", err)
			}
			intermediates.AddCert(cert)
		}
		_, err = leaf.Verify(x509.VerifyOptions{
			Roots:         pool,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		return err
	}
}

func tlsServerName(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err == nil {
		return host
	}
	return strings.Trim(address, "[]")
}
