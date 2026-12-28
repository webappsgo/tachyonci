package database

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

func writeTestDatabaseCA(t *testing.T) string {
	t.Helper()
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	sslDir := paths.SSLDir()
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "TachyonCI test CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(sslDir, "database-ca.pem")
	if err := os.WriteFile(filename, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return filename
}

func writeDatabaseClientPair(t *testing.T, name string) (string, string, *tls.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sslDir := paths.SSLDir()
	certPath := filepath.Join(sslDir, name+".crt")
	keyPath := filepath.Join(sslDir, name+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey}), 0o600); err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return name + ".crt", name + ".key", &certificate
}

func TestLoadDatabaseCAResolvesConfiguredSSLDirectory(t *testing.T) {
	filename := writeTestDatabaseCA(t)
	pool, err := loadDatabaseCA("database-ca.pem")
	if err != nil {
		t.Fatalf("loadDatabaseCA() error = %v", err)
	}
	if pool == nil {
		t.Fatal("loadDatabaseCA() returned no trust pool")
	}
	if _, err := loadDatabaseCA(filename); err != nil {
		t.Fatalf("loadDatabaseCA(absolute path) error = %v", err)
	}
}

func TestLoadDatabaseCARejectsInvalidPathsAndPEM(t *testing.T) {
	filename := writeTestDatabaseCA(t)
	outside := filepath.Join(filepath.Dir(paths.SSLDir()), "outside.pem")
	if err := os.WriteFile(outside, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		filepath.Join(filepath.Dir(paths.SSLDir()), "outside.pem"),
		"missing.pem",
	} {
		if _, err := loadDatabaseCA(input); err == nil {
			t.Errorf("loadDatabaseCA(%q) succeeded, want an error", input)
		}
	}
	if err := os.WriteFile(filename, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDatabaseCA("database-ca.pem"); err == nil {
		t.Fatal("loadDatabaseCA(invalid PEM) succeeded, want an error")
	}
}

func TestLoadDatabaseClientCertificateRequiresPrivateMatchingPair(t *testing.T) {
	writeTestDatabaseCA(t)
	certPath, keyPath, _ := writeDatabaseClientPair(t, "client-one")
	if certificate, err := loadDatabaseClientCertificate(certPath, keyPath); err != nil || certificate == nil {
		t.Fatalf("load valid client certificate = (%v, %v)", certificate, err)
	}
	if _, err := loadDatabaseClientCertificate(certPath, ""); err == nil {
		t.Fatal("client certificate without key succeeded")
	}
	if _, err := loadDatabaseClientCertificate("missing.crt", "missing.key"); err == nil {
		t.Fatal("missing client certificate pair succeeded")
	}
	_, mismatchedKey, _ := writeDatabaseClientPair(t, "client-two")
	if _, err := loadDatabaseClientCertificate(certPath, mismatchedKey); err == nil {
		t.Fatal("mismatched client certificate and key succeeded")
	}
	outside := filepath.Join(t.TempDir(), "outside.key")
	if err := os.WriteFile(outside, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDatabaseClientCertificate(certPath, outside); err == nil {
		t.Fatal("client key outside the SSL directory succeeded")
	}
}

func TestRemoteDatabaseConnectorsApplyClientCertificate(t *testing.T) {
	writeTestDatabaseCA(t)
	_, _, certificate := writeDatabaseClientPair(t, "client")
	tests := []struct {
		name  string
		check func() (*tls.Config, error)
	}{
		{
			name: "PostgreSQL",
			check: func() (*tls.Config, error) {
				cfg, err := configurePostgresTLS("postgres://db.example.test:5432/app", nil, "require", certificate)
				if err != nil {
					return nil, err
				}
				return cfg.TLSConfig, nil
			},
		},
		{
			name: "MySQL",
			check: func() (*tls.Config, error) {
				cfg, err := configureMySQLTLS("user:pass@tcp(db.example.test:3306)/app", nil, "require", certificate)
				if err != nil {
					return nil, err
				}
				return cfg.TLS, nil
			},
		},
		{
			name: "SQL Server",
			check: func() (*tls.Config, error) {
				cfg, err := configureMSSQLTLS("sqlserver://user:pass@db.example.test?encrypt=true", nil, "require", certificate)
				if err != nil {
					return nil, err
				}
				return cfg.TLSConfig, nil
			},
		},
	}
	for _, test := range tests {
		tlsConfig, err := test.check()
		if err != nil {
			t.Errorf("%s TLS config error: %v", test.name, err)
			continue
		}
		if tlsConfig == nil || len(tlsConfig.Certificates) != 1 || len(tlsConfig.Certificates[0].Certificate) == 0 {
			t.Errorf("%s TLS config did not include the configured client certificate", test.name)
			continue
		}
		leaf, err := x509.ParseCertificate(tlsConfig.Certificates[0].Certificate[0])
		if err != nil || leaf.Subject.CommonName != "client" {
			t.Errorf("%s TLS config carried the wrong client certificate: %v", test.name, err)
		}
	}
}

func TestDatabaseCAModeRejectsDisabledTLS(t *testing.T) {
	for _, cfg := range []config.DatabaseConfig{
		{Type: "postgres", SSLCa: "ca.pem", SSLMode: "disable"},
		{Type: "postgres", SSLCa: "ca.pem", DSN: "postgres://localhost/db?sslmode=disable"},
		{Type: "mssql", SSLCa: "ca.pem", DSN: "Server=localhost;Encrypt=disable"},
		{Type: "mysql", SSLCa: "ca.pem", DSN: "user:pass@tcp(localhost:3306)/db?tls=false"},
	} {
		if _, err := caMode(cfg); err == nil {
			t.Errorf("caMode(%+v) succeeded, want disabled-TLS error", cfg)
		}
	}
}

func TestDatabaseCAModeDefaultsToVerifiedTLS(t *testing.T) {
	mode, err := caMode(config.DatabaseConfig{Type: "postgres", SSLCa: "ca.pem"})
	if err != nil || mode != "verify-full" {
		t.Fatalf("caMode() = %q, %v; want verify-full", mode, err)
	}
	if dbCAConfigured(config.DatabaseConfig{Type: "libsql", SSLCa: "ca.pem"}) {
		t.Fatal("libSQL CA should be handled by system trust, not a per-connection CA")
	}
}

func TestPostgresConnectorAppliesCAAndVerificationMode(t *testing.T) {
	writeTestDatabaseCA(t)
	pool, err := loadDatabaseCA("database-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		mode             string
		wantSkipVerify   bool
		wantCustomVerify bool
	}{
		{mode: "", wantSkipVerify: false},
		{mode: "verify-full", wantSkipVerify: false},
		{mode: "require", wantSkipVerify: true, wantCustomVerify: true},
		{mode: "verify-ca", wantSkipVerify: true, wantCustomVerify: true},
	}
	for _, test := range tests {
		cfg, err := configurePostgresTLS("postgres://db.example.test:5432/app", pool, test.mode)
		if err != nil {
			t.Fatalf("configurePostgresTLS(%q) error = %v", test.mode, err)
		}
		if cfg.TLSConfig == nil || cfg.TLSConfig.RootCAs != pool || cfg.TLSConfig.ServerName != "db.example.test" {
			t.Errorf("mode %q TLS config = %+v; CA pool and host verification are required", test.mode, cfg.TLSConfig)
			continue
		}
		if cfg.TLSConfig.InsecureSkipVerify != test.wantSkipVerify {
			t.Errorf("mode %q InsecureSkipVerify = %t, want %t", test.mode, cfg.TLSConfig.InsecureSkipVerify, test.wantSkipVerify)
		}
		if (cfg.TLSConfig.VerifyPeerCertificate != nil) != test.wantCustomVerify {
			t.Errorf("mode %q custom chain verifier present = %t, want %t", test.mode, cfg.TLSConfig.VerifyPeerCertificate != nil, test.wantCustomVerify)
		}
	}
	if _, err := configurePostgresTLS("postgres://db.example.test/app", pool, "disable"); err == nil {
		t.Fatal("PostgreSQL connector accepted disable plus db.ssl_ca")
	}
	if db, err := (&PostgresDriver{CAPool: pool}).Connect("postgres://db.example.test:5432/app"); err != nil {
		t.Fatalf("PostgresDriver.Connect() error = %v", err)
	} else {
		_ = db.Close()
	}
}

func TestMySQLConnectorAppliesCAAndTLSModes(t *testing.T) {
	writeTestDatabaseCA(t)
	pool, err := loadDatabaseCA("database-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		mode           string
		wantSkipVerify bool
		wantFallback   bool
	}{
		{mode: "", wantSkipVerify: false},
		{mode: "verify-full", wantSkipVerify: false},
		{mode: "require", wantSkipVerify: true},
		{mode: "prefer", wantSkipVerify: true, wantFallback: true},
	} {
		cfg, err := configureMySQLTLS("user:pass@tcp(db.example.test:3306)/app", pool, test.mode)
		if err != nil {
			t.Fatalf("configureMySQLTLS(%q) error = %v", test.mode, err)
		}
		if cfg.TLS == nil || cfg.TLS.RootCAs != pool || cfg.TLS.ServerName != "db.example.test" {
			t.Errorf("mode %q TLS config = %+v; CA pool and host verification are required", test.mode, cfg.TLS)
			continue
		}
		if cfg.TLS.InsecureSkipVerify != test.wantSkipVerify {
			t.Errorf("mode %q InsecureSkipVerify = %t, want %t", test.mode, cfg.TLS.InsecureSkipVerify, test.wantSkipVerify)
		}
		if cfg.AllowFallbackToPlaintext != test.wantFallback {
			t.Errorf("mode %q AllowFallbackToPlaintext = %t, want %t", test.mode, cfg.AllowFallbackToPlaintext, test.wantFallback)
		}
	}
	if _, err := configureMySQLTLS("user:pass@tcp(db.example.test:3306)/app", pool, "disable"); err == nil {
		t.Fatal("MySQL connector accepted disable plus db.ssl_ca")
	}
	if db, err := (&MySQLDriver{CAPool: pool}).Connect("user:pass@tcp(db.example.test:3306)/app"); err != nil {
		t.Fatalf("MySQLDriver.Connect() error = %v", err)
	} else {
		_ = db.Close()
	}
}

func TestMSSQLConnectorAppliesCAAndTLSModes(t *testing.T) {
	writeTestDatabaseCA(t)
	pool, err := loadDatabaseCA("database-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		mode           string
		wantSkipVerify bool
	}{
		{mode: "", wantSkipVerify: false},
		{mode: "verify-full", wantSkipVerify: false},
		{mode: "require", wantSkipVerify: true},
	} {
		cfg, err := configureMSSQLTLS("sqlserver://user:pass@db.example.test:1433?database=app&encrypt=true", pool, test.mode)
		if err != nil {
			t.Fatalf("configureMSSQLTLS(%q) error = %v", test.mode, err)
		}
		if cfg.TLSConfig == nil || cfg.TLSConfig.RootCAs != pool || cfg.TLSConfig.ServerName != "db.example.test" {
			t.Errorf("mode %q TLS config = %+v; CA pool and host verification are required", test.mode, cfg.TLSConfig)
			continue
		}
		if cfg.TLSConfig.InsecureSkipVerify != test.wantSkipVerify {
			t.Errorf("mode %q InsecureSkipVerify = %t, want %t", test.mode, cfg.TLSConfig.InsecureSkipVerify, test.wantSkipVerify)
		}
		if cfg.Encryption != 1 {
			t.Errorf("mode %q encryption = %d, want required TLS", test.mode, cfg.Encryption)
		}
	}
	if _, err := configureMSSQLTLS("Server=db.example.test;Encrypt=disable", pool, ""); err == nil {
		t.Fatal("SQL Server connector accepted disable plus db.ssl_ca")
	}
	if db, err := (MSSQLConnector{CAPool: pool}).Connect("sqlserver://user:pass@db.example.test:1433?database=app&encrypt=true"); err != nil {
		t.Fatalf("MSSQLConnector.Connect() error = %v", err)
	} else {
		_ = db.Close()
	}
	if db, err := (MSSQLConnector{CAPool: pool}).Connect("sqlserver://%"); err == nil || db != nil {
		t.Fatalf("MSSQLConnector.Connect(invalid DSN) = (%v, %v), want an error", db, err)
	}
}
