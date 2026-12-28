package ssl

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCandidatesUsesDocumentedOrder(t *testing.T) {
	candidates := Candidates("/etc/tachyonci", "api.example.test")
	want := []Candidate{
		{Cert: "/etc/letsencrypt/live/domain/fullchain.pem", Key: "/etc/letsencrypt/live/domain/privkey.pem", Source: SourceSystem},
		{Cert: "/etc/letsencrypt/live/api.example.test/fullchain.pem", Key: "/etc/letsencrypt/live/api.example.test/privkey.pem", Source: SourceSystem},
		{Cert: filepath.Join("/etc/tachyonci", "ssl", "letsencrypt", "api.example.test", "fullchain.pem"), Key: filepath.Join("/etc/tachyonci", "ssl", "letsencrypt", "api.example.test", "privkey.pem"), Source: SourceLetsEncrypt},
		{Cert: filepath.Join("/etc/tachyonci", "ssl", "local", "api.example.test", "cert.pem"), Key: filepath.Join("/etc/tachyonci", "ssl", "local", "api.example.test", "key.pem"), Source: SourceLocal},
	}
	if !reflect.DeepEqual(candidates, want) {
		t.Fatalf("Candidates() = %#v, want %#v", candidates, want)
	}
}

func TestResolveRequiresConfiguredHost(t *testing.T) {
	_, checked, err := Resolve(t.TempDir(), "", time.Now())
	if err == nil {
		t.Fatal("Resolve() accepted an empty FQDN")
	}
	if len(checked) != 0 {
		t.Fatalf("Resolve() checked %d paths for an empty FQDN", len(checked))
	}
}

func TestResolveSkipsInvalidCandidatesAndLoadsLocalCertificate(t *testing.T) {
	configDir := t.TempDir()
	domain := "coverage-test.invalid"
	managed := filepath.Join(configDir, "ssl", "letsencrypt", domain)
	if err := os.MkdirAll(managed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(managed, "fullchain.pem"), []byte("invalid certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(configDir, "ssl", "local", domain)
	certPEM, keyPEM := testACMECertificateFor(t, domain, time.Now().Add(24*time.Hour))
	if err := os.MkdirAll(local, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "cert.pem"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "key.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	resolved, checked, err := Resolve(configDir, domain, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Source != SourceLocal || resolved.Pair.Leaf == nil || resolved.Cert != filepath.Join(local, "cert.pem") || len(checked) != 8 {
		t.Fatalf("resolved certificate = %+v; checked %v", resolved, checked)
	}
}

func TestResolveReportsInvalidAndExpiredCertificates(t *testing.T) {
	configDir := t.TempDir()
	domain := "expired-test.invalid"
	local := filepath.Join(configDir, "ssl", "local", domain)
	certPEM, keyPEM := testACMECertificateFor(t, domain, time.Now().Add(-time.Hour))
	if err := os.MkdirAll(local, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "cert.pem"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "key.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	_, checked, err := Resolve(configDir, domain, time.Now())
	if err == nil || !strings.Contains(err.Error(), "certificate is expired") || len(checked) != 8 {
		t.Fatalf("Resolve() = paths %v, error %v", checked, err)
	}
}

func TestLoadConfiguredValidatesPairHostAndExpiry(t *testing.T) {
	dir := t.TempDir()
	domain := "configured-test.invalid"
	certPEM, keyPEM := testACMECertificateFor(t, domain, time.Now().Add(24*time.Hour))
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfigured(certPath, keyPath, domain, time.Now())
	if err != nil || loaded.Source != SourceLocal || loaded.Pair.Leaf == nil {
		t.Fatalf("LoadConfigured() = %+v, %v", loaded, err)
	}
	if loaded, err := LoadConfigured(certPath, keyPath, "", time.Now()); err != nil || loaded.Pair.Leaf == nil {
		t.Fatalf("LoadConfigured() without hostname = %+v, %v", loaded, err)
	}
	if _, err := LoadConfigured(certPath, keyPath, "other.invalid", time.Now()); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("hostname mismatch error = %v", err)
	}
	if _, err := LoadConfigured(certPath, keyPath, domain, time.Now().Add(48*time.Hour)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired certificate error = %v", err)
	}
	if _, err := LoadConfigured(filepath.Join(dir, "missing.pem"), keyPath, domain, time.Now()); err == nil || !strings.Contains(err.Error(), "load configured TLS certificate") {
		t.Fatalf("missing configured certificate error = %v", err)
	}
}
