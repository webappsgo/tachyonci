package cache

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestMemoryCacheDoesNotCreateExternalClient(t *testing.T) {
	client, err := New(config.CacheConfig{Type: "memory"})
	if err != nil || client.Enabled() {
		t.Fatalf("New(memory) = (%v, %v), want a local-only client", client, err)
	}
	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("Ping(memory) = %v, want success", err)
	}
}

func TestSetNXMemoryCacheHonorsExpiration(t *testing.T) {
	client, err := New(config.CacheConfig{Type: "memory", Prefix: "test:"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if stored, err := client.SetNX(ctx, "oidc:bcl:corp:jti", "first", time.Millisecond*20); err != nil || !stored {
		t.Fatalf("first SetNX() = %t, %v; want stored", stored, err)
	}
	if stored, err := client.SetNX(ctx, "oidc:bcl:corp:jti", "second", time.Minute); err != nil || stored {
		t.Fatalf("duplicate SetNX() = %t, %v; want duplicate", stored, err)
	}
	time.Sleep(30 * time.Millisecond)
	if stored, err := client.SetNX(ctx, "oidc:bcl:corp:jti", "third", time.Minute); err != nil || !stored {
		t.Fatalf("SetNX() after expiration = %t, %v; want stored", stored, err)
	}
}

func TestNormalizePrefixExpandsProjectName(t *testing.T) {
	if got := normalizePrefix("{project_name}:rate:"); got != "tachyonci:rate:" {
		t.Fatalf("normalizePrefix() = %q, want tachyonci:rate:", got)
	}
}

func TestParseCacheURLSchemesAndCredentials(t *testing.T) {
	for _, test := range []struct {
		name       string
		url        string
		wantAddr   string
		wantDB     int
		wantTLS    bool
		wantUser   string
		wantSecret string
	}{
		{name: "valkey", url: "valkey://:cache-secret@cache.example.test:6380/3", wantAddr: "cache.example.test:6380", wantDB: 3, wantSecret: "cache-secret"},
		{name: "valkey TLS", url: "valkeys://cache-user:cache-secret@cache.example.test:6379/0", wantAddr: "cache.example.test:6379", wantTLS: true, wantUser: "cache-user", wantSecret: "cache-secret"},
		{name: "redis", url: "redis://cache.example.test:6379/2", wantAddr: "cache.example.test:6379", wantDB: 2},
		{name: "redis TLS", url: "rediss://cache.example.test:6379/0", wantAddr: "cache.example.test:6379", wantTLS: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			options, tlsFromQuery, err := parseCacheURL(test.url)
			if err != nil {
				t.Fatalf("parseCacheURL() error = %v", err)
			}
			if tlsFromQuery || options.Addr != test.wantAddr || options.DB != test.wantDB || (options.TLSConfig != nil) != test.wantTLS || options.Username != test.wantUser || options.Password != test.wantSecret {
				t.Fatalf("parsed options = %+v, tlsFromQuery=%t", options, tlsFromQuery)
			}
		})
	}
}

func TestParseCacheUnixSocketURL(t *testing.T) {
	options, tlsFromQuery, err := parseCacheURL("unix://:socket-secret@/run/valkey/valkey.sock?db=4")
	if err != nil {
		t.Fatalf("parseCacheURL() error = %v", err)
	}
	if tlsFromQuery || options.Network != "unix" || options.Addr != "/run/valkey/valkey.sock" || options.DB != 4 || options.Password != "socket-secret" {
		t.Fatalf("parsed socket options = %+v, tlsFromQuery=%t", options, tlsFromQuery)
	}
}

func TestCacheURLSelectsBackendAndTLS(t *testing.T) {
	client, err := New(config.CacheConfig{Type: "memory", URL: "valkey://127.0.0.1:6379/0"})
	if err != nil || !client.Enabled() {
		t.Fatalf("New() ignored the external URL scheme: client=%v error=%v", client, err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	options, tlsRequested, err := parseCacheURL("redis://cache.example.test:6379/0?tls=true")
	if err != nil || !tlsRequested || options.TLSConfig == nil {
		t.Fatalf("parseCacheURL(tls=true) = %+v, %t, %v", options, tlsRequested, err)
	}
	options, tlsRequested, err = parseCacheURL("redis://cache.example.test:6379/0?tls=yes")
	if err != nil || !tlsRequested || options.TLSConfig == nil {
		t.Fatalf("parseCacheURL(tls=yes) = %+v, %t, %v", options, tlsRequested, err)
	}
	if _, _, err := parseCacheURL("rediss://cache.example.test:6379/0?tls=false"); err == nil {
		t.Fatal("parseCacheURL accepted a TLS URL with tls=false")
	}
	if _, err := New(config.CacheConfig{Type: "memory", URL: "file:///tmp/cache"}); err == nil {
		t.Fatal("New() accepted an unsupported cache URL scheme")
	}
}

func TestNewExternalCacheDoesNotRequireStartupConnection(t *testing.T) {
	client, err := New(config.CacheConfig{Type: "valkey", URL: "valkey://127.0.0.1:1/0", Timeout: time.Second})
	if err != nil {
		t.Fatalf("New() required a live cache at startup: %v", err)
	}
	if !client.Enabled() {
		t.Fatal("external cache client was not configured")
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestCacheTLSPathRejectsTraversal(t *testing.T) {
	for _, name := range []string{"../server.key", "/etc/passwd", "ssl/../server.key"} {
		if _, err := cacheTLSPath(name); err == nil {
			t.Errorf("cacheTLSPath(%q) accepted a path outside the SSL directory", name)
		}
	}
}

func TestCacheConfigurationErrorsAndClusterConstruction(t *testing.T) {
	for _, settings := range []config.CacheConfig{
		{Type: "unknown"},
		{Type: "redis"},
		{Type: "redis", URL: "redis://127.0.0.1:6379/1", Cluster: true},
		{Type: "redis", TLSCert: "client.pem"},
	} {
		if client, err := New(settings); err == nil {
			if client != nil {
				_ = client.Close()
			}
			t.Errorf("New(%+v) succeeded for invalid settings", settings)
		}
	}
	client, err := New(config.CacheConfig{Type: "valkey", Host: "127.0.0.1", Cluster: true, ClusterNodes: []string{"127.0.0.1:6379"}})
	if err != nil {
		t.Fatalf("New(cluster) error = %v", err)
	}
	if !client.Enabled() {
		t.Fatal("New(cluster) returned a disabled client")
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close(cluster) error = %v", err)
	}
}

func TestCacheBackendAndTLSConfigurationErrors(t *testing.T) {
	for _, test := range []struct {
		url      string
		fallback string
		want     string
		wantErr  bool
	}{
		{url: "redis://localhost:6379", want: "redis"},
		{url: "rediss://localhost:6379", want: "redis"},
		{url: "valkey://localhost:6379", want: "valkey"},
		{url: "valkeys://localhost:6379", want: "valkey"},
		{url: "unix:///run/valkey.sock", fallback: "memory", want: "valkey"},
		{url: "unix:///run/valkey.sock", fallback: "redis", want: "redis"},
		{url: "file:///run/cache", wantErr: true},
		{url: "://invalid", wantErr: true},
	} {
		got, err := backendFromURL(test.url, test.fallback)
		if (err != nil) != test.wantErr || (!test.wantErr && got != test.want) {
			t.Errorf("backendFromURL(%q, %q) = (%q, %v), want %q error=%t", test.url, test.fallback, got, err, test.want, test.wantErr)
		}
	}
	if _, err := cacheTLSConfig(config.CacheConfig{TLSCA: "missing.pem"}); err == nil {
		t.Fatal("cacheTLSConfig accepted an unreadable CA file")
	}
	if _, err := cacheTLSConfig(config.CacheConfig{TLSCert: "client.pem", TLSKey: "client.key"}); err == nil {
		t.Fatal("cacheTLSConfig accepted a missing client key pair")
	}
	if _, err := cacheTLSConfig(config.CacheConfig{TLSCert: "client.pem"}); err == nil {
		t.Fatal("cacheTLSConfig accepted an incomplete client certificate pair")
	}
	if _, err := cacheTLSConfig(config.CacheConfig{TLSCA: "invalid.pem"}); err == nil {
		t.Fatal("cacheTLSConfig accepted a CA file without certificates")
	}
	tlsConfig, err := cacheTLSConfig(config.CacheConfig{TLS: true, TLSSkipVerify: true})
	if err != nil || tlsConfig == nil || tlsConfig.MinVersion != tls.VersionTLS12 || !tlsConfig.InsecureSkipVerify {
		t.Fatalf("cacheTLSConfig(skip verify) = (%+v, %v)", tlsConfig, err)
	}
}

func TestCacheTLSConfigurationLoadsConfiguredCertificates(t *testing.T) {
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certificateDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true, IsCA: true,
	}, &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true, IsCA: true,
	}, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	for name, content := range map[string][]byte{"ca.pem": certificatePEM, "client.pem": certificatePEM, "client.key": keyPEM} {
		if err := os.WriteFile(filepath.Join(sslDir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tlsConfig, err := cacheTLSConfig(config.CacheConfig{TLS: true, TLSCA: "ca.pem", TLSCert: "client.pem", TLSKey: "client.key"})
	if err != nil {
		t.Fatalf("cacheTLSConfig(valid files) error = %v", err)
	}
	if tlsConfig.RootCAs == nil || len(tlsConfig.Certificates) != 1 || tlsConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("cache TLS config = %+v, want roots, one client certificate and TLS 1.2 minimum", tlsConfig)
	}
}

func TestMemoryCacheProbeAndCounterGuards(t *testing.T) {
	client, err := New(config.CacheConfig{Type: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Probe(context.Background()); err != nil {
		t.Fatalf("Probe(memory) error = %v", err)
	}
	if _, _, _, err := client.AllowCounter(context.Background(), "key", time.Now(), time.Minute, 1); err == nil {
		t.Fatal("AllowCounter(memory) succeeded")
	}
	if _, err := client.ReadCounter(context.Background(), "key", time.Now(), time.Minute); err == nil {
		t.Fatal("ReadCounter(memory) succeeded")
	}
	if err := client.MergeCounters(context.Background(), nil, time.Now()); err == nil {
		t.Fatal("MergeCounters(memory) succeeded")
	}
}

func TestRedisCounterIntegerDecoding(t *testing.T) {
	for _, test := range []struct {
		value any
		want  int64
		bad   bool
	}{
		{value: int64(7), want: 7},
		{value: int(8), want: 8},
		{value: "9", want: 9},
		{value: []byte("10"), want: 10},
		{value: true, bad: true},
		{value: "invalid", bad: true},
	} {
		got, err := redisInt64(test.value)
		if (err != nil) != test.bad || (!test.bad && got != test.want) {
			t.Errorf("redisInt64(%#v) = (%d, %v), want %d error=%t", test.value, got, err, test.want, test.bad)
		}
		gotInt, intErr := redisInt(test.value)
		if (intErr != nil) != test.bad || (!test.bad && gotInt != int(test.want)) {
			t.Errorf("redisInt(%#v) = (%d, %v), want %d error=%t", test.value, gotInt, intErr, test.want, test.bad)
		}
	}
}

func TestRedisCounterIntegration(t *testing.T) {
	endpoint := os.Getenv("TACHYONCI_CACHE_TEST_URL")
	if endpoint == "" {
		t.Skip("TACHYONCI_CACHE_TEST_URL is not set")
	}
	client, err := New(config.CacheConfig{Type: "valkey", URL: endpoint, Prefix: "tachyonci-test:"})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := client.Ping(ctx); err != nil {
		t.Fatalf("Ping() error = %v", err)
	}
	if err := client.Probe(ctx); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	key := "unit-counter-" + strconv.FormatInt(now.UnixNano(), 10)
	for attempt := 1; attempt <= 3; attempt++ {
		allowed, _, counter, err := client.AllowCounter(ctx, key, now, time.Minute, 2)
		if err != nil {
			t.Fatalf("AllowCounter(%d) error = %v", attempt, err)
		}
		if allowed != (attempt <= 2) || counter.Count != attempt {
			t.Fatalf("AllowCounter(%d) = allowed %t, counter %+v", attempt, allowed, counter)
		}
	}
	now = now.Add(time.Minute)
	allowed, _, counter, err := client.AllowCounter(ctx, key, now, time.Minute, 2)
	if err != nil || allowed || counter.Count != 1 || counter.Previous != 3 {
		t.Fatalf("AllowCounter() at the weighted rollover = %t, %+v, %v", allowed, counter, err)
	}
	now = now.Add(time.Minute)
	allowed, _, counter, err = client.AllowCounter(ctx, key, now, time.Minute, 2)
	if err != nil || !allowed || counter.Count != 1 || counter.Previous != 1 {
		t.Fatalf("AllowCounter() after the two-window horizon = %t, %+v, %v", allowed, counter, err)
	}

	recoveryKey := key + "-recovery"
	seedStart := time.Now().UTC().Truncate(time.Second)
	seeds := []CounterSeed{{Key: recoveryKey, Count: 7, WindowStart: seedStart, Window: time.Minute}}
	if err := client.MergeCounters(ctx, seeds, seedStart); err != nil {
		t.Fatalf("MergeCounters() error = %v", err)
	}
	if err := client.MergeCounters(ctx, []CounterSeed{{Key: recoveryKey, Count: 2, WindowStart: seedStart, Window: time.Minute}}, seedStart); err != nil {
		t.Fatalf("MergeCounters() with an older counter error = %v", err)
	}
	recovered, err := client.ReadCounter(ctx, recoveryKey, seedStart, time.Minute)
	if err != nil || recovered.Count != 7 {
		t.Fatalf("ReadCounter() after recovery merge = %+v, %v; want count 7", recovered, err)
	}
}
