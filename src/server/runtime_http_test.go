package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestHandlerSwitchReplacesStartupHandler(t *testing.T) {
	switcher := NewHandlerSwitch(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "maintenance")
	}))
	first := httptest.NewRecorder()
	switcher.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/", nil))
	if first.Code != http.StatusServiceUnavailable || first.Body.String() != "maintenance" {
		t.Fatalf("startup handler response = %d %q", first.Code, first.Body.String())
	}
	switcher.Replace(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ready")
	}))
	second := httptest.NewRecorder()
	switcher.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/", nil))
	if second.Code != http.StatusOK || second.Body.String() != "ready" {
		t.Fatalf("replacement handler response = %d %q", second.Code, second.Body.String())
	}
}

func TestRuntimeHTTPServersSeparatePlainHTTPAndTLSListeners(t *testing.T) {
	configDir := serverTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	certPath, keyPath := writeRuntimeTestCertificate(t, configDir)
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpsListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = httpListener.Close()
		t.Fatal(err)
	}
	maintenance := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "maintenance")
	})
	cfg := &config.Config{Server: config.ServerSettings{
		Host: "127.0.0.1", Port: httpListener.Addr().(*net.TCPAddr).Port,
		HTTPSPort: httpsListener.Addr().(*net.TCPAddr).Port, TLSEnabled: true,
		TLSCertPath: certPath, TLSKeyPath: keyPath, TLSMinVersion: "TLS1.2",
	}}
	httpServer, httpsServer, _, errCh, err := StartRuntimeHTTPServers(cfg, httpListener, httpsListener, maintenance)
	if err != nil {
		t.Fatalf("StartRuntimeHTTPServers: %v", err)
	}
	shutdown := func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
		_ = httpsServer.Shutdown(ctx)
	}
	t.Cleanup(shutdown)

	plainURL := "http://" + httpListener.Addr().String()
	var plainResponse *http.Response
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		plainResponse, err = http.Get(plainURL)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("plain HTTP request: %v", err)
	}
	plainBody, readErr := io.ReadAll(plainResponse.Body)
	_ = plainResponse.Body.Close()
	if readErr != nil || plainResponse.StatusCode != http.StatusOK || string(plainBody) != "maintenance" {
		t.Fatalf("plain HTTP response = (%d, %q, %v)", plainResponse.StatusCode, plainBody, readErr)
	}

	for _, exchange := range []struct {
		name  string
		curve tls.CurveID
	}{
		{name: "hybrid", curve: tls.X25519MLKEM768},
		{name: "classical fallback", curve: tls.X25519},
	} {
		tlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{exchange.curve},
		}}}
		secureResponse, requestErr := tlsClient.Get("https://" + httpsListener.Addr().String())
		if requestErr != nil {
			t.Fatalf("%s TLS HTTPS request: %v", exchange.name, requestErr)
		}
		secureBody, readErr := io.ReadAll(secureResponse.Body)
		_ = secureResponse.Body.Close()
		if readErr != nil || secureResponse.StatusCode != http.StatusOK || string(secureBody) != "maintenance" || secureResponse.TLS == nil {
			t.Fatalf("%s HTTPS response = (%d, %q, %v, TLS=%t)", exchange.name, secureResponse.StatusCode, secureBody, readErr, secureResponse.TLS != nil)
		}
		if secureResponse.TLS.CurveID != exchange.curve {
			t.Errorf("%s negotiated curve = %v, want %v", exchange.name, secureResponse.TLS.CurveID, exchange.curve)
		}
		tlsClient.CloseIdleConnections()
	}
	shutdown()
	if result := <-errCh; result != http.ErrServerClosed {
		t.Fatalf("first listener result = %v, want http.ErrServerClosed", result)
	}
}

func TestShutdownDrainsRequestsBeforeStoppingServices(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseRequest := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseRequest()

	srv := &Server{}
	srv.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "complete")
	})}
	cancelled := make(chan struct{})
	srv.cancelFunc = func() { close(cancelled) }
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.server.Serve(listener) }()
	response := make(chan error, 1)
	go func() {
		resp, requestErr := http.Get("http://" + listener.Addr().String())
		if requestErr != nil {
			response <- requestErr
			return
		}
		body, readErr := io.ReadAll(resp.Body)
		if closeErr := resp.Body.Close(); readErr == nil && closeErr != nil {
			readErr = closeErr
		}
		if readErr == nil && (resp.StatusCode != http.StatusOK || string(body) != "complete") {
			readErr = fmt.Errorf("response = %d %q", resp.StatusCode, body)
		}
		response <- readErr
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not enter the handler")
	}

	shutdownResult := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		shutdownResult <- srv.Shutdown(ctx)
	}()
	deadline := time.Now().Add(time.Second)
	for !srv.shuttingDown.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !srv.shuttingDown.Load() {
		t.Fatal("shutdown did not mark health unavailable")
	}
	select {
	case <-cancelled:
		t.Fatal("server services stopped before the active request drained")
	default:
	}
	select {
	case err := <-shutdownResult:
		t.Fatalf("shutdown returned before the active request drained: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	releaseRequest()
	if err := <-response; err != nil {
		t.Fatalf("in-flight request: %v", err)
	}
	if err := <-shutdownResult; err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("server did not stop services after the request drained")
	}
	if err := <-serveErr; err != http.ErrServerClosed {
		t.Fatalf("Serve returned %v, want http.ErrServerClosed", err)
	}
}

func writeRuntimeTestCertificate(t *testing.T, directory string) (string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(directory, "server.crt")
	keyPath := filepath.Join(directory, "server.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestRuntimeHTTPServerServesSwitchableHandlerAndShutsDown(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cfg := &config.Config{Server: config.ServerSettings{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}}
	maintenance := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	runtimeServer, switcher, errCh, err := StartRuntimeHTTPServer(cfg, listener, maintenance)
	if err != nil {
		t.Fatalf("StartRuntimeHTTPServer: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = runtimeServer.Shutdown(ctx)
	}()

	url := "http://" + listener.Addr().String()
	var response *http.Response
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		response, err = http.Get(url)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("request to startup listener: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("startup response status = %d", response.StatusCode)
	}
	switcher.Replace(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ready") }))
	response, err = http.Get(url)
	if err != nil {
		t.Fatalf("request to recovered listener: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK || !strings.Contains(string(body), "ready") {
		t.Fatalf("recovered response = (%d, %q, %v)", response.StatusCode, body, readErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := runtimeServer.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if err := <-errCh; err != http.ErrServerClosed {
		t.Fatalf("serve result = %v, want http.ErrServerClosed", err)
	}
}

func TestServerShutdownWaitsForContextBoundBackgroundTasks(t *testing.T) {
	serverContext, cancel := context.WithCancel(context.Background())
	backgroundFinished := make(chan struct{})
	srv := &Server{server: &http.Server{}, ctx: serverContext, cancelFunc: cancel}
	srv.startBackgroundTask(func() {
		<-serverContext.Done()
		close(backgroundFinished)
	})
	shutdownContext, shutdownCancel := context.WithTimeout(context.Background(), time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownContext); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	select {
	case <-backgroundFinished:
	default:
		t.Fatal("Shutdown() returned before the background task finished")
	}
}
