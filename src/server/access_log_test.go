package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestSyslogSinkForwardsRFC5424OverUDP(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	if err := writeSyslogMessage(context.Background(), config.SyslogConfig{
		Enabled: true, Address: listener.LocalAddr().String(), Transport: "udp", AppName: "tachyonci", Facility: "user",
	}, "security", "failed login from 192.0.2.1\nignored"); err != nil {
		t.Fatalf("writeSyslogMessage() error = %v", err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 4096)
	n, _, err := listener.ReadFrom(buffer)
	if err != nil {
		t.Fatalf("ReadFrom() error = %v", err)
	}
	line := string(buffer[:n])
	if !strings.HasPrefix(line, "<12>1 ") || !strings.Contains(line, "tachyonci") || !strings.Contains(line, "failed login from 192.0.2.1 ignored") || strings.Contains(line, "\n") {
		t.Fatalf("syslog record = %q", line)
	}
}

func TestSyslogSinkForwardsOctetCountedRFC5424OverTCP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	if err := writeSyslogMessage(context.Background(), config.SyslogConfig{
		Enabled: true, Address: listener.Addr().String(), Transport: "tcp", AppName: "tachyonci", Facility: "user",
	}, "access", "GET /healthz 200"); err != nil {
		t.Fatalf("writeSyslogMessage() error = %v", err)
	}
	if tcpListener, ok := listener.(*net.TCPListener); ok {
		if err := tcpListener.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	connection, err := listener.Accept()
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	defer func() { _ = connection.Close() }()
	if err := connection.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 4096)
	n, err := connection.Read(buffer)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	line := string(buffer[:n])
	if !strings.Contains(line, ">1 ") || !strings.Contains(line, "GET /healthz 200") {
		t.Fatalf("syslog stream record = %q", line)
	}
	if !strings.HasPrefix(line, strconv.Itoa(len([]byte(strings.SplitN(line, " ", 2)[1])))+" ") {
		t.Fatalf("TCP syslog record did not use octet counting: %q", line)
	}
}

func TestRuntimeLogWritersWriteServerAndDebugStreams(t *testing.T) {
	dir := serverTempDir(t)
	logger := &requestLogger{
		dir:        dir,
		server:     config.LogKindConfig{Enabled: true, Format: "json", Rotate: "never", Keep: "none"},
		debug:      config.LogKindConfig{Enabled: true, Format: "text", Rotate: "never", Keep: "none"},
		configured: true,
	}
	if _, err := newRuntimeLogWriter(logger, "server").Write([]byte("server started\n")); err != nil {
		t.Fatalf("server runtime writer error = %v", err)
	}
	if _, err := newRuntimeLogWriter(logger, "debug").Write([]byte("debug detail\n")); err != nil {
		t.Fatalf("debug runtime writer error = %v", err)
	}
	serverLog, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil || !json.Valid(bytes.TrimSpace(serverLog)) || !bytes.Contains(serverLog, []byte(`"msg":"server started"`)) {
		t.Fatalf("server runtime log = %s (%v)", serverLog, err)
	}
	debugLog, err := os.ReadFile(filepath.Join(dir, "debug.log"))
	if err != nil || !bytes.Contains(debugLog, []byte("[DEBUG] debug detail")) {
		t.Fatalf("debug runtime log = %s (%v)", debugLog, err)
	}
}

func TestTrackedResponseWriterPreservesOptionalInterfaces(t *testing.T) {
	base := &optionalResponseWriter{header: make(http.Header)}
	tracked := &trackedResponseWriter{ResponseWriter: base}
	if tracked.Unwrap() != base {
		t.Fatal("tracked response writer did not unwrap to its original writer")
	}
	tracked.Flush()
	if tracked.status != http.StatusOK || !base.flushed {
		t.Fatalf("flush status=%d flushed=%t", tracked.status, base.flushed)
	}
	tracked.WriteHeader(http.StatusCreated)
	if base.status != http.StatusOK {
		t.Fatalf("second status replaced the implicit status: %d", base.status)
	}
	if n, err := tracked.Write([]byte("response")); err != nil || n != len("response") || tracked.bytes != len("response") || base.body.String() != "response" {
		t.Fatalf("tracked write = %d, %v; bytes=%d body=%q", n, err, tracked.bytes, base.body.String())
	}
	if err := tracked.Push("/asset.js", &http.PushOptions{}); err != nil || base.pushed != "/asset.js" {
		t.Fatalf("push = %v, target=%q", err, base.pushed)
	}
	connection, _, err := tracked.Hijack()
	if err != nil || tracked.status != http.StatusOK {
		t.Fatalf("hijack = %v, status=%d", err, tracked.status)
	}
	_ = connection.Close()
	_ = base.hijackPeer.Close()

	unsupported := &trackedResponseWriter{ResponseWriter: httptest.NewRecorder()}
	if _, _, err := unsupported.Hijack(); err == nil {
		t.Fatal("hijack succeeded without an underlying hijacker")
	}
	if err := unsupported.Push("/asset.js", nil); err != http.ErrNotSupported {
		t.Fatalf("push without an underlying pusher = %v", err)
	}
}

type optionalResponseWriter struct {
	header     http.Header
	body       bytes.Buffer
	status     int
	flushed    bool
	pushed     string
	hijackPeer net.Conn
}

func (w *optionalResponseWriter) Header() http.Header { return w.header }
func (w *optionalResponseWriter) WriteHeader(status int) {
	w.status = status
}
func (w *optionalResponseWriter) Write(body []byte) (int, error) { return w.body.Write(body) }
func (w *optionalResponseWriter) Flush()                         { w.flushed = true }
func (w *optionalResponseWriter) Push(target string, _ *http.PushOptions) error {
	w.pushed = target
	return nil
}
func (w *optionalResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	connection, peer := net.Pipe()
	w.hijackPeer = peer
	return connection, bufio.NewReadWriter(bufio.NewReader(connection), bufio.NewWriter(connection)), nil
}

func TestRequestLoggerConfigSnapshotsAndDebugStream(t *testing.T) {
	var absent *requestLogger
	if _, configured := absent.serverLogConfig(); configured || (absent.syslogConfig() != config.SyslogConfig{}) || absent.writeDebug("ignored") != nil {
		t.Fatal("nil logger exposed configuration or returned a debug-write error")
	}
	dir := serverTempDir(t)
	logger := &requestLogger{dir: dir}
	if _, configured := logger.serverLogConfig(); configured {
		t.Fatal("unconfigured logger claimed a server log configuration")
	}
	if err := logger.writeDebug("disabled"); err != nil {
		t.Fatalf("disabled debug write: %v", err)
	}
	logger.updateLoggingConfig(config.LoggingConfig{
		Server: config.LogKindConfig{Enabled: true, Format: "json"},
		Debug:  config.LogKindConfig{Enabled: true, Format: "json", Rotate: "never", Keep: "none"},
		Syslog: config.SyslogConfig{Enabled: true, Address: "127.0.0.1:514", Transport: "udp"},
	})
	if settings, configured := logger.serverLogConfig(); !configured || settings.Format != "json" {
		t.Fatalf("server log configuration = %+v, configured=%t", settings, configured)
	}
	if settings := logger.syslogConfig(); !settings.Enabled || settings.Address != "127.0.0.1:514" {
		t.Fatalf("syslog configuration = %+v", settings)
	}
	if err := logger.writeDebug("configured debug"); err != nil {
		t.Fatalf("configured debug write: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "debug.log"))
	if err != nil || !json.Valid(bytes.TrimSpace(data)) || !bytes.Contains(data, []byte(`"msg":"configured debug"`)) {
		t.Fatalf("JSON debug log = %q, %v", data, err)
	}
}

func TestRequestLoggerOmitsSuccessfulHealthChecksAndQueryValues(t *testing.T) {
	logger := &requestLogger{dir: serverTempDir(t)}
	health := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	if err := logger.write(health, http.StatusOK, 12, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(logger.dir, "access.log")); !os.IsNotExist(err) {
		t.Fatalf("successful health check created an access log: stat error = %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/projects?token=secret-value", nil)
	request.RemoteAddr = "192.0.2.10:1234"
	request.Header.Set("User-Agent", "test-agent\nforged-entry")
	if err := logger.write(request, http.StatusInternalServerError, 20, 5*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	access, err := os.ReadFile(filepath.Join(logger.dir, "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	line := string(access)
	if !strings.Contains(line, "GET /api/v1/projects HTTP/1.1") || !strings.Contains(line, "192.0.2.10") {
		t.Fatalf("access log omitted request fields: %s", line)
	}
	if strings.Contains(line, "secret-value") || !strings.Contains(line, "test-agent?forged-entry") || strings.Count(line, "\n") != 1 {
		t.Fatalf("access log leaked query data or accepted a forged line: %q", line)
	}
	if _, err := os.Stat(filepath.Join(logger.dir, "error.log")); err != nil {
		t.Fatalf("server failure was not added to error.log: %v", err)
	}
}

func TestRequestLoggerRetainsFailedHealthChecks(t *testing.T) {
	logger := &requestLogger{dir: serverTempDir(t)}
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	if err := logger.write(request, http.StatusServiceUnavailable, 8, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(logger.dir, "access.log")); err != nil {
		t.Fatalf("failed health check was omitted from access.log: %v", err)
	}
	if _, err := os.Stat(filepath.Join(logger.dir, "error.log")); err != nil {
		t.Fatalf("failed health check was omitted from error.log: %v", err)
	}
}

func TestRequestLoggerWritesSafeSecurityEvents(t *testing.T) {
	logger := &requestLogger{dir: serverTempDir(t)}
	if err := logger.writeSecurity("Failed login attempt\nforged-entry from 192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(logger.dir, "security.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), "\n") != 1 || !strings.Contains(string(data), "Failed login attempt?forged-entry") {
		t.Fatalf("security log line was not safely encoded: %q", data)
	}
}

func TestRequestLoggerHonorsEnabledFlagsAndConfiguredFormats(t *testing.T) {
	dir := serverTempDir(t)
	logger := &requestLogger{
		dir:        dir,
		access:     config.LogKindConfig{Enabled: true, Format: "json"},
		error:      config.LogKindConfig{Enabled: false, Format: "json"},
		security:   config.LogKindConfig{Enabled: false, Format: "json"},
		configured: true,
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	if err := logger.write(request, http.StatusInternalServerError, 10, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := logger.writeSecurity("failed login"); err != nil {
		t.Fatal(err)
	}
	access, err := os.ReadFile(filepath.Join(dir, "access.log"))
	var fields map[string]any
	if err == nil {
		err = json.Unmarshal(bytes.TrimSpace(access), &fields)
	}
	if err != nil || fields["ip"] != "192.0.2.1" || fields["asn"] != "" || fields["country"] != "" {
		t.Fatalf("JSON access log = %q, %v", access, err)
	}
	for _, name := range []string{"error.log", "security.log"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("disabled %s was written; stat error = %v", name, err)
		}
	}
}

func TestConfiguredLogRotationAndRetention(t *testing.T) {
	dir := serverTempDir(t)
	path := filepath.Join(dir, "server.log")
	if err := os.WriteFile(path, []byte("old log\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	policy := config.LogKindConfig{Rotate: "daily", Keep: "1"}
	if err := appendConfiguredLogLine(dir, "server.log", "new log\n", policy); err != nil {
		t.Fatal(err)
	}
	active, err := os.ReadFile(path)
	if err != nil || string(active) != "new log\n" {
		t.Fatalf("active log = %q, %v", active, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	archives := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "server.log.") {
			archives++
		}
	}
	if archives != 1 {
		t.Fatalf("archive count = %d, want 1", archives)
	}
}

func TestScheduledConfiguredLogRotationRotatesAndPrunes(t *testing.T) {
	dir := serverTempDir(t)
	path := filepath.Join(dir, "server.log")
	if err := os.WriteFile(path, []byte("old log\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	previousArchive := filepath.Join(dir, "server.log.20241231T000000.000000000")
	if err := os.WriteFile(previousArchive, []byte("older log\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := RotateConfiguredLog(dir, "server.log", config.LogKindConfig{Enabled: true, Rotate: "daily", Keep: "1"}, time.Date(2025, time.January, 3, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("active log still exists after scheduled rotation: stat error = %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var archives int
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "server.log.") {
			archives++
		}
	}
	if archives != 1 {
		t.Fatalf("retained archive count = %d, want 1", archives)
	}
}

func TestRedactOneTimeAuthTokensFromLoggedPaths(t *testing.T) {
	for _, input := range []string{
		"/server/auth/verify/secret-code",
		"/server/auth/invite/user/secret-code",
		"/api/v1/server/auth/invite/server/secret-code",
	} {
		got := redactLogPath(input)
		if strings.Contains(got, "secret-code") || !strings.Contains(got, "[REDACTED]") {
			t.Errorf("redactLogPath(%q) = %q, token must be hidden", input, got)
		}
	}
	if got := redactLogPath("/users/security"); got != "/users/security" {
		t.Fatalf("redactLogPath() changed a non-token path: %q", got)
	}
}

func TestCustomAccessLogFormatExpandsConfiguredVariables(t *testing.T) {
	dir := serverTempDir(t)
	logger := &requestLogger{
		dir:        dir,
		access:     config.LogKindConfig{Enabled: true, Format: "custom", Custom: "{remote_ip} {method} {path} {query} {status} {bytes} {latency_ms} {user_agent} {referer} {request_id} {fqdn} {protocol} {tls_version} {country} {asn}", Rotate: "never", Keep: "none"},
		configured: true,
	}
	request := httptest.NewRequest(http.MethodGet, "https://example.test/items?key=value&security_id=private-id&token=status-secret", nil)
	request.RemoteAddr = "192.0.2.12:1234"
	request.Header.Set("User-Agent", "agent")
	request.Header.Set("Referer", "https://example.test/source?security_id=private-id")
	request.Header.Set("X-Request-ID", "550e8400-e29b-41d4-a716-446655440000")
	if err := logger.write(request, http.StatusOK, 42, 2*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	line := string(data)
	for _, field := range []string{"192.0.2.12", "GET", "/items", "key=value", "security_id=%5BREDACTED%5D", "token=%5BREDACTED%5D", "200", "42", "2", "agent", "550e8400-e29b-41d4-a716-446655440000", "example.test", "HTTP/1.1"} {
		if !strings.Contains(line, field) {
			t.Errorf("custom access log omitted %q: %s", field, line)
		}
	}
	if strings.Contains(line, "private-id") || strings.Contains(line, "status-secret") {
		t.Fatalf("custom access log exposed a query credential: %s", line)
	}
}
