package cli

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestParseCapturesOptionalSubcommandArguments(t *testing.T) {
	oldArgs := os.Args
	t.Cleanup(func() { os.Args = oldArgs })
	for _, tc := range []struct {
		args  []string
		check func(*Config) bool
	}{
		{[]string{"tachyonci", "--shell", "completions", "zsh"}, func(c *Config) bool { return c.Shell == "completions" && c.ShellArg == "zsh" }},
		{[]string{"tachyonci", "--update", "branch", "beta"}, func(c *Config) bool { return c.Update == "branch" && c.UpdateBranch == "beta" }},
		{[]string{"tachyonci", "--maintenance", "restore", "backup.tar"}, func(c *Config) bool { return c.Maintenance == "restore" && c.MaintenanceArg == "backup.tar" }},
	} {
		os.Args = tc.args
		got, err := Parse("test")
		if err != nil || !tc.check(got) {
			t.Errorf("Parse(%v) = (%+v, %v)", tc.args, got, err)
		}
	}
}

func TestOneShotCommandDispatchers(t *testing.T) {
	t.Setenv("BACKUP_DIR", t.TempDir())
	for _, tc := range []struct {
		name string
		call func() error
		want string
	}{
		{"service help", func() error { return HandleService("help") }, ""},
		{"unknown service", func() error { return HandleService("unknown") }, "unknown service command"},
		{"maintenance help", func() error { return HandleMaintenance("help", "") }, ""},
		{"maintenance restore without an archive", func() error { return HandleMaintenance("restore", "") }, "no full backup archives found"},
		{"maintenance unknown mode", func() error { return HandleMaintenance("mode", "test") }, "unknown mode"},
		{"update help", func() error { return HandleUpdate("help", "") }, ""},
		{"update missing channel", func() error { return HandleUpdate("branch", "") }, "branch required"},
		{"update unknown channel", func() error { return HandleUpdate("branch", "nightly") }, "unknown update branch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("command error = %v, want success", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("command error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestTopLevelAndMaintenanceHelpEndWithExitCodes(t *testing.T) {
	topLevel := captureCLIOutput(t, func() { ShowHelp("1.2.3") })
	if !strings.Contains(topLevel, "Run '"+BinaryName()+" <command> help' for detailed help on any command.\nExit codes:") || !strings.HasSuffix(topLevel, "Exit codes: 0 success, 1 general error, 2 usage, 65 invalid data, 66 not found, 69 unavailable, 74 I/O error, 75 temporary failure, 77 authentication or permission, 78 configuration.\n") {
		t.Fatalf("top-level help does not end with its exit-code block: %q", topLevel)
	}

	maintenance := captureCLIOutput(t, func() {
		if err := HandleMaintenance("help", ""); err != nil {
			t.Fatalf("HandleMaintenance(help) error = %v", err)
		}
	})
	if !strings.HasSuffix(maintenance, "Exit codes: 0 success, 1 general error, 2 usage.\n") {
		t.Fatalf("maintenance help does not end with its exit-code block: %q", maintenance)
	}
}

func TestParseNormalizesServiceActions(t *testing.T) {
	oldArgs := os.Args
	t.Cleanup(func() { os.Args = oldArgs })
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"tachyonci", "--service", "--install"}, "install"},
		{[]string{"tachyonci", "--service", "--uninstall"}, "uninstall"},
		{[]string{"tachyonci", "--service", "--disable"}, "disable"},
		{[]string{"tachyonci", "--service", "--help"}, "help"},
		{[]string{"tachyonci", "--service=--install"}, "install"},
		{[]string{"tachyonci", "--service", "restart"}, "restart"},
	} {
		os.Args = tc.args
		got, err := Parse("test")
		if err != nil {
			t.Fatalf("Parse(%v) error = %v", tc.args, err)
		}
		if got.Service != tc.want {
			t.Errorf("Parse(%v).Service = %q, want %q", tc.args, got.Service, tc.want)
		}
	}
}

func TestShowStatusReportsHealthyUnhealthyAndUnreachableServers(t *testing.T) {
	for _, tc := range []struct {
		name       string
		statusCode int
		body       string
		wantErr    bool
	}{
		{"healthy", http.StatusOK, `{"version":"1","mode":"test","uptime":"1m"}`, false},
		{"invalid health JSON remains reachable", http.StatusOK, "not json", false},
		{"unhealthy status", http.StatusServiceUnavailable, `{}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.UserAgent() != "tachyonci-status" {
					t.Errorf("status request user agent = %q, want tachyonci-status", r.UserAgent())
				}
				w.WriteHeader(tc.statusCode)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			host, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				t.Fatal(err)
			}
			var got error
			output := captureCLIOutput(t, func() { got = ShowStatus(host, port) })
			if (got != nil) != tc.wantErr {
				t.Fatalf("ShowStatus() error = %v, wantErr %v", got, tc.wantErr)
			}
			if tc.wantErr && output != "" {
				t.Fatalf("unhealthy status output went to stdout: %q", output)
			}
			if !tc.wantErr && output == "" {
				t.Fatal("healthy status output is empty")
			}
		})
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	output := captureCLIOutput(t, func() {
		if err := ShowStatus("127.0.0.1", closedPort); err == nil {
			t.Fatal("ShowStatus() succeeded for an unreachable endpoint")
		}
	})
	if output != "" {
		t.Fatalf("unreachable status output went to stdout: %q", output)
	}
}

func TestShowStatusUsesTLSForHTTPSOnlyListener(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/server/healthz" {
			t.Errorf("health request path = %q", r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"status":"healthy"}`)
	}))
	defer server.Close()
	host, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	url := statusURL(host, port, "https")
	if !strings.HasPrefix(url, "https://") {
		t.Fatalf("HTTPS-only status URL = %q", url)
	}
	if err := showStatus(server.Client(), host, port, "https", url); err != nil {
		t.Fatalf("HTTPS status request failed: %v", err)
	}
}

func TestOutputModesAndAddresses(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	t.Setenv("TERM", "xterm")
	if ColorEnabled("auto") || EmojiEnabled() || icon("ok", "[OK]") != "[OK]" {
		t.Fatal("NO_COLOR did not disable color and emoji")
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if ColorEnabled("on") != isTerminal(os.Stdout) || ColorEnabled("auto") || EmojiEnabled() {
		t.Fatal("explicit color or dumb terminal behavior is incorrect")
	}
	if got := getConnectAddress("[::]"); got != "127.0.0.1" {
		t.Fatalf("getConnectAddress() = %q", got)
	}
	if got := getDisplayAddress("127.0.0.1"); got == "127.0.0.1" || got == "" {
		t.Fatalf("getDisplayAddress() did not choose a display host: %q", got)
	}
}

func TestHelpVersionAndInvokedBinaryName(t *testing.T) {
	oldArgs := os.Args
	os.Args = []string{"/usr/local/bin/tachyonci-custom"}
	t.Cleanup(func() { os.Args = oldArgs })
	if got := BinaryName(); got != "tachyonci-custom" {
		t.Fatalf("BinaryName() = %q", got)
	}
	if output := captureCLIOutput(t, func() { ShowHelp("1.2.3") }); !strings.Contains(output, "tachyonci-custom 1.2.3") || !strings.Contains(output, "--status") {
		t.Fatalf("ShowHelp() output omitted binary or flags: %s", output)
	}
	if output := captureCLIOutput(t, func() { ShowVersion("1.2.3", "today", "abc123") }); !strings.Contains(output, "tachyonci-custom 1.2.3 (abc123)") || !strings.Contains(output, "Built: today") {
		t.Fatalf("ShowVersion() output omitted build metadata: %s", output)
	}
}

func captureCLIOutput(t *testing.T, write func()) string {
	t.Helper()
	old := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	write()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = old
	output, err := io.ReadAll(reader)
	_ = reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	return string(output)
}
