//go:build linux

package svcmgr

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/paths"
)

func TestNormalizeServiceCommand(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"", "help"},
		{"--help", "help"},
		{"-h", "help"},
		{" INSTALL ", "install"},
		{"UNINSTALL", "uninstall"},
		{"--disable", "disable"},
		{"restart", "restart"},
	} {
		if got := normalizeServiceCommand(test.input); got != test.want {
			t.Errorf("normalizeServiceCommand(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestSystemContainerServiceEvidencePrecedesApplicationContainerMarkers(t *testing.T) {
	t.Setenv("INVOCATION_ID", "systemd-test")
	t.Setenv("RC_SVCNAME", "")
	manager, _, err := detectServiceManager()
	if err != nil || manager != managerSystemd || IsContainer() {
		t.Fatalf("systemd context = (%q, %v), container=%t", manager, err, IsContainer())
	}
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("RC_SVCNAME", "openrc-test")
	manager, _, err = detectServiceManager()
	if err != nil || manager != managerOpenRC || IsContainer() {
		t.Fatalf("OpenRC context = (%q, %v), container=%t", manager, err, IsContainer())
	}
}

func TestServiceHelpersUseResolvedPathsAndModes(t *testing.T) {
	resolved, err := binaryPath()
	if err != nil || !filepath.IsAbs(resolved) {
		t.Fatalf("binaryPath() = %q, %v", resolved, err)
	}

	path := filepath.Join(t.TempDir(), "service", "tachyonci.service")
	if err := writeFile(path, "service data", 0o640); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("service file mode = %v, %v", info, err)
	}
	if !fileExists(path) || fileExists(path+".missing") {
		t.Fatal("fileExists returned an incorrect result")
	}

	quoted := systemdQuote(`path with "quotes" and \\slashes`)
	if !strings.Contains(quoted, `\"quotes\"`) || !strings.Contains(quoted, `\\\\slashes`) {
		t.Fatalf("systemdQuote() did not escape input: %q", quoted)
	}
}

func serviceTestTempDir(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.TempDir(), paths.ProjectOrg)
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, paths.InternalName+"-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func captureServiceOutput(t *testing.T, write func()) string {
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

func TestServiceUnitTemplatesContainHardeningAndCorrectMode(t *testing.T) {
	system := systemdUnit("/usr/local/bin/tachyonci", false)
	for _, want := range []string{"Type=simple", `ExecStart="/usr/local/bin/tachyonci"`, "ProtectSystem=true", "multi-user.target", "ReadWritePaths=-/usr/local/bin"} {
		if !strings.Contains(system, want) {
			t.Errorf("systemd system unit missing %q", want)
		}
	}
	user := systemdUnit("/home/operator/tachyonci", true)
	for _, want := range []string{`ExecStart="/home/operator/tachyonci"`, "default.target", `ReadWritePaths=-"/home/operator"`} {
		if !strings.Contains(user, want) {
			t.Errorf("systemd user unit missing %q", want)
		}
	}
	if strings.Contains(user, "ExecStartPre=") || strings.Contains(user, "ReadWritePaths=-/var/run") {
		t.Fatalf("user unit contains system-only setup directives: %s", user)
	}
}

func TestHandleServiceRejectsUnknownCommand(t *testing.T) {
	if err := HandleService("not-a-service-command"); err == nil || !strings.Contains(err.Error(), "unknown service command") {
		t.Fatalf("HandleService unknown command error = %v", err)
	}
}

func TestHandleServiceReportsContainerLimitsAndHelp(t *testing.T) {
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("RC_SVCNAME", "")
	t.Setenv("container", "docker")
	manager, _, err := detectServiceManager()
	if err != nil || manager != managerContainer {
		t.Skipf("test environment selected service manager %q: %v", manager, err)
	}
	output := captureServiceOutput(t, func() {
		if err := HandleService("help"); err != nil {
			t.Fatalf("HandleService(help) error = %v", err)
		}
	})
	if !strings.Contains(output, "Manager: container") || !strings.Contains(output, "Service:    not installed") {
		t.Fatalf("container service help omitted manager status: %q", output)
	}
	if !strings.HasSuffix(output, "Exit codes: 0 success, 1 general error, 2 usage.\n") {
		t.Fatalf("service help does not end with its exit-code block: %q", output)
	}
	if err := HandleService("start"); err == nil || !strings.Contains(err.Error(), "unavailable in application containers") {
		t.Fatalf("HandleService(start) error = %v, want container restriction", err)
	}
}
