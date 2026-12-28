//go:build linux

package svcmgr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/paths"
)

func TestSystemdUnitSeparatesSystemAndUserPrivileges(t *testing.T) {
	t.Setenv("DATA_DIR", "/srv/tachyonci data")
	system := systemdUnit("/opt/tachyonci/tachyonci", false)
	for _, want := range []string{"Type=simple", "ExecStart=\"/opt/tachyonci/tachyonci\"", "Environment=\"HOME=/srv/tachyonci data\"", "ExecStartPre=+", "ProtectSystem=true", `ReadWritePaths=-"/opt/tachyonci"`, "ReadWritePaths=-/usr/local/bin", "WantedBy=multi-user.target"} {
		if !strings.Contains(system, want) {
			t.Errorf("system unit omits %q", want)
		}
	}
	user := systemdUnit("/home/operator/.local/bin/tachyonci", true)
	for _, want := range []string{"Type=simple", "ExecStart=\"/home/operator/.local/bin/tachyonci\"", "Environment=\"HOME=/srv/tachyonci data\"", `ReadWritePaths=-"/home/operator/.local/bin"`, "WantedBy=default.target"} {
		if !strings.Contains(user, want) {
			t.Errorf("user unit omits %q", want)
		}
	}
	if strings.Contains(user, "ExecStartPre=+") || strings.Contains(user, "ReadWritePaths=-/usr/local/bin") || strings.Contains(user, "ReadWritePaths=-/opt/tachyonci") {
		t.Fatalf("user unit unexpectedly requests system paths or privilege escalation: %s", user)
	}
}

func TestSystemdUnitPathRequiresHomeForUserService(t *testing.T) {
	t.Setenv("HOME", "")
	if path, err := systemdUnitPath(true, paths.InternalName); err == nil || path != "" {
		t.Fatalf("systemdUnitPath(user) = %q, %v; want an error and empty path", path, err)
	}
	path, err := systemdUnitPath(false, paths.InternalName)
	if err != nil || path != filepath.Join("/etc/systemd/system", paths.InternalName+".service") {
		t.Fatalf("systemdUnitPath(system) = %q, %v", path, err)
	}
}

func fakeServiceCommand(t *testing.T, name, script string) string {
	t.Helper()
	dir := serviceTestTempDir(t)
	command := filepath.Join(dir, name)
	if err := os.WriteFile(command, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

func TestSystemdServiceStatusParsesActiveAndMissingUnits(t *testing.T) {
	dir := serviceTestTempDir(t)
	capture := filepath.Join(dir, "systemctl-args")
	t.Setenv("CAPTURE_ARGS", capture)
	fakeServiceCommand(t, "systemctl", `printf '%s\n' "$@" > "$CAPTURE_ARGS"
if [ "$1" = "--user" ]; then
  printf 'LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nMainPID=4321\n'
else
  printf 'LoadState=not-found\nActiveState=inactive\nUnitFileState=disabled\nMainPID=0\n'
fi`)
	installed, running, enabled, pid := serviceStatus(managerSystemd, false)
	if installed || running || enabled || pid != "" {
		t.Fatalf("missing system unit status = (%t, %t, %t, %q)", installed, running, enabled, pid)
	}
	installed, running, enabled, pid = serviceStatus(managerSystemd, true)
	if !installed || !running || !enabled || pid != "4321" {
		t.Fatalf("active user unit status = (%t, %t, %t, %q)", installed, running, enabled, pid)
	}
	args, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(args), "--user\nshow\n") {
		t.Fatalf("user status did not request user unit: %q", args)
	}
}

func TestSystemdServiceStatusHandlesCommandFailureAndZeroPID(t *testing.T) {
	dir := serviceTestTempDir(t)
	fake := filepath.Join(dir, "systemctl")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if installed, running, enabled, pid := serviceStatus(managerSystemd, false); installed || running || enabled || pid != "" {
		t.Fatalf("failed systemctl status = (%t, %t, %t, %q)", installed, running, enabled, pid)
	}
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nprintf 'LoadState=loaded\\nActiveState=active\\nUnitFileState=enabled\\nMainPID=0\\n'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	installed, running, enabled, pid := serviceStatus(managerSystemd, false)
	if !installed || !running || !enabled || pid != "" {
		t.Fatalf("active unit with zero PID = (%t, %t, %t, %q)", installed, running, enabled, pid)
	}
}

func TestSystemctlUsesUserScopeAndReportsCommandFailure(t *testing.T) {
	dir := serviceTestTempDir(t)
	capture := filepath.Join(dir, "systemctl-args")
	t.Setenv("CAPTURE_ARGS", capture)
	fakeServiceCommand(t, "systemctl", `printf '%s\n' "$@" > "$CAPTURE_ARGS"`)
	if err := systemctl(true, "restart", paths.InternalName+".service"); err != nil {
		t.Fatalf("systemctl(user, restart) error = %v", err)
	}
	args, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	if want := "--user\nrestart\n" + paths.InternalName + ".service\n"; string(args) != want {
		t.Fatalf("systemctl arguments = %q, want %q", args, want)
	}
	fakeServiceCommand(t, "systemctl", "exit 23")
	if err := systemctl(false, "start", "tachyonci.service"); err == nil || !strings.Contains(err.Error(), "systemctl start tachyonci.service failed") {
		t.Fatalf("systemctl failure error = %v", err)
	}
}

func TestOpenRCStatusAndEnabledQueriesUseCommandOutput(t *testing.T) {
	fakeServiceCommand(t, "rc-service", "exit 0")
	if !managerIsRunning(managerOpenRC) {
		t.Fatal("managerIsRunning(OpenRC) did not accept successful status command")
	}
	fakeServiceCommand(t, "rc-service", "exit 1")
	if managerIsRunning(managerOpenRC) {
		t.Fatal("managerIsRunning(OpenRC) accepted failed status command")
	}
	name := paths.InternalName
	fakeServiceCommand(t, "rc-update", "printf '%s\\n' 'default | "+name+"'")
	if !managerIsEnabled(managerOpenRC) {
		t.Fatal("managerIsEnabled(OpenRC) did not find the registered service")
	}
	fakeServiceCommand(t, "rc-update", "printf '%s\\n' 'default | unrelated'")
	if managerIsEnabled(managerOpenRC) {
		t.Fatal("managerIsEnabled(OpenRC) accepted unrelated output")
	}
}

func TestSystemdQuoteEscapesSpecialCharacters(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"", `""`},
		{`/a path/tachyonci`, `"/a path/tachyonci"`},
		{`/a\b"c`, `"/a\\b\"c"`},
	} {
		if got := systemdQuote(tc.input); got != tc.want {
			t.Errorf("systemdQuote(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestLinuxServiceScriptsContainLifecycleMetadata(t *testing.T) {
	t.Setenv("DATA_DIR", "/srv/tachyonci data")
	for _, tc := range []struct {
		name   string
		script string
		want   []string
	}{
		{"OpenRC", openRCScript("/opt/tachyonci/tachyonci"), []string{"#!/sbin/openrc-run", "command=\"/opt/tachyonci/tachyonci\"", "export HOME='/srv/tachyonci data'", "command_background=true", "depend()"}},
		{"SysV", sysVScript("/opt/tachyonci/tachyonci"), []string{"### BEGIN INIT INFO", "start-stop-daemon --start", "restart)", "status)"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, want := range tc.want {
				if !strings.Contains(tc.script, want) {
					t.Errorf("%s script omits %q", tc.name, want)
				}
			}
		})
	}
}

func TestStaticSystemdServicePreservesDataHomeAndPrivilegeDrop(t *testing.T) {
	service, err := os.ReadFile(filepath.Join("..", "..", "scripts", "tachyonci.service"))
	if err != nil {
		t.Fatalf("read static systemd service: %v", err)
	}
	for _, want := range []string{
		`Environment="HOME=/var/lib/casapps/tachyonci"`,
		"ProtectSystem=true",
		"ExecStartPre=+/usr/bin/install -d",
		"ReadWritePaths=-/usr/local/bin",
	} {
		if !strings.Contains(string(service), want) {
			t.Errorf("static systemd service omits %q", want)
		}
	}
	for _, forbidden := range []string{"ProtectSystem=strict", "User=tachyonci", "Group=tachyonci"} {
		if strings.Contains(string(service), forbidden) {
			t.Errorf("static systemd service retains %q", forbidden)
		}
	}
}
