//go:build linux

package svcmgr

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
)

func performServiceAction(manager serviceManager, user bool, action string) error {
	name := paths.InternalName
	binary, err := binaryPath()
	if err != nil {
		return err
	}
	switch manager {
	case managerSystemd:
		unit, err := systemdUnitPath(user, name)
		if err != nil {
			return err
		}
		if action == "install" {
			if !user {
				if err := installLogrotate(); err != nil {
					return err
				}
			}
			if err := writeFile(unit, systemdUnit(binary, user), 0644); err != nil {
				return err
			}
			if err := systemctl(user, "daemon-reload"); err != nil {
				return err
			}
			if err := systemctl(user, "enable", "--now", name+".service"); err != nil {
				return err
			}
			return nil
		}
		if action == "uninstall" {
			_ = systemctl(user, "stop", name+".service")
			_ = systemctl(user, "disable", name+".service")
			_ = os.Remove(unit)
			if !user {
				_ = os.Remove(filepath.Join("/etc/logrotate.d", name))
			}
			return systemctl(user, "daemon-reload")
		}
		if action == "disable" {
			_ = systemctl(user, "stop", name+".service")
			return systemctl(user, "disable", name+".service")
		}
		return systemctl(user, action, name+".service")
	case managerOpenRC:
		path := filepath.Join("/etc/init.d", name)
		if action == "install" {
			if err := installLogrotate(); err != nil {
				return err
			}
			if err := writeFile(path, openRCScript(binary), 0755); err != nil {
				return err
			}
			if err := runServiceCommand("rc-update", "add", name, "default"); err != nil {
				return err
			}
			return runServiceCommand("rc-service", name, "start")
		}
		if action == "uninstall" {
			_ = runServiceCommand("rc-service", name, "stop")
			_ = runServiceCommand("rc-update", "del", name, "default")
			_ = os.Remove(filepath.Join("/etc/logrotate.d", name))
			return os.Remove(path)
		}
		if action == "disable" {
			_ = runServiceCommand("rc-service", name, "stop")
			return runServiceCommand("rc-update", "del", name, "default")
		}
		return runServiceCommand("rc-service", name, action)
	case managerSysV:
		path := filepath.Join("/etc/init.d", name)
		if action == "install" {
			if err := installLogrotate(); err != nil {
				return err
			}
			if err := writeFile(path, sysVScript(binary), 0755); err != nil {
				return err
			}
			if commandExists("update-rc.d") {
				if err := runServiceCommand("update-rc.d", name, "defaults"); err != nil {
					return err
				}
			} else if err := runServiceCommand("chkconfig", "--add", name); err != nil {
				return err
			}
			if commandExists("chkconfig") {
				_ = runServiceCommand("chkconfig", name, "on")
			}
			return runServiceCommand(path, "start")
		}
		if action == "uninstall" {
			_ = runServiceCommand(path, "stop")
			_ = os.Remove(filepath.Join("/etc/logrotate.d", name))
			if commandExists("update-rc.d") {
				_ = runServiceCommand("update-rc.d", "-f", name, "remove")
			} else {
				_ = runServiceCommand("chkconfig", "--del", name)
			}
			return os.Remove(path)
		}
		if action == "disable" {
			_ = runServiceCommand(path, "stop")
			if commandExists("update-rc.d") {
				return runServiceCommand("update-rc.d", "-f", name, "remove")
			}
			return runServiceCommand("chkconfig", name, "off")
		}
		return runServiceCommand(path, action)
	case managerRunit:
		return runRunit(action, binary)
	case managerS6:
		return runS6(action, binary)
	default:
		return fmt.Errorf("unsupported Linux service manager %q", manager)
	}
}

func systemdUnitPath(user bool, name string) (string, error) {
	if !user {
		return filepath.Join("/etc/systemd/system", name+".service"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory for systemd user service: %w", err)
	}
	return filepath.Join(home, ".config/systemd/user", name+".service"), nil
}

func systemctl(user bool, args ...string) error {
	if user {
		args = append([]string{"--user"}, args...)
	}
	return runServiceCommand("systemctl", args...)
}

func systemdUnit(binary string, user bool) string {
	cfg, data, cache, logs, backup, dbdir := paths.ConfigDir(), paths.DataDir(), paths.CacheDir(), paths.LogDir(), paths.BackupDir(), paths.DatabaseDir()
	runDir := filepath.Join("/var/run", paths.InternalOrg, paths.InternalName)
	pre := "ExecStartPre=+/usr/bin/install -d -m 0755 " + systemdQuote(cfg) + " " + systemdQuote(data) + " " + systemdQuote(cache) + " " + systemdQuote(logs) + " " + systemdQuote(runDir) + " " + systemdQuote(backup) + " " + systemdQuote(dbdir) + "\n"
	writePaths := "ReadWritePaths=-" + systemdQuote(cfg) + "\nReadWritePaths=-" + systemdQuote(data) + "\nReadWritePaths=-" + systemdQuote(cache) + "\nReadWritePaths=-" + systemdQuote(logs) + "\nReadWritePaths=-" + systemdQuote(runDir) + "\nReadWritePaths=-" + systemdQuote(backup) + "\nReadWritePaths=-" + systemdQuote(dbdir) + "\n"
	if user {
		pre = ""
		writePaths = ""
	}
	binaryDir := filepath.Dir(binary)
	if binaryDir != "/usr/local/bin" {
		writePaths += "ReadWritePaths=-" + systemdQuote(binaryDir) + "\n"
	}
	if !user {
		writePaths += "ReadWritePaths=-/usr/local/bin\n"
	}
	return fmt.Sprintf("[Unit]\nDescription=%s service\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\n%sExecStart=%s\nRestart=on-failure\nRestartSec=5\nStandardOutput=journal\nStandardError=journal\nEnvironment=%s\nProtectSystem=true\nProtectHome=yes\nPrivateTmp=yes\n%s\n[Install]\nWantedBy=%s\n", paths.ProjectName, pre, systemdQuote(binary), systemdQuote("HOME="+data), writePaths, map[bool]string{true: "default.target", false: "multi-user.target"}[user])
}

func openRCScript(binary string) string {
	n := paths.InternalName
	org := paths.InternalOrg
	return fmt.Sprintf("#!/sbin/openrc-run\nname=%q\ndescription=%q\ncommand=%q\nexport HOME=%s\npidfile=%q\ncommand_background=true\noutput_log=%q\nerror_log=%q\ndepend() { need net; after firewall; use dns logger; }\nstart_pre() { checkpath -d -m 0755 /var/run/%s; checkpath -d -m 0755 /var/log/%s; checkpath -d -m 0755 -o %s:%s /var/run/%s/%s; checkpath -d -m 0755 -o %s:%s /var/log/%s/%s; }\n", n, paths.ProjectName, binary, shellQuote(paths.DataDir()), "/var/run/"+org+"-"+n+".pid", "/var/log/"+org+"/"+n+"/server.log", "/var/log/"+org+"/"+n+"/error.log", org, org, n, n, org, n, n, n, org, n)
}

func sysVScript(binary string) string {
	n := paths.InternalName
	org := paths.InternalOrg
	log := "/var/log/" + org + "/" + n + "/server.log"
	pid := "/var/run/" + org + "-" + n + ".pid"
	return fmt.Sprintf(`#!/bin/sh
### BEGIN INIT INFO
# Provides: %s
# Required-Start: $network $remote_fs $syslog
# Required-Stop: $network $remote_fs $syslog
# Default-Start: 2 3 4 5
# Default-Stop: 0 1 6
### END INIT INFO
case "$1" in
start) install -d -m 0755 %q; chown %s:%s %q; start-stop-daemon --start --quiet --background --make-pidfile --pidfile %q --exec %q --no-close >> %q 2>&1 ;;
stop) start-stop-daemon --stop --quiet --pidfile %q --retry 30; rm -f %q ;;
restart) "$0" stop; sleep 1; "$0" start ;;
status) test -f %q && kill -0 "$(cat %q)" 2>/dev/null ;;
*) echo "Usage: $0 {start|stop|restart|status}" >&2; exit 2 ;;
esac
`, n, filepath.Dir(log), n, n, filepath.Dir(log), pid, binary, log, pid, pid, pid, pid)
}

func runRunit(action, binary string) error {
	root := filepath.Join("/etc/sv", paths.InternalName)
	link := filepath.Join("/var/service", paths.InternalName)
	switch action {
	case "install":
		if err := os.MkdirAll(filepath.Join(root, "log"), 0755); err != nil {
			return err
		}
		if err := writeFile(filepath.Join(root, "run"), "#!/bin/sh\nexec "+shellQuote(binary)+" 2>&1\n", 0755); err != nil {
			return err
		}
		if err := writeFile(filepath.Join(root, "log/run"), "#!/bin/sh\nexec svlogd -tt "+shellQuote(filepath.Join(paths.LogDir(), ""))+"\n", 0755); err != nil {
			return err
		}
		if err := os.Symlink(root, link); err != nil && !os.IsExist(err) {
			return err
		}
		return nil
	case "uninstall":
		_ = runServiceCommand("sv", "-w", "30", link, "down")
		_ = os.Remove(link)
		return os.RemoveAll(root)
	case "disable":
		_ = runServiceCommand("sv", "-w", "30", link, "down")
		return os.Remove(link)
	case "start":
		return runServiceCommand("sv", "up", link)
	case "stop":
		return runServiceCommand("sv", "down", link)
	case "restart":
		return runServiceCommand("sv", "restart", link)
	case "reload":
		return runServiceCommand("sv", "hup", link)
	}
	return fmt.Errorf("unsupported runit action %q", action)
}

func s6ScanDirectory() string {
	out, err := exec.Command("ps", "-eo", "args").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "s6-svscan") {
				fields := strings.Fields(line)
				if len(fields) > 1 {
					return fields[len(fields)-1]
				}
			}
		}
	}
	if fileExists("/run/service") {
		return "/run/service"
	}
	return ""
}
func runS6(action, binary string) error {
	name := paths.InternalName
	root := filepath.Join("/etc/s6/sv", name)
	scan := s6ScanDirectory()
	if scan == "" {
		return fmt.Errorf("cannot determine active s6 scan directory")
	}
	service := filepath.Join(scan, name)
	switch action {
	case "install":
		if err := os.MkdirAll(filepath.Join(root, "log"), 0755); err != nil {
			return err
		}
		if err := writeFile(filepath.Join(root, "run"), "#!/bin/sh\nexec "+shellQuote(binary)+" 2>&1\n", 0755); err != nil {
			return err
		}
		if err := writeFile(filepath.Join(root, "log/run"), "#!/bin/sh\nexec s6-log n10 s1000000 "+shellQuote(paths.LogDir())+"\n", 0755); err != nil {
			return err
		}
		if err := os.Symlink(root, service); err != nil && !os.IsExist(err) {
			return err
		}
		if err := runServiceCommand("s6-svscanctl", "-a", scan); err != nil {
			return err
		}
		return runServiceCommand("s6-svc", "-u", service)
	case "uninstall":
		_ = runS6("disable", binary)
		return os.RemoveAll(root)
	case "disable":
		_ = runServiceCommand("s6-svc", "-d", service)
		_ = os.Remove(service)
		return runServiceCommand("s6-svscanctl", "-a", scan)
	case "start":
		return runServiceCommand("s6-svc", "-u", service)
	case "stop":
		return runServiceCommand("s6-svc", "-d", service)
	case "restart":
		return runServiceCommand("s6-svc", "-r", service)
	case "reload":
		return runServiceCommand("s6-svc", "-h", service)
	}
	return fmt.Errorf("unsupported s6 action %q", action)
}

func managerServiceFileExists(manager serviceManager) bool {
	name := paths.InternalName
	switch manager {
	case managerOpenRC, managerSysV:
		return fileExists(filepath.Join("/etc/init.d", name))
	case managerRunit:
		return fileExists(filepath.Join("/etc/sv", name, "run"))
	case managerS6:
		return fileExists(filepath.Join("/etc/s6/sv", name, "run"))
	}
	return false
}
func managerIsRunning(manager serviceManager) bool {
	name := paths.InternalName
	switch manager {
	case managerOpenRC:
		return exec.Command("rc-service", name, "status").Run() == nil
	case managerSysV:
		return exec.Command(filepath.Join("/etc/init.d", name), "status").Run() == nil
	case managerRunit:
		return exec.Command("sv", "status", filepath.Join("/var/service", name)).Run() == nil
	case managerS6:
		return exec.Command("s6-svstat", filepath.Join(s6ScanDirectory(), name)).Run() == nil
	}
	return false
}
func managerIsEnabled(manager serviceManager) bool {
	name := paths.InternalName
	switch manager {
	case managerOpenRC:
		out, err := exec.Command("rc-update", "show", "default").Output()
		return err == nil && strings.Contains(string(out), name)
	case managerSysV:
		for _, dir := range []string{"/etc/rc2.d", "/etc/rc3.d", "/etc/rc4.d", "/etc/rc5.d"} {
			matches, _ := filepath.Glob(filepath.Join(dir, "S*"+name))
			if len(matches) > 0 {
				return true
			}
		}
		return false
	case managerRunit:
		return fileExists(filepath.Join("/var/service", name))
	case managerS6:
		return fileExists(filepath.Join(s6ScanDirectory(), name))
	}
	return false
}

func writeFile(path, content string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("create service directory: %w", err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		return fmt.Errorf("write service file %s: %w", path, err)
	}
	return os.Chmod(path, mode)
}

func serviceStatus(manager serviceManager, user bool) (bool, bool, bool, string) {
	if manager == managerSystemd {
		unit := paths.InternalName + ".service"
		args := []string{"show", unit, "--property=LoadState,ActiveState,UnitFileState", "--no-pager"}
		if user {
			args = append([]string{"--user"}, args...)
		}
		out, err := exec.Command("systemctl", args...).Output()
		if err != nil {
			return false, false, false, ""
		}
		text := string(out)
		pid := ""
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, "MainPID=") {
				value := strings.TrimPrefix(line, "MainPID=")
				if value != "0" {
					pid = value
				}
			}
		}
		return !strings.Contains(text, "LoadState=not-found"), strings.Contains(text, "ActiveState=active"), strings.Contains(text, "UnitFileState=enabled"), pid
	}
	installed := managerServiceFileExists(manager)
	running := managerIsRunning(manager)
	pid := ""
	if running {
		if b, err := os.ReadFile(filepath.Join("/var/run", paths.InternalOrg+"-"+paths.InternalName+".pid")); err == nil {
			pid = strings.TrimSpace(string(b))
		} else if n, err := os.ReadFile(paths.PIDFile()); err == nil {
			if _, parseErr := strconv.Atoi(strings.TrimSpace(string(n))); parseErr == nil {
				pid = strings.TrimSpace(string(n))
			}
		}
	}
	return installed, running, managerIsEnabled(manager), pid
}

func installLogrotate() error {
	if err := os.MkdirAll("/etc/logrotate.d", 0755); err != nil {
		return err
	}
	pattern := filepath.Join(paths.LogDir(), "*.log")
	content := fmt.Sprintf("%s {\n    daily\n    rotate 14\n    compress\n    missingok\n    notifempty\n    copytruncate\n}\n", pattern)
	return writeFile(filepath.Join("/etc/logrotate.d", paths.InternalName), content, 0644)
}

func systemdQuote(value string) string {
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(value) + "\""
}
