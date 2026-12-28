package svcmgr

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
)

type serviceManager string

// StartedElevated reports whether startup began with host-management rights.
// Call it before any privilege drop and pass the result to staged update logic.
func StartedElevated() bool { return isElevated() }

// IsContainer reports whether the detected service manager is an application container.
func IsContainer() bool {
	manager, _, err := detectServiceManager()
	return err == nil && manager == managerContainer
}

// RestartInstalledService restarts the host service when one is installed.
func RestartInstalledService() (bool, error) {
	manager, userMode, err := detectServiceManager()
	if err != nil || !serviceIsInstalled(manager, userMode) {
		return false, nil
	}
	return true, performServiceAction(manager, userMode, "restart")
}

const (
	managerSystemd   serviceManager = "systemd"
	managerOpenRC    serviceManager = "openrc"
	managerRunit     serviceManager = "runit"
	managerS6        serviceManager = "s6"
	managerContainer serviceManager = "container"
	managerSysV      serviceManager = "sysv"
	managerLaunchd   serviceManager = "launchd"
	managerFreeBSD   serviceManager = "rc.d"
	managerWindows   serviceManager = "windows"
)

// HandleService runs a host service-manager operation.
func HandleService(command string, binaryNames ...string) error {
	binaryName := paths.ProjectName
	if len(binaryNames) > 0 && strings.TrimSpace(binaryNames[0]) != "" {
		binaryName = filepath.Base(binaryNames[0])
	}
	command = normalizeServiceCommand(command)
	if command != "help" && command != "install" && command != "uninstall" && command != "disable" && command != "start" && command != "stop" && command != "restart" && command != "reload" {
		return fmt.Errorf("unknown service command: %s", command)
	}
	manager, userMode, err := detectServiceManager()
	if err != nil {
		if command == "help" {
			showServiceHelp("unavailable", false)
			return nil
		}
		return err
	}
	if manager == managerContainer && command != "help" {
		return fmt.Errorf("service management is unavailable in application containers")
	}
	if command == "help" {
		showServiceHelp(manager, userMode)
		return nil
	}
	if command == "start" && !serviceIsInstalled(manager, userMode) {
		return fmt.Errorf("service is not installed; run %s --service --install first", binaryName)
	}
	if !userMode && !isElevated() {
		if !canEscalate() {
			return fmt.Errorf("service %s requires administrator privileges; no usable escalation method is available", command)
		}
		return reexecElevated(command)
	}
	if command == "uninstall" {
		if err := confirmUninstall(); err != nil {
			return err
		}
	}
	uninstallBinary := ""
	if command == "uninstall" {
		uninstallBinary, err = binaryPath()
		if err != nil {
			return err
		}
	}
	if command == "install" && !userMode {
		if err := prepareServiceAccountAndDirectories(); err != nil {
			return err
		}
	}
	if err := performServiceAction(manager, userMode, command); err != nil {
		return err
	}
	if command == "uninstall" {
		if err := removeServiceData(); err != nil {
			return err
		}
		fmt.Printf("Service uninstalled. Delete binary manually: rm %s\n", uninstallBinary)
	}
	return nil
}

func normalizeServiceCommand(command string) string {
	trimmed := strings.ToLower(strings.TrimSpace(command))
	switch strings.TrimLeft(trimmed, "-") {
	case "", "help", "h":
		return "help"
	case "install":
		return "install"
	case "uninstall":
		return "uninstall"
	case "disable":
		return "disable"
	default:
		return trimmed
	}
}

func confirmUninstall() error {
	fmt.Print("This will delete ALL data, configs, and the system user. Continue? [y/N] ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return fmt.Errorf("uninstall confirmation failed: %w", err)
	}
	if strings.ToLower(strings.TrimSpace(line)) != "y" && strings.ToLower(strings.TrimSpace(line)) != "yes" {
		return fmt.Errorf("service uninstall cancelled")
	}
	return nil
}

func binaryPath() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable: %w", err)
	}
	return filepath.EvalSymlinks(path)
}

func runServiceCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s failed: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func commandExists(name string) bool { _, err := exec.LookPath(name); return err == nil }
func fileExists(path string) bool    { _, err := os.Stat(path); return err == nil }

func showServiceHelp(manager serviceManager, userMode bool) {
	installed, running, enabled, pid := serviceStatus(manager, userMode)
	status := "not installed"
	if installed {
		status = "installed"
	}
	state := "stopped"
	if running {
		state = "running"
	}
	autostart := "disabled"
	if enabled {
		autostart = "enabled"
	}
	userLabel := ""
	if userMode {
		userLabel = " (user-level)"
	}
	fmt.Printf(`Service management commands:

start                                  - Start the service
stop                                   - Stop the service
restart                                - Restart the service
reload                                 - Reload configuration without restart
--install                              - Install, enable, and start service
--disable                              - Stop and disable service (keeps data)
--uninstall                            - Stop, disable, and remove everything (keeps binary)

Manager: %s%s
Current status:
  Service:    %s
  State:      %s
  Auto-start: %s
  PID:        %s
`, manager, userLabel, status, state, autostart, valueOr(pid, "not running"))
	fmt.Println("Exit codes: 0 success, 1 general error, 2 usage.")
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func serviceIsInstalled(manager serviceManager, userMode bool) bool {
	installed, _, _, _ := serviceStatus(manager, userMode)
	return installed
}

func detectServiceManager() (serviceManager, bool, error) {
	switch runtime.GOOS {
	case "windows":
		return managerWindows, false, nil
	case "darwin":
		return managerLaunchd, !isElevated(), nil
	case "freebsd":
		return managerFreeBSD, false, nil
	case "linux":
		if os.Getenv("INVOCATION_ID") != "" {
			return managerSystemd, !isElevated() && systemdUserAvailable(), nil
		}
		if os.Getenv("RC_SVCNAME") != "" {
			return managerOpenRC, false, nil
		}
		if fileExists("/run/systemd/system") && commandExists("systemctl") {
			return managerSystemd, !isElevated() && systemdUserAvailable(), nil
		}
		if fileExists("/sbin/openrc-run") && fileExists("/run/openrc") {
			return managerOpenRC, false, nil
		}
		if fileExists("/etc/runit") || commandExists("sv") {
			return managerRunit, false, nil
		}
		if commandExists("s6-svc") && s6ScanDirectory() != "" {
			return managerS6, false, nil
		}
		if isApplicationContainerMarker() {
			return managerContainer, false, nil
		}
		if fileExists("/etc/init.d") && (commandExists("update-rc.d") || commandExists("chkconfig")) {
			return managerSysV, false, nil
		}
		return "", false, fmt.Errorf("no supported service manager detected (systemd, OpenRC, runit, s6, or SysVinit)")
	default:
		return "", false, fmt.Errorf("service management is unsupported on %s", runtime.GOOS)
	}
}

func isApplicationContainerMarker() bool {
	for _, name := range []string{"/.dockerenv", "/run/.containerenv", "/dev/lxc"} {
		if fileExists(name) {
			return true
		}
	}
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" || os.Getenv("container") != "" {
		return true
	}
	if parent, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", os.Getppid())); err == nil {
		switch strings.TrimSpace(string(parent)) {
		case "tini", "dumb-init", "s6-svscan", "runsv", "runsvdir", "catatonit", paths.ProjectName:
			return true
		}
	}
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		text := strings.ToLower(string(data))
		for _, marker := range []string{"docker", "kubepods", "lxc", "libpod"} {
			if strings.Contains(text, marker) {
				return true
			}
		}
	}
	return false
}

func systemdUserAvailable() bool {
	return os.Getenv("XDG_RUNTIME_DIR") != "" && exec.Command("systemctl", "--user", "show-environment").Run() == nil
}
