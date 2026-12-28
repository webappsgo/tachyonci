//go:build windows

package svcmgr

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/paths"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func s6ScanDirectory() string { return "" }

func isElevated() bool { return windows.Token(0).IsElevated() }
func IsElevated() bool { return isElevated() }

func isServiceIdentity() bool {
	current, err := user.Current()
	if err != nil {
		return false
	}
	return strings.EqualFold(current.Username, paths.InternalName) || strings.HasSuffix(strings.ToLower(current.Username), `\`+strings.ToLower(paths.InternalName))
}
func IsServiceIdentity() bool { return isServiceIdentity() }
func canEscalate() bool       { return isElevated() || os.Stdin != nil }
func reexecElevated(command string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := strings.Join(os.Args[1:], " ")
	return windows.ShellExecute(0, windows.StringToUTF16Ptr("runas"), windows.StringToUTF16Ptr(exe), windows.StringToUTF16Ptr(args), nil, windows.SW_NORMAL)
}
func windowsServicePaths() {
	base := filepath.Join(os.Getenv("ProgramData"), paths.InternalOrg, paths.InternalName)
	if os.Getenv("ProgramData") == "" {
		base = filepath.Join(`C:\ProgramData`, paths.InternalOrg, paths.InternalName)
	}
	_ = os.Setenv("CONFIG_DIR", base)
	_ = os.Setenv("DATA_DIR", base)
	_ = os.Setenv("CACHE_DIR", filepath.Join(base, "cache"))
	_ = os.Setenv("LOG_DIR", filepath.Join(base, "logs"))
	_ = os.Setenv("BACKUP_DIR", filepath.Join(base, "backup"))
	_ = os.Setenv("DATABASE_DIR", filepath.Join(base, "db"))
}
func prepareServiceAccountAndDirectories() error {
	windowsServicePaths()
	for _, dir := range []string{paths.ConfigDir(), paths.DataDir(), paths.CacheDir(), paths.LogDir(), paths.BackupDir(), paths.DatabaseDir()} {
		if err := os.MkdirAll(dir, 0750); err != nil {
			return err
		}
		if err := runServiceCommand("icacls.exe", dir, "/grant", `NT SERVICE\`+paths.InternalName+`:(OI)(CI)F`); err != nil {
			return err
		}
	}
	return nil
}
func PrepareServerRuntime() error {
	service, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if service {
		windowsServicePaths()
		return prepareServiceAccountAndDirectories()
	}
	return nil
}
func DropServerPrivileges() error { return nil }
func removeServiceData() error {
	windowsServicePaths()
	for _, p := range []string{paths.ConfigDir(), paths.DataDir(), paths.CacheDir(), paths.LogDir(), paths.BackupDir(), paths.PIDFile()} {
		if err := os.RemoveAll(p); err != nil {
			return err
		}
	}
	return nil
}
func performServiceAction(_ serviceManager, _ bool, action string) error {
	name := paths.InternalName
	binary, err := binaryPath()
	if err != nil {
		return err
	}
	switch action {
	case "install":
		windowsServicePaths()
		if err := runServiceCommand("sc.exe", "create", name, "binPath=", fmt.Sprintf("\"%s\"", binary), "start=", "auto", "obj=", `NT SERVICE\`+name); err != nil {
			return err
		}
		_ = runServiceCommand("sc.exe", "sidtype", name, "unrestricted")
		for _, dir := range []string{paths.ConfigDir(), paths.DataDir(), paths.CacheDir(), paths.LogDir(), paths.BackupDir()} {
			_ = os.MkdirAll(dir, 0750)
			if err := runServiceCommand("icacls.exe", dir, "/grant", `NT SERVICE\`+name+`:(OI)(CI)F`); err != nil {
				return err
			}
		}
		return runServiceCommand("sc.exe", "start", name)
	case "uninstall", "disable":
		_ = runServiceCommand("sc.exe", "stop", name)
		if action == "uninstall" {
			return runServiceCommand("sc.exe", "delete", name)
		}
		return runServiceCommand("sc.exe", "config", name, "start=", "disabled")
	case "start", "stop", "restart":
		if action == "restart" {
			if err := stopWindowsService(name); err != nil {
				return err
			}
			return startWindowsService(name)
		}
		if action == "stop" {
			return stopWindowsService(name)
		}
		return startWindowsService(name)
	case "reload":
		return runServiceCommand("sc.exe", "control", name, "paramchange")
	}
	return fmt.Errorf("unknown service action %s", action)
}

func StopInstalledServiceForUpdate() error {
	if !serviceIsInstalled(managerWindows, false) {
		return nil
	}
	return stopWindowsService(paths.InternalName)
}

func StartInstalledServiceForUpdate() error {
	if !serviceIsInstalled(managerWindows, false) {
		return nil
	}
	return startWindowsService(paths.InternalName)
}

func stopWindowsService(name string) error {
	output, err := exec.Command("sc.exe", "query", name).CombinedOutput()
	if err != nil {
		return fmt.Errorf("query Windows service: %w", err)
	}
	if strings.Contains(strings.ToLower(string(output)), "stopped") {
		return nil
	}
	if err := runServiceCommand("sc.exe", "stop", name); err != nil {
		return err
	}
	return waitWindowsServiceState(name, "stopped")
}

func startWindowsService(name string) error {
	if err := runServiceCommand("sc.exe", "start", name); err != nil {
		output, queryErr := exec.Command("sc.exe", "query", name).CombinedOutput()
		if queryErr != nil || !strings.Contains(strings.ToLower(string(output)), "running") {
			return err
		}
	}
	return waitWindowsServiceState(name, "running")
}

func waitWindowsServiceState(name, expected string) error {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		output, err := exec.Command("sc.exe", "query", name).CombinedOutput()
		if err == nil && strings.Contains(strings.ToLower(string(output)), expected) {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("Windows service %s did not reach %s state before timeout", name, expected)
}
func serviceStatus(_ serviceManager, _ bool) (bool, bool, bool, string) {
	out, err := exec.Command("sc.exe", "query", paths.InternalName).CombinedOutput()
	installed := err == nil
	return installed, strings.Contains(strings.ToLower(string(out)), "running"), installed, ""
}
func writeFile(path, content string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), mode)
}

func VerifyBackupWritable() error {
	path := paths.BackupDir()
	file, err := os.CreateTemp(path, ".tachyonci-write-check-")
	if err != nil {
		return fmt.Errorf("backup path %s is not writable by the Windows service account: %w", path, err)
	}
	name := file.Name()
	_ = file.Close()
	_ = os.Remove(name)
	return nil
}
