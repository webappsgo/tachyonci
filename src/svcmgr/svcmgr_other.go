//go:build !linux && !windows

package svcmgr

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
)

func s6ScanDirectory() string { return "" }

func writeFile(path, content string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("create service directory: %w", err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		return fmt.Errorf("write service file %s: %w", path, err)
	}
	return os.Chmod(path, mode)
}

func performServiceAction(manager serviceManager, user bool, action string) error {
	binary, err := binaryPath()
	if err != nil {
		return err
	}
	switch manager {
	case managerLaunchd:
		path := launchdPath(user)
		label := plistLabel()
		if action == "install" {
			if err := writeFile(path, launchdPlist(binary, label), 0644); err != nil {
				return err
			}
			domain := "system"
			if user {
				domain = "gui/" + currentUID()
			}
			if err := runServiceCommand("launchctl", "bootstrap", domain, path); err != nil {
				return err
			}
			return runServiceCommand("launchctl", "enable", domain+"/"+label)
		}
		domain := "system"
		if user {
			domain = "gui/" + currentUID()
		}
		if action == "uninstall" || action == "disable" {
			_ = runServiceCommand("launchctl", "bootout", domain+"/"+label)
			if action == "uninstall" {
				return os.Remove(path)
			}
			return runServiceCommand("launchctl", "disable", domain+"/"+label)
		}
		if action == "start" {
			return runServiceCommand("launchctl", "kickstart", "-k", domain+"/"+label)
		}
		if action == "stop" {
			return runServiceCommand("launchctl", "kill", "SIGTERM", domain+"/"+label)
		}
		if action == "restart" {
			_ = runServiceCommand("launchctl", "kill", "SIGTERM", domain+"/"+label)
			return runServiceCommand("launchctl", "kickstart", "-k", domain+"/"+label)
		}
		return runServiceCommand("launchctl", "kickstart", "-k", domain+"/"+label)
	case managerFreeBSD:
		path := filepath.Join("/usr/local/etc/rc.d", paths.InternalName)
		if action == "install" {
			if err := writeFile(path, freeBSDScript(binary), 0755); err != nil {
				return err
			}
			if err := writeRCConf(); err != nil {
				return err
			}
			return runServiceCommand(path, "start")
		}
		if action == "uninstall" || action == "disable" {
			_ = runServiceCommand(path, "stop")
			if action == "uninstall" {
				_ = removeRCConf()
				return os.Remove(path)
			}
			return disableRCConf()
		}
		return runServiceCommand(path, action)
	}
	return fmt.Errorf("unsupported service manager %q on %s", manager, runtime.GOOS)
}

func launchdPath(user bool) string {
	if user {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, "Library/LaunchAgents", plistLabel()+".plist")
	}
	return filepath.Join("/Library/LaunchDaemons", plistLabel()+".plist")
}
func plistLabel() string { return "io.github." + paths.InternalOrg + "." + paths.InternalName }
func currentUID() string { return strconv.Itoa(os.Getuid()) }
func launchdPlist(binary, label string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>%s</string><key>ProgramArguments</key><array><string>%s</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>StandardOutPath</key><string>%s/stdout.log</string><key>StandardErrorPath</key><string>%s/stderr.log</string></dict></plist>
`, xmlEscape(label), xmlEscape(binary), xmlEscape(paths.LogDir()), xmlEscape(paths.LogDir()))
}
func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&apos;")
	return r.Replace(s)
}
func freeBSDScript(binary string) string {
	n := paths.InternalName
	org := paths.InternalOrg
	return fmt.Sprintf("#!/bin/sh\n# PROVIDE: %s\n# REQUIRE: NETWORKING\n# KEYWORD: shutdown\n. /etc/rc.subr\nname=%q\nrcvar=%q\npidfile=%q\ncommand=/usr/sbin/daemon\ncommand_args=%q\nstart_precmd=%q\n%s_prestart() { install -d -m 0755 %q %q; }\nload_rc_config $name\nrun_rc_command \"$1\"\n", n, n, n+"_enable", "/var/run/"+org+"-"+n+".pid", "-P /var/run/"+org+"-"+n+".pid -r -f "+shellQuote(binary), n+"_prestart", n, "/var/run/"+org+"/"+n, "/var/log/"+org+"/"+n)
}

func writeRCConf() error {
	return writeFile("/etc/rc.conf.d/"+paths.InternalName, paths.InternalName+"_enable=\"YES\"\n", 0644)
}
func disableRCConf() error {
	return os.WriteFile("/etc/rc.conf.d/"+paths.InternalName, []byte(paths.InternalName+"_enable=\"NO\"\n"), 0644)
}
func removeRCConf() error { return os.Remove("/etc/rc.conf.d/" + paths.InternalName) }

func serviceStatus(manager serviceManager, user bool) (bool, bool, bool, string) {
	if manager == managerLaunchd {
		path := launchdPath(user)
		label := plistLabel()
		running := exec.Command("launchctl", "list", label).Run() == nil
		return fileExists(path), running, fileExists(path), ""
	}
	path := filepath.Join("/usr/local/etc/rc.d", paths.InternalName)
	running := exec.Command(path, "status").Run() == nil
	enabled := strings.Contains(readRCConf(), "=\"YES\"")
	return fileExists(path), running, enabled, ""
}
func readRCConf() string {
	b, _ := os.ReadFile("/etc/rc.conf.d/" + paths.InternalName)
	return string(b)
}
