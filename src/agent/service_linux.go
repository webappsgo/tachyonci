//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const agentSystemdUnit = "/etc/systemd/system/tachyonci-agent.service"

func linuxServiceAction(action string) error {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		if _, openRC := os.Stat("/run/openrc"); openRC == nil {
			return openRCServiceAction(action)
		}
	}
	switch action {
	case "install":
		binary, err := os.Executable()
		if err != nil {
			return err
		}
		binary, err = filepath.Abs(binary)
		if err != nil {
			return err
		}
		unit := fmt.Sprintf("[Unit]\nDescription=TachyonCI Agent\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=%s\n%sRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n", systemdEscape(binary), systemdEnvironment())
		if err := os.MkdirAll(filepath.Dir(agentSystemdUnit), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(agentSystemdUnit, []byte(unit), 0o644); err != nil {
			return err
		}
		if err := runSystemCommand("systemctl", "daemon-reload"); err != nil {
			return err
		}
		return runSystemCommand("systemctl", "enable", "--now", "tachyonci-agent.service")
	case "uninstall":
		_ = runSystemCommand("systemctl", "disable", "--now", "tachyonci-agent.service")
		if err := os.Remove(agentSystemdUnit); err != nil && !os.IsNotExist(err) {
			return err
		}
		return runSystemCommand("systemctl", "daemon-reload")
	case "status":
		output, err := exec.Command("systemctl", "is-active", "tachyonci-agent.service").Output()
		if err != nil {
			return fmt.Errorf("agent service is not active: %w", err)
		}
		fmt.Println(strings.TrimSpace(string(output)))
		return nil
	default:
		return runSystemCommand("systemctl", action, "tachyonci-agent.service")
	}
}

func openRCServiceAction(action string) error {
	const scriptPath = "/etc/init.d/tachyonci-agent"
	switch action {
	case "install":
		binary, err := os.Executable()
		if err != nil {
			return err
		}
		script := fmt.Sprintf("#!/sbin/openrc-run\nname=tachyonci-agent\n%scommand=%s\ncommand_background=true\npidfile=/run/${RC_SVCNAME}.pid\n", shellEnvironment(), shellEscape(binary))
		if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
			return err
		}
		if err := runSystemCommand("rc-update", "add", "tachyonci-agent", "default"); err != nil {
			return err
		}
		return runSystemCommand("rc-service", "tachyonci-agent", "start")
	case "uninstall":
		_ = runSystemCommand("rc-service", "tachyonci-agent", "stop")
		_ = runSystemCommand("rc-update", "del", "tachyonci-agent", "default")
		return os.Remove(scriptPath)
	case "status", "start", "stop", "restart":
		return runSystemCommand("rc-service", "tachyonci-agent", action)
	default:
		return fmt.Errorf("unsupported OpenRC operation %q", action)
	}
}

func shellEscape(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func systemdEnvironment() string {
	var lines strings.Builder
	for _, key := range []string{"CONFIG_DIR", "DATA_DIR", "LOG_DIR"} {
		if value := os.Getenv(key); value != "" {
			fmt.Fprintf(&lines, "Environment=%s=%s\n", key, systemdEscape(value))
		}
	}
	return lines.String()
}

func shellEnvironment() string {
	var lines strings.Builder
	for _, key := range []string{"CONFIG_DIR", "DATA_DIR", "LOG_DIR"} {
		if value := os.Getenv(key); value != "" {
			fmt.Fprintf(&lines, "export %s=%s\n", key, shellEscape(value))
		}
	}
	return lines.String()
}

func systemdEscape(value string) string {
	return strings.NewReplacer("\\", "\\\\", " ", "\\x20", "\t", "\\t").Replace(value)
}
