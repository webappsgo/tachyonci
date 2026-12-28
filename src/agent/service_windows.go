//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func windowsServiceAction(action string) error {
	const name = "tachyonci-agent"
	switch action {
	case "install":
		binary, err := os.Executable()
		if err != nil {
			return err
		}
		binPath := strconv.Quote(binary)
		for _, key := range []string{"CONFIG_DIR", "DATA_DIR", "LOG_DIR"} {
			if value := os.Getenv(key); value != "" {
				binPath += " --" + strings.ToLower(strings.TrimSuffix(key, "_DIR")) + " " + strconv.Quote(value)
			}
		}
		if err := runSystemCommand("sc.exe", "create", name, "binPath=", binPath, "start=", "auto"); err != nil {
			return err
		}
		_ = runSystemCommand("sc.exe", "failure", name, "reset=", "0", "actions=", "restart/5000")
		return runSystemCommand("sc.exe", "start", name)
	case "uninstall":
		_ = runSystemCommand("sc.exe", "stop", name)
		return runSystemCommand("sc.exe", "delete", name)
	case "status":
		output, err := exec.Command("sc.exe", "query", name).CombinedOutput()
		if err != nil {
			return fmt.Errorf("query agent service: %w", err)
		}
		fmt.Print(string(output))
		return nil
	case "start", "stop", "restart":
		if action == "restart" {
			_ = runSystemCommand("sc.exe", "stop", name)
			action = "start"
		}
		return runSystemCommand("sc.exe", action, name)
	default:
		return fmt.Errorf("unsupported Windows service operation %q", action)
	}
}
