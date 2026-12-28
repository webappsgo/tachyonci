//go:build freebsd

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const agentRCFile = "/usr/local/etc/rc.d/tachyonci-agent"

func freeBSDServiceAction(action string) error {
	switch action {
	case "install":
		binary, err := os.Executable()
		if err != nil {
			return err
		}
		var env strings.Builder
		for _, key := range []string{"CONFIG_DIR", "DATA_DIR", "LOG_DIR"} {
			if value := os.Getenv(key); value != "" {
				fmt.Fprintf(&env, "%s=%s\nexport %s\n", key, shellQuote(value), key)
			}
		}
		content := fmt.Sprintf("#!/bin/sh\n# PROVIDE: tachyonci_agent\n# REQUIRE: NETWORKING\n. /etc/rc.subr\n%sname=tachyonci_agent\nrcvar=tachyonci_agent_enable\ncommand=%s\ncommand_background=yes\npidfile=/var/run/${name}.pid\nload_rc_config $name\n: ${tachyonci_agent_enable:=YES}\nrun_rc_command \"$1\"\n", env.String(), shellQuote(filepath.Clean(binary)))
		if err := os.WriteFile(agentRCFile, []byte(content), 0o755); err != nil {
			return err
		}
		if err := runSystemCommand("sysrc", "tachyonci_agent_enable=YES"); err != nil {
			return err
		}
		return runSystemCommand("service", "tachyonci_agent", "start")
	case "uninstall":
		_ = runSystemCommand("service", "tachyonci_agent", "stop")
		_ = runSystemCommand("sysrc", "-x", "tachyonci_agent_enable")
		return os.Remove(agentRCFile)
	default:
		return runSystemCommand("service", "tachyonci_agent", action)
	}
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }
