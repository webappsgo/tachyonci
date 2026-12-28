//go:build darwin

package main

import (
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const agentLaunchdPlist = "/Library/LaunchDaemons/io.github.casapps.tachyonci-agent.plist"

func darwinServiceAction(action string) error {
	label := "io.github.casapps.tachyonci-agent"
	switch action {
	case "install":
		binary, err := os.Executable()
		if err != nil {
			return err
		}
		var env strings.Builder
		for _, key := range []string{"CONFIG_DIR", "DATA_DIR", "LOG_DIR"} {
			if value := os.Getenv(key); value != "" {
				fmt.Fprintf(&env, "<key>%s</key><string>%s</string>", key, xmlEscape(value))
			}
		}
		content := fmt.Sprintf("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>Label</key><string>%s</string><key>ProgramArguments</key><array><string>%s</string></array><key>EnvironmentVariables</key><dict>%s</dict><key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>", xmlEscape(label), xmlEscape(binary), env.String())
		if err := os.MkdirAll(filepath.Dir(agentLaunchdPlist), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(agentLaunchdPlist, []byte(content), 0o644); err != nil {
			return err
		}
		return runSystemCommand("launchctl", "bootstrap", "system", agentLaunchdPlist)
	case "uninstall":
		_ = runSystemCommand("launchctl", "bootout", "system/"+label)
		if err := os.Remove(agentLaunchdPlist); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	case "status":
		return runSystemCommand("launchctl", "print", "system/"+label)
	case "start", "restart":
		return runSystemCommand("launchctl", "kickstart", "-k", "system/"+label)
	case "stop":
		return runSystemCommand("launchctl", "kill", "SIGTERM", "system/"+label)
	default:
		return fmt.Errorf("unsupported launchd operation %q", action)
	}
}

func xmlEscape(value string) string {
	var output strings.Builder
	_ = xml.EscapeText(&output, []byte(value))
	return output.String()
}
