//go:build windows

package tor

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func reapStaleTor(pidPath, torrc string) (bool, error) {
	data, err := os.ReadFile(pidPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid < 2 {
		return false, fmt.Errorf("invalid Tor pid file %s", pidPath)
	}
	commandLine, err := windowsProcessCommandLine(pid)
	if err != nil {
		return false, nil
	}
	if !managedTorCommand(commandLine, torrc) {
		return false, nil
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return false, nil
	}
	if err = process.Kill(); err != nil {
		return false, err
	}
	done := make(chan struct{})
	go func() { _, _ = process.Wait(); close(done) }()
	select {
	case <-done:
		return true, nil
	case <-time.After(10 * time.Second):
		return false, fmt.Errorf("Tor process %d did not exit after termination", pid)
	}
}

func windowsProcessCommandLine(pid int) (string, error) {
	script := "$p=Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -eq [int]$args[0] }; if ($p) { $p.CommandLine }"
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script, strconv.Itoa(pid)).Output()
	return strings.TrimSpace(string(out)), err
}

func managedTorCommand(commandLine, torrc string) bool {
	fields := strings.Fields(commandLine)
	if len(fields) == 0 {
		return false
	}
	lower := strings.ToLower(commandLine)
	base := strings.ToLower(filepath.Base(fields[0]))
	if base != "tor.exe" && base != "tor" {
		return false
	}
	return strings.Contains(lower, strings.ToLower(torrc))
}
