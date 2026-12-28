//go:build windows

package i2p

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func setParentDeathSignal(*exec.Cmd)       {}
func terminateProcess(cmd *exec.Cmd) error { return cmd.Process.Kill() }
func reapStaleI2PD(pidPath, confPath string) error {
	b, e := os.ReadFile(pidPath)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	pid, e := strconv.Atoi(strings.TrimSpace(string(b)))
	if e != nil || pid < 2 {
		return fmt.Errorf("invalid i2pd pid file %s", pidPath)
	}
	command, e := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$p=Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -eq [int]$args[0] }; if ($p) { $p.CommandLine }", strconv.Itoa(pid)).Output()
	if e != nil || !managedI2PDCommand(string(command), confPath) {
		return nil
	}
	process, e := os.FindProcess(pid)
	if e != nil {
		return nil
	}
	if e = process.Kill(); e != nil {
		return e
	}
	done := make(chan struct{})
	go func() { _, _ = process.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-time.After(10 * time.Second):
		return fmt.Errorf("i2pd process %d did not exit after termination", pid)
	}
}

func managedI2PDCommand(commandLine, confPath string) bool {
	fields := strings.Fields(commandLine)
	if len(fields) == 0 {
		return false
	}
	base := strings.ToLower(filepath.Base(fields[0]))
	if base != "i2pd.exe" && base != "i2pd" {
		return false
	}
	return strings.Contains(strings.ToLower(commandLine), strings.ToLower(confPath))
}
