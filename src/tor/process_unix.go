//go:build !windows

package tor

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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
	output, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "args=").Output()
	if err != nil {
		return false, nil
	}
	if !managedTorCommand(string(output), torrc) {
		return false, nil
	}
	if err = syscall.Kill(pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return false, err
	}
	if waitTorExit(pid, 10*time.Second) {
		return true, nil
	}
	if err = syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return false, err
	}
	if !waitTorExit(pid, 5*time.Second) {
		return false, fmt.Errorf("tor process %d did not exit after SIGKILL", pid)
	}
	return true, nil
}

func managedTorCommand(commandLine, torrc string) bool {
	fields := strings.Fields(commandLine)
	if len(fields) < 3 || filepath.Base(fields[0]) != "tor" {
		return false
	}
	for i := 1; i+1 < len(fields); i++ {
		if fields[i] == "-f" && filepath.Clean(fields[i+1]) == filepath.Clean(torrc) {
			return true
		}
	}
	return false
}

func waitTorExit(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}
