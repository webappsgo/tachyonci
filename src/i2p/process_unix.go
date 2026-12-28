//go:build !windows

package i2p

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

func terminateProcess(cmd *exec.Cmd) error { return cmd.Process.Signal(syscall.SIGTERM) }

func reapStaleI2PD(pidFile, confPath string) error {
	b, err := os.ReadFile(pidFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid < 2 {
		return fmt.Errorf("invalid stale i2pd pid file %s", pidFile)
	}
	probe := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "args=")
	name, err := probe.Output()
	if err != nil {
		return nil
	}
	if !managedI2PDCommand(string(name), confPath) {
		return nil
	}
	if err = syscall.Kill(pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return syscall.Kill(pid, syscall.SIGKILL)
}

func managedI2PDCommand(commandLine, confPath string) bool {
	fields := strings.Fields(commandLine)
	if len(fields) == 0 || filepath.Base(fields[0]) != "i2pd" {
		return false
	}
	for i := 1; i+1 < len(fields); i++ {
		if fields[i] == "--conf" && filepath.Clean(fields[i+1]) == filepath.Clean(confPath) {
			return true
		}
	}
	return false
}
