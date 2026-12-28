package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/svcmgr"
)

// IsContainer reports whether this process runs in an application container
// whose PIDs are scoped to a container runtime.
func IsContainer() bool {
	return svcmgr.IsContainer()
}

// CheckPIDFile returns whether the recorded process is this binary. Stale,
// corrupt, and PID-reused files are removed before allowing a new start.
func CheckPIDFile(pidPath string) (bool, int, error) {
	data, err := os.ReadFile(pidPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("read PID file %s: %w", pidPath, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 || !isProcessRunning(pid) || !isOurProcess(pid) {
		if removeErr := os.Remove(pidPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return false, 0, fmt.Errorf("remove stale PID file %s: %w", pidPath, removeErr)
		}
		return false, 0, nil
	}
	return true, pid, nil
}

// WritePIDFile records this process after checking and removing stale state.
func WritePIDFile(pidPath string) error {
	return writePIDFile(pidPath, IsContainer())
}

func writePIDFile(pidPath string, inContainer bool) error {
	if inContainer {
		return nil
	}
	running, pid, err := CheckPIDFile(pidPath)
	if err != nil {
		return err
	}
	if running {
		return fmt.Errorf("already running (pid %d)", pid)
	}
	if err := os.MkdirAll(filepath.Dir(pidPath), 0o700); err != nil {
		return fmt.Errorf("create PID directory: %w", err)
	}
	mode := os.FileMode(0o600)
	if runtime.GOOS != "windows" && isElevated() {
		mode = 0o644
	}
	file, err := os.OpenFile(pidPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("PID file %s appeared during startup; another instance may be starting", pidPath)
		}
		return fmt.Errorf("create PID file %s: %w", pidPath, err)
	}
	if _, err := fmt.Fprintf(file, "%d\n", os.Getpid()); err != nil {
		_ = file.Close()
		_ = os.Remove(pidPath)
		return fmt.Errorf("write PID file %s: %w", pidPath, err)
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		_ = os.Remove(pidPath)
		return fmt.Errorf("set PID file permissions %s: %w", pidPath, err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(pidPath)
		return fmt.Errorf("close PID file %s: %w", pidPath, err)
	}
	return nil
}

// RemovePIDFile removes the file only while it still records this process.
func RemovePIDFile(pidPath string) error {
	return removePIDFile(pidPath, IsContainer())
}

func removePIDFile(pidPath string, inContainer bool) error {
	if inContainer {
		return nil
	}
	data, err := os.ReadFile(pidPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read PID file during shutdown: %w", err)
	}
	if strings.TrimSpace(string(data)) != strconv.Itoa(os.Getpid()) {
		return nil
	}
	if err := os.Remove(pidPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove PID file %s: %w", pidPath, err)
	}
	return nil
}
