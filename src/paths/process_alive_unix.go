//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package paths

import (
	"errors"
	"syscall"
)

func processIsAlive(pid int) (bool, error) {
	err := syscall.Kill(pid, 0)
	if err == nil || errors.Is(err, syscall.EPERM) {
		return true, nil
	}
	if errors.Is(err, syscall.ESRCH) {
		return false, nil
	}
	return false, err
}
