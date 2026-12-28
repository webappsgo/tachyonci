//go:build !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris && !windows

package paths

import "errors"

func processIsAlive(int) (bool, error) {
	return false, errors.New("process liveness checks are unsupported on this platform")
}
