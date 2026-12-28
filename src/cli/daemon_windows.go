//go:build windows

package cli

import (
	"fmt"
	"os"
)

// DaemonizeIfRequested keeps Windows processes in the foreground because the
// service control manager owns background execution on that platform.
func DaemonizeIfRequested(requested bool) (bool, error) {
	if requested {
		_, _ = fmt.Fprintln(os.Stderr, "Warning: --daemon is not supported on Windows")
		_, _ = fmt.Fprintln(os.Stderr, "Use --service --install for Windows Service")
	}
	return false, nil
}
