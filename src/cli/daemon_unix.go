//go:build !windows

package cli

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// DaemonizeIfRequested re-executes the process in a detached session when
// requested. It returns true only in the parent that should exit.
func DaemonizeIfRequested(requested bool) (bool, error) {
	if !requested || IsContainer() || os.Getenv("_DAEMON_CHILD") != "" || os.Getppid() == 1 {
		return false, nil
	}
	executable, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("resolve executable path: %w", err)
	}
	command := exec.Command(executable, filterDaemonFlag(os.Args[1:])...)
	command.Env = daemonChildEnvironment(os.Environ())
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := command.Start(); err != nil {
		return false, fmt.Errorf("start detached child: %w", err)
	}
	_, _ = fmt.Fprintf(os.Stdout, "Daemon started with PID %d\n", command.Process.Pid)
	return true, nil
}

func filterDaemonFlag(args []string) []string {
	filtered := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == "--daemon" || arg == "-daemon" || arg == "--daemon=true" || arg == "-daemon=true" {
			continue
		}
		filtered = append(filtered, arg)
	}
	return filtered
}

func daemonChildEnvironment(environment []string) []string {
	filtered := make([]string, 0, len(environment)+1)
	for _, value := range environment {
		if strings.HasPrefix(value, "_DAEMON_CHILD=") {
			continue
		}
		filtered = append(filtered, value)
	}
	return append(filtered, "_DAEMON_CHILD=1")
}
