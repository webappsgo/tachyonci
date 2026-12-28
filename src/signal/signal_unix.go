//go:build !windows

package signal

import (
	"os"
	"os/signal"
	"runtime"
	"syscall"
)

func registerSignals(signals chan<- os.Signal) func() {
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2)
	if runtime.GOOS == "linux" {
		signal.Notify(signals, syscall.Signal(37))
	}
	signal.Ignore(syscall.SIGHUP)
	return func() { signal.Stop(signals) }
}

func classify(received os.Signal) action {
	switch received {
	case syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT:
		return actionShutdown
	case syscall.SIGUSR1:
		return actionReopenLogs
	case syscall.SIGUSR2:
		return actionDumpStatus
	}
	if runtime.GOOS == "linux" && received == syscall.Signal(37) {
		return actionShutdown
	}
	return actionIgnore
}
