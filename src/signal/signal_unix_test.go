//go:build !windows

package signal

import (
	"context"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestWatchHandlesUnixOperationalSignals(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 3)
	reopened := make(chan struct{}, 1)
	dumped := make(chan struct{}, 1)
	finished := make(chan struct{})
	go func() {
		watch(ctx, cancel, signals, Callbacks{
			ReopenLogs: func() { reopened <- struct{}{} },
			DumpStatus: func() { dumped <- struct{}{} },
		})
		close(finished)
	}()
	signals <- syscall.SIGUSR1
	signals <- syscall.SIGUSR2
	awaitSignalAction(t, reopened)
	awaitSignalAction(t, dumped)
	signals <- syscall.SIGQUIT
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("SIGQUIT did not request graceful shutdown")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("signal watcher did not stop after SIGQUIT")
	}
}

func TestClassifyLinuxDockerStopSignalOnlyOnLinux(t *testing.T) {
	if runtime.GOOS == "linux" && classify(syscall.Signal(37)) != actionShutdown {
		t.Fatal("Linux signal 37 was not classified as graceful shutdown")
	}
	if runtime.GOOS != "linux" && classify(syscall.Signal(37)) != actionIgnore {
		t.Fatal("signal 37 was treated as a shutdown signal outside Linux")
	}
}

func awaitSignalAction(t *testing.T, action <-chan struct{}) {
	t.Helper()
	select {
	case <-action:
	case <-time.After(time.Second):
		t.Fatal("signal action did not run")
	}
}
