//go:build windows

package signal

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestWatchHandlesWindowsInterrupt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 1)
	finished := make(chan struct{})
	go func() {
		watch(ctx, cancel, signals, Callbacks{})
		close(finished)
	}()
	signals <- os.Interrupt
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("interrupt did not request graceful shutdown")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("signal watcher did not stop after interrupt")
	}
}
