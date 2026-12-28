package signal

import (
	"context"
	"os"
	"sync"
)

// Callbacks handle operational signals that do not stop the server.
type Callbacks struct {
	ReopenLogs func()
	DumpStatus func()
}

type action uint8

const (
	actionIgnore action = iota
	actionShutdown
	actionReopenLogs
	actionDumpStatus
)

// NotifyContext cancels when a graceful shutdown signal or parent cancellation occurs.
func NotifyContext(parent context.Context, callbacks Callbacks) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	signals := make(chan os.Signal, 1)
	stopSignals := registerSignals(signals)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		watch(ctx, cancel, signals, callbacks)
	}()

	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			stopSignals()
			cancel()
			<-finished
		})
	}
}

func watch(ctx context.Context, cancel context.CancelFunc, signals <-chan os.Signal, callbacks Callbacks) {
	for {
		select {
		case <-ctx.Done():
			return
		case received, ok := <-signals:
			if !ok {
				return
			}
			switch classify(received) {
			case actionShutdown:
				cancel()
				return
			case actionReopenLogs:
				if callbacks.ReopenLogs != nil {
					callbacks.ReopenLogs()
				}
			case actionDumpStatus:
				if callbacks.DumpStatus != nil {
					callbacks.DumpStatus()
				}
			}
		}
	}
}
