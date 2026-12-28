//go:build windows

package signal

import (
	"os"
	"os/signal"
)

func registerSignals(signals chan<- os.Signal) func() {
	signal.Notify(signals, os.Interrupt)
	return func() { signal.Stop(signals) }
}

func classify(received os.Signal) action {
	if received == os.Interrupt {
		return actionShutdown
	}
	return actionIgnore
}
