//go:build windows

package main

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sys/windows/svc"
)

type agentServiceHandler struct{ run func(context.Context) error }

func runAsService(run func(context.Context) error) (bool, error) {
	service, err := svc.IsWindowsService()
	if err != nil || !service {
		return false, err
	}
	return true, svc.Run("tachyonci-agent", agentServiceHandler{run: run})
}

func (h agentServiceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	statuses <- svc.Status{State: svc.StartPending}
	statuses <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				statuses <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				statuses <- svc.Status{State: svc.StopPending, WaitHint: uint32((30 * time.Second).Milliseconds())}
				cancel()
				err := <-done
				var restart restartRequired
				if errors.As(err, &restart) {
					return false, 75
				}
				if err != nil {
					return false, 1
				}
				statuses <- svc.Status{State: svc.Stopped}
				return false, 0
			}
		case err := <-done:
			cancel()
			statuses <- svc.Status{State: svc.Stopped}
			var restart restartRequired
			if errors.As(err, &restart) {
				return false, 75
			}
			if err != nil {
				return false, 1
			}
			return false, 0
		}
	}
}
