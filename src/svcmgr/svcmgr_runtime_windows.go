//go:build windows

package svcmgr

import (
	"context"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/webappsgo/tachyonci/src/paths"
)

func FreezeServerPaths() {}

func RunWindowsService(run func(context.Context) error) (bool, error) {
	service, err := svc.IsWindowsService()
	if err != nil {
		return false, err
	}
	if !service {
		return false, nil
	}
	return true, svc.Run(paths.InternalName, &windowsServiceHandler{run: run})
}

type windowsServiceHandler struct{ run func(context.Context) error }

func (h *windowsServiceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	statuses <- svc.Status{State: svc.StartPending}
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { done <- h.run(ctx) }()
	statuses <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case err := <-done:
			if err != nil {
				return false, 1
			}
			return false, 0
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				statuses <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				statuses <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case err := <-done:
					if err != nil {
						return false, 1
					}
					return false, 0
				case <-time.After(30 * time.Second):
					return false, 1
				}
			default:
				return false, 2
			}
		}
	}
}
