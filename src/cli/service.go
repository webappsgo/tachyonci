package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/webappsgo/tachyonci/src/svcmgr"
)

// StartedElevated reports whether startup began with host-management rights.
func StartedElevated() bool { return svcmgr.StartedElevated() }

// HandleService adapts the command-line name to the service-management package.
func HandleService(command string) error {
	normalized := strings.ToLower(strings.TrimSpace(command))
	if strings.TrimLeft(normalized, "-") != "" {
		switch strings.TrimLeft(normalized, "-") {
		case "help", "install", "uninstall", "disable", "start", "stop", "restart", "reload":
		default:
			return NewUsageError(fmt.Errorf("unknown service command: %s", command))
		}
	}
	return svcmgr.HandleService(command, BinaryName())
}

func isElevated() bool        { return svcmgr.IsElevated() }
func isServiceIdentity() bool { return svcmgr.IsServiceIdentity() }

func PrepareServerRuntime() error { return svcmgr.PrepareServerRuntime() }
func FreezeServerPaths()          { svcmgr.FreezeServerPaths() }
func DropServerPrivileges() error { return svcmgr.DropServerPrivileges() }
func VerifyBackupWritable() error { return svcmgr.VerifyBackupWritable() }

func RunWindowsService(run func(context.Context) error) (bool, error) {
	return svcmgr.RunWindowsService(run)
}
