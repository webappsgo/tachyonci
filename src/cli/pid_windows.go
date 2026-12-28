//go:build windows

package cli

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

const windowsProcessStillActive = 259

func openPIDProcess(pid int) (windows.Handle, error) {
	return windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
}

func isProcessRunning(pid int) bool {
	handle, err := openPIDProcess(pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(handle)
	var exitCode uint32
	return windows.GetExitCodeProcess(handle, &exitCode) == nil && exitCode == windowsProcessStillActive
}

func isOurProcess(pid int) bool {
	handle, err := openPIDProcess(pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(handle)
	var buffer [windows.MAX_PATH]uint16
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(handle, 0, &buffer[0], &size); err != nil {
		return false
	}
	executable, err := os.Executable()
	if err != nil {
		executable = os.Args[0]
	}
	return strings.EqualFold(filepath.Base(windows.UTF16ToString(buffer[:size])), filepath.Base(executable))
}
