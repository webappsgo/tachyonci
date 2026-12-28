//go:build windows

package paths

import (
	"errors"

	"golang.org/x/sys/windows"
)

func processIsAlive(pid int) (bool, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err == nil {
		if closeErr := windows.CloseHandle(handle); closeErr != nil {
			return false, closeErr
		}
		return true, nil
	}
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return false, nil
	}
	return false, err
}
