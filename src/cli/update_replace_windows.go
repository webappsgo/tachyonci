//go:build windows

package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/webappsgo/tachyonci/src/svcmgr"
	"golang.org/x/sys/windows"
)

func replaceBinary(currentPath, newBinaryPath string) error {
	info, err := os.Stat(currentPath)
	if err != nil {
		return fmt.Errorf("stat installed executable: %w", err)
	}
	if err := preserveWindowsSecurity(currentPath, newBinaryPath); err != nil {
		return fmt.Errorf("preserve installed executable security: %w", err)
	}
	if err := os.Chmod(newBinaryPath, info.Mode().Perm()); err != nil {
		return fmt.Errorf("set replacement mode: %w", err)
	}
	record, exists, err := readPendingUpdateAt(currentPath)
	if err != nil || !exists {
		return errors.New("pending update record is unavailable for Windows handoff")
	}
	if err := writeWindowsUpdateAttempt(record); err != nil {
		return fmt.Errorf("prepare Windows attempt handoff: %w", err)
	}
	if err := svcmgr.StopInstalledServiceForUpdate(); err != nil {
		_ = removeUpdateAttemptMarkers(record.AttemptedVersion)
		return fmt.Errorf("stop installed service for update: %w", err)
	}
	if err := moveWindowsFile(newBinaryPath, currentPath, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		_ = removeUpdateAttemptMarkers(record.AttemptedVersion)
		_ = svcmgr.StartInstalledServiceForUpdate()
		return fmt.Errorf("replace installed executable: %w", err)
	}
	return nil
}

func restartSelf() error {
	if restarted, err := svcmgr.RestartInstalledService(); err != nil {
		return err
	} else if restarted {
		return nil
	}
	return startUpdatedProcess(nil)
}

func restartSelfWithEnvironment(key, value string) error {
	if key == "" || value == "" || !strings.EqualFold(key, updateAttemptEnv()) {
		return errors.New("invalid Windows update attempt environment")
	}
	if restarted, err := svcmgr.RestartInstalledService(); err != nil {
		return err
	} else if restarted {
		return nil
	}
	environment := make([]string, 0, len(os.Environ())+1)
	for _, item := range os.Environ() {
		name, _, _ := strings.Cut(item, "=")
		if !strings.EqualFold(name, key) {
			environment = append(environment, item)
		}
	}
	environment = append(environment, key+"="+value)
	return startUpdatedProcess(environment)
}

func startUpdatedProcess(environment []string) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve updated executable: %w", err)
	}
	command := exec.Command(executable, os.Args[1:]...)
	if environment != nil {
		command.Env = environment
	}
	if err := command.Start(); err != nil {
		return fmt.Errorf("start updated process: %w", err)
	}
	return command.Process.Release()
}

func moveWindowsFile(sourcePath, destinationPath string, flags uint32) error {
	source, err := windows.UTF16PtrFromString(filepath.Clean(sourcePath))
	if err != nil {
		return err
	}
	destination, err := windows.UTF16PtrFromString(filepath.Clean(destinationPath))
	if err != nil {
		return err
	}
	return windows.MoveFileEx(source, destination, flags)
}

func preserveWindowsSecurity(sourcePath, destinationPath string) error {
	source, err := windows.UTF16PtrFromString(sourcePath)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(source, windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	security, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := security.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := security.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(destinationPath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, owner, nil, dacl, nil)
}
