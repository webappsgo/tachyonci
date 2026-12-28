//go:build windows

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/svcmgr"
	"golang.org/x/sys/windows"
)

func updateAttemptMarker(version, suffix string) (string, error) {
	if version == "" || filepath.Base(version) != version || strings.ContainsAny(version, `/\\`) {
		return "", errors.New("invalid update version for attempt marker")
	}
	return filepath.Join(paths.DataDir(), "update", version+suffix), nil
}

func consumeWindowsUpdateAttempt(version string) string {
	if version == "" {
		return ""
	}
	current, err := currentBinaryPath()
	if err != nil {
		return ""
	}
	record, exists, err := readPendingUpdateAt(current)
	if err != nil || !exists || record.AttemptedVersion != version || record.Attempt != version {
		return ""
	}
	attempt, err := updateAttemptMarker(version, ".attempt")
	if err != nil {
		return ""
	}
	consumed, err := updateAttemptMarker(version, ".attempt.consumed")
	if err != nil {
		return ""
	}
	file, err := os.Open(attempt)
	if err != nil {
		return ""
	}
	body, readErr := io.ReadAll(io.LimitReader(file, 256))
	_ = file.Close()
	if readErr != nil || strings.TrimSpace(string(body)) != version {
		return ""
	}
	if err := os.Rename(attempt, consumed); err != nil {
		return ""
	}
	return version
}

func removeUpdateAttemptMarkers(version string) error {
	for _, suffix := range []string{".attempt", ".attempt.consumed"} {
		path, err := updateAttemptMarker(version, suffix)
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func writeWindowsUpdateAttempt(record pendingUpdate) error {
	current, exists, err := readPendingUpdateAt(record.InstallPath)
	if err != nil || !exists || current.AttemptedVersion != record.AttemptedVersion {
		return errors.New("pending update record changed before attempt handoff")
	}
	marker, err := updateAttemptMarker(record.AttemptedVersion, ".attempt")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.WriteString(record.AttemptedVersion + "\n"); err != nil {
		_ = file.Close()
		_ = os.Remove(marker)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(marker)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(marker)
		return err
	}
	sid, _, _, err := windows.LookupSID("", `NT SERVICE\`+paths.InternalName)
	if err != nil {
		_ = os.Remove(marker)
		return fmt.Errorf("look up service identity for update attempt marker: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(marker, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, sid, nil, nil, nil); err != nil {
		_ = os.Remove(marker)
		return fmt.Errorf("assign update attempt marker to service identity: %w", err)
	}
	record.Attempt = record.AttemptedVersion
	data, err := json.Marshal(record)
	if err != nil {
		_ = os.Remove(marker)
		return err
	}
	if err := os.WriteFile(pendingUpdatePathFor(record.InstallPath), append(data, '\n'), 0o600); err != nil {
		_ = os.Remove(marker)
		return fmt.Errorf("record Windows update attempt: %w", err)
	}
	return nil
}

func preserveBackupSecurity(source, destination string) error {
	return preserveWindowsSecurity(source, destination)
}

func validatePendingUpdateSecurity(path string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("unsafe file type")
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attributes, err := windows.GetFileAttributes(name)
	if err != nil {
		return err
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("pending update record is a reparse point")
	}
	security, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read pending update record owner: %w", err)
	}
	owner, _, err := security.Owner()
	if err != nil {
		return fmt.Errorf("read pending update record owner SID: %w", err)
	}
	administrators, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("resolve built-in Administrators SID: %w", err)
	}
	if owner == nil || !owner.Equals(administrators) {
		return errors.New("pending update record is not owned by BUILTIN\\Administrators")
	}
	return nil
}

func setPendingUpdateOwner(path string) error {
	administrators, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, administrators, nil, nil, nil)
}

func validUpdateAttempt(record pendingUpdate, attempt string) bool {
	return attempt != "" && attempt == record.AttemptedVersion && record.Attempt == attempt
}

func startRecoveredService() error { return svcmgr.StartInstalledServiceForUpdate() }

func openStagedBinaryNoFollow(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("staged update is a reparse point")
	}
	security, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("read staged update owner: %w", err)
	}
	owner, _, err := security.Owner()
	if err != nil {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("read staged update owner SID: %w", err)
	}
	serviceSID, _, _, err := windows.LookupSID("", `NT SERVICE\`+paths.InternalName)
	if err != nil || owner == nil || owner.String() != serviceSID.String() {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("staged update is not owned by the service account")
	}
	return os.NewFile(uintptr(handle), path), nil
}

func verifyStagedOwner(*os.File) error { return nil }

func restorePreviousBinary(current, previous, _ string) error {
	if err := svcmgr.StopInstalledServiceForUpdate(); err != nil {
		return fmt.Errorf("stop service before Windows rollback: %w", err)
	}
	failed := current + ".failed"
	if _, err := os.Lstat(failed); err == nil {
		return errors.New("failed update binary already exists; refusing to overwrite it")
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := moveWindowsFile(current, failed, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return fmt.Errorf("move failed candidate aside: %w", err)
	}
	if err := moveWindowsFile(previous, current, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		_ = moveWindowsFile(failed, current, windows.MOVEFILE_WRITE_THROUGH)
		return fmt.Errorf("restore previous executable: %w", err)
	}
	if err := os.Remove(failed); err != nil {
		return fmt.Errorf("remove failed candidate after rollback: %w", err)
	}
	return nil
}
