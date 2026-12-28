package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

type pendingUpdate struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	InstallPath      string `json:"install_path"`
	Attempt          string `json:"attempt,omitempty"`
}

func updateAttemptEnv() string { return strings.ToUpper(paths.ProjectName) + "_UPDATE_ATTEMPT" }

// UpdateAttemptVersion is non-empty only in the child started by the updater.
func UpdateAttemptVersion() string {
	environmentAttempt := os.Getenv(updateAttemptEnv())
	if attempt := consumeWindowsUpdateAttempt(config.Version()); attempt != "" {
		return attempt
	}
	return environmentAttempt
}

// RestartUpdatedCandidate re-executes the replacement with its private attempt marker.
func RestartUpdatedCandidate() error {
	record, exists, err := readPendingUpdate()
	if err != nil {
		return err
	}
	if !exists {
		return errors.New("pending update record is missing")
	}
	return restartSelfWithEnvironment(updateAttemptEnv(), record.AttemptedVersion)
}

func pendingUpdatePathFor(current string) string { return current + ".update-pending.json" }

func currentBinaryPath() (string, error) {
	current, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve current executable: %w", err)
	}
	current, err = filepath.Abs(current)
	if err != nil {
		return "", fmt.Errorf("resolve absolute executable path: %w", err)
	}
	current, err = filepath.EvalSymlinks(current)
	if err != nil {
		return "", fmt.Errorf("resolve executable symlink: %w", err)
	}
	return current, nil
}

func readPendingUpdate() (pendingUpdate, bool, error) {
	current, err := currentBinaryPath()
	if err != nil {
		return pendingUpdate{}, false, err
	}
	return readPendingUpdateAt(current)
}

func readPendingUpdateAt(current string) (pendingUpdate, bool, error) {
	path := pendingUpdatePathFor(current)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return pendingUpdate{}, false, nil
	}
	if err != nil {
		return pendingUpdate{}, false, fmt.Errorf("inspect pending update record: %w", err)
	}
	if err := validatePendingUpdateSecurity(path, info); err != nil {
		return pendingUpdate{}, false, fmt.Errorf("pending update record is unsafe: %w", err)
	}
	file, err := os.Open(path)
	if err != nil {
		return pendingUpdate{}, false, fmt.Errorf("open pending update record: %w", err)
	}
	defer func() { _ = file.Close() }()
	var record pendingUpdate
	if err := json.NewDecoder(io.LimitReader(file, 16<<10)).Decode(&record); err != nil {
		return pendingUpdate{}, false, fmt.Errorf("decode pending update record: %w", err)
	}
	if record.PreviousVersion == "" || record.AttemptedVersion == "" || record.InstallPath != current {
		return pendingUpdate{}, false, errors.New("pending update record does not match the installed binary")
	}
	return record, true, nil
}

func writePendingUpdate(record pendingUpdate) error {
	return writePendingUpdateAt(record, record.InstallPath)
}

func writePendingUpdateAt(record pendingUpdate, current string) error {
	path := pendingUpdatePathFor(current)
	if _, err := os.Lstat(path); err == nil {
		return errors.New("a pending update record already exists")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect existing pending update record: %w", err)
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err := atomicWritePrivate(path, append(data, '\n')); err != nil {
		return err
	}
	if err := setPendingUpdateOwner(path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("set pending update record owner: %w", err)
	}
	return nil
}

func removePendingUpdate() error {
	current, err := currentBinaryPath()
	if err != nil {
		return err
	}
	return removePendingUpdateAt(current)
}

func removePendingUpdateAt(current string) error {
	path := pendingUpdatePathFor(current)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func updateReadyPath(version string) (string, error) {
	if version == "" || filepath.Base(version) != version || strings.ContainsAny(version, `/\\`) {
		return "", errors.New("invalid update version for readiness marker")
	}
	return filepath.Join(paths.DataDir(), "update", version+".ready"), nil
}

// MarkUpdateReady records that a pending update served a successful local health check.
func MarkUpdateReady(version string) error {
	path, err := updateReadyPath(version)
	if err != nil {
		return err
	}
	return atomicWritePrivate(path, []byte(version+"\n"))
}

func clearUpdateReadyMarker(version string) error {
	path, err := updateReadyPath(version)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// RecoverPendingUpdate finalizes a ready candidate or restores its prior binary.
func RecoverPendingUpdate(startedElevated bool) (bool, error) {
	return RecoverPendingUpdateWithAttempt(startedElevated, UpdateAttemptVersion())
}

// RecoverPendingUpdateWithAttempt recovers using the attempt captured before startup recovery.
func RecoverPendingUpdateWithAttempt(startedElevated bool, attempt string) (bool, error) {
	current, err := currentBinaryPath()
	if err != nil {
		return false, err
	}
	return recoverPendingUpdateAt(startedElevated, attempt, current)
}

func recoverPendingUpdateAt(startedElevated bool, attempt, current string) (bool, error) {
	record, exists, err := readPendingUpdateAt(current)
	if err != nil || !exists || !startedElevated {
		return false, err
	}
	if validUpdateAttempt(record, attempt) {
		return false, nil
	}
	readyPath, err := updateReadyPath(record.AttemptedVersion)
	if err != nil {
		return false, err
	}
	readyInfo, readyErr := os.Lstat(readyPath)
	if readyErr == nil && readyInfo.Mode()&os.ModeSymlink == 0 && readyInfo.Mode().IsRegular() {
		if err := os.Remove(readyPath); err != nil {
			return false, fmt.Errorf("remove finalized update marker: %w", err)
		}
		if err := os.Remove(record.InstallPath + ".previous"); err != nil && !os.IsNotExist(err) {
			return false, fmt.Errorf("remove finalized previous binary: %w", err)
		}
		if err := removePendingUpdateAt(current); err != nil {
			return false, fmt.Errorf("remove finalized pending record: %w", err)
		}
		if err := removeUpdateAttemptMarkers(record.AttemptedVersion); err != nil {
			return false, fmt.Errorf("remove finalized update attempt markers: %w", err)
		}
		return true, nil
	}
	if readyErr != nil && !os.IsNotExist(readyErr) {
		return false, fmt.Errorf("inspect update readiness marker: %w", readyErr)
	}
	previous := record.InstallPath + ".previous"
	previousInfo, err := os.Lstat(previous)
	if err != nil || previousInfo.Mode()&os.ModeSymlink != 0 || !previousInfo.Mode().IsRegular() {
		return false, errors.New("pending update backup is missing or unsafe; refusing startup")
	}
	if err := restorePreviousBinary(record.InstallPath, previous, record.AttemptedVersion); err != nil {
		return false, fmt.Errorf("restore previous binary after failed update: %w", err)
	}
	if err := removePendingUpdateAt(current); err != nil {
		return false, fmt.Errorf("remove rolled-back pending record: %w", err)
	}
	if err := removeUpdateAttemptMarkers(record.AttemptedVersion); err != nil {
		return false, fmt.Errorf("remove rolled-back update attempt markers: %w", err)
	}
	if err := startRecoveredService(); err != nil {
		return false, fmt.Errorf("start restored service: %w", err)
	}
	return true, fmt.Errorf("update %s failed readiness; restored version %s", record.AttemptedVersion, record.PreviousVersion)
}

func preserveCurrentBinary(current string, info os.FileInfo) error {
	previous := current + ".previous"
	if _, err := os.Lstat(previous); err == nil {
		return errors.New("previous update backup exists without finalized pending state")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect previous update backup: %w", err)
	}
	source, err := os.Open(current)
	if err != nil {
		return fmt.Errorf("open current executable for backup: %w", err)
	}
	defer func() { _ = source.Close() }()
	destination, err := os.OpenFile(previous, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
	if err != nil {
		return fmt.Errorf("create previous executable backup: %w", err)
	}
	if _, err := io.Copy(destination, source); err != nil {
		_ = destination.Close()
		_ = os.Remove(previous)
		return fmt.Errorf("copy previous executable: %w", err)
	}
	if err := destination.Sync(); err != nil {
		_ = destination.Close()
		_ = os.Remove(previous)
		return fmt.Errorf("sync previous executable: %w", err)
	}
	if err := destination.Close(); err != nil {
		_ = os.Remove(previous)
		return fmt.Errorf("close previous executable: %w", err)
	}
	if err := os.Chmod(previous, info.Mode().Perm()); err != nil {
		_ = os.Remove(previous)
		return fmt.Errorf("set previous executable permissions: %w", err)
	}
	if err := preserveBackupSecurity(current, previous); err != nil {
		_ = os.Remove(previous)
		return fmt.Errorf("preserve previous executable security: %w", err)
	}
	return nil
}

func openStagedBinary(path string) (*os.File, error) {
	file, err := openStagedBinaryNoFollow(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("staged update is not a regular file")
	}
	if err := verifyStagedOwner(file); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
