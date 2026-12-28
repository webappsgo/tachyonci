//go:build !windows

package cli

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/webappsgo/tachyonci/src/paths"
)

func consumeWindowsUpdateAttempt(string) string { return "" }

func removeUpdateAttemptMarkers(string) error { return nil }

func preserveBackupSecurity(string, string) error { return nil }

func validatePendingUpdateSecurity(_ string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return errors.New("unsafe file type or permissions")
	}
	return nil
}

func setPendingUpdateOwner(string) error { return nil }

func validUpdateAttempt(record pendingUpdate, attempt string) bool {
	return attempt != "" && attempt == record.AttemptedVersion
}

func startRecoveredService() error { return nil }

func openStagedBinaryNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open staged binary without following symlinks: %w", err)
	}
	return os.NewFile(uintptr(fd), path), nil
}

func verifyStagedOwner(file *os.File) error {
	account, err := user.Lookup(strings.ToLower(paths.InternalName))
	if err != nil {
		return fmt.Errorf("look up service account for staged update: %w", err)
	}
	stat, ok := fileStat(file)
	if !ok || fmt.Sprint(stat.Uid) != account.Uid {
		return errors.New("staged update is not owned by the service account")
	}
	return nil
}

func restorePreviousBinary(current, previous, _ string) error {
	if err := os.Rename(previous, current); err != nil {
		return err
	}
	if directory, err := os.Open(filepath.Dir(current)); err == nil {
		defer func() { _ = directory.Close() }()
		if err := directory.Sync(); err != nil {
			return err
		}
	} else {
		return err
	}
	return nil
}

func fileStat(file *os.File) (*syscall.Stat_t, bool) {
	info, err := file.Stat()
	if err != nil {
		return nil, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return stat, ok
}
