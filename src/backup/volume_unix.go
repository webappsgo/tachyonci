//go:build linux || darwin || freebsd

package backup

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// VolumeBytes returns the total capacity of the filesystem containing path.
func VolumeBytes(path string) (int64, error) {
	for current := filepath.Clean(path); ; current = filepath.Dir(current) {
		var stat unix.Statfs_t
		if err := unix.Statfs(current, &stat); err == nil {
			return int64(stat.Blocks) * int64(stat.Bsize), nil
		} else if current == filepath.Dir(current) {
			return 0, fmt.Errorf("stat backup filesystem: %w", err)
		}
	}
}

// VolumeSpace returns total and currently available bytes for path's filesystem.
func VolumeSpace(path string) (int64, int64, error) {
	for current := filepath.Clean(path); ; current = filepath.Dir(current) {
		var stat unix.Statfs_t
		if err := unix.Statfs(current, &stat); err == nil {
			return int64(stat.Blocks) * int64(stat.Bsize), int64(stat.Bavail) * int64(stat.Bsize), nil
		} else if current == filepath.Dir(current) {
			return 0, 0, fmt.Errorf("stat filesystem space: %w", err)
		}
	}
}

// VolumeID returns a stable process-independent identifier for the filesystem
// containing path, suitable for notification deduplication.
func VolumeID(path string) (string, error) {
	for current := filepath.Clean(path); ; current = filepath.Dir(current) {
		var stat unix.Stat_t
		if err := unix.Stat(current, &stat); err == nil {
			return fmt.Sprintf("dev:%d", stat.Dev), nil
		} else if current == filepath.Dir(current) {
			return "", fmt.Errorf("identify filesystem: %w", err)
		}
	}
}
