//go:build windows

package backup

import (
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// VolumeBytes returns the total capacity of the filesystem containing path.
func VolumeBytes(path string) (int64, error) {
	for current := filepath.Clean(path); ; current = filepath.Dir(current) {
		wide, err := windows.UTF16PtrFromString(current)
		if err == nil {
			var available, total, free uint64
			err = windows.GetDiskFreeSpaceEx(wide, &available, &total, &free)
			if err == nil {
				return int64(total), nil
			}
		}
		if current == filepath.Dir(current) {
			return 0, fmt.Errorf("stat backup filesystem: %w", err)
		}
	}
}

// VolumeSpace returns total and currently available bytes for path's filesystem.
func VolumeSpace(path string) (int64, int64, error) {
	for current := filepath.Clean(path); ; current = filepath.Dir(current) {
		wide, err := windows.UTF16PtrFromString(current)
		if err == nil {
			var available, total, free uint64
			err = windows.GetDiskFreeSpaceEx(wide, &available, &total, &free)
			if err == nil {
				return int64(total), int64(available), nil
			}
		}
		if current == filepath.Dir(current) {
			return 0, 0, fmt.Errorf("stat filesystem space: %w", err)
		}
	}
}

// VolumeID returns a stable process-independent identifier for the filesystem
// containing path, suitable for notification deduplication.
func VolumeID(path string) (string, error) {
	volume := filepath.VolumeName(filepath.Clean(path))
	if volume == "" {
		return "", fmt.Errorf("identify filesystem: path has no volume name")
	}
	return strings.ToLower(volume), nil
}
