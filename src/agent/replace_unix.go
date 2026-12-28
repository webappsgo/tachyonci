//go:build !windows

package main

import (
	"fmt"
	"os"
)

func replaceBinary(currentPath, newPath string) error {
	info, err := os.Stat(currentPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(newPath, info.Mode().Perm()); err != nil {
		return err
	}
	if err := os.Rename(newPath, currentPath); err != nil {
		return fmt.Errorf("atomic replacement failed: %w", err)
	}
	return nil
}
