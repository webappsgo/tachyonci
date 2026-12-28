//go:build windows

package main

import (
	"fmt"
	"os"
)

func replaceBinary(currentPath, newPath string) error {
	oldPath := currentPath + ".old"
	_ = os.Remove(oldPath)
	if err := os.Rename(currentPath, oldPath); err != nil {
		return fmt.Errorf("move current agent binary: %w", err)
	}
	if err := os.Rename(newPath, currentPath); err != nil {
		_ = os.Rename(oldPath, currentPath)
		return fmt.Errorf("install replacement agent binary: %w", err)
	}
	return nil
}
