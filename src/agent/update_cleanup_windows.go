//go:build windows

package main

import (
	"os"
)

func cleanupOldBinary() {
	if executable, err := os.Executable(); err == nil {
		_ = os.Remove(executable + ".old")
	}
}
