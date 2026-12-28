//go:build !windows

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func replaceBinary(currentPath, newBinaryPath string) error {
	info, err := os.Stat(currentPath)
	if err != nil {
		return fmt.Errorf("stat current executable: %w", err)
	}
	if err := os.Chmod(newBinaryPath, info.Mode().Perm()); err != nil {
		return fmt.Errorf("set replacement permissions: %w", err)
	}
	if err := os.Rename(newBinaryPath, currentPath); err != nil {
		return fmt.Errorf("replace executable: %w", err)
	}
	if directory, err := os.Open(filepath.Dir(currentPath)); err == nil {
		defer func() { _ = directory.Close() }()
		_ = directory.Sync()
	}
	return nil
}

func restartSelf() error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve updated executable: %w", err)
	}
	args := append([]string{executable}, os.Args[1:]...)
	return syscall.Exec(executable, args, os.Environ())
}

func restartSelfWithEnvironment(key, value string) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve updated executable: %w", err)
	}
	environment := make([]string, 0, len(os.Environ())+1)
	for _, item := range os.Environ() {
		name, _, _ := strings.Cut(item, "=")
		if name != key {
			environment = append(environment, item)
		}
	}
	environment = append(environment, key+"="+value)
	args := append([]string{executable}, os.Args[1:]...)
	return syscall.Exec(executable, args, environment)
}
