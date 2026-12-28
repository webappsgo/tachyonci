package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func scanProcessReferences(directory string) (bool, error) {
	if runtime.GOOS != "linux" {
		return false, fmt.Errorf("process reference scanning is unsupported on %s", runtime.GOOS)
	}
	return scanProcessReferencesAt("/proc", directory)
}

func scanProcessReferencesAt(procRoot, directory string) (bool, error) {
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return false, fmt.Errorf("resolve candidate run directory: %w", err)
	}
	candidate, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return false, fmt.Errorf("resolve candidate run directory links: %w", err)
	}
	referencesCandidate := func(value string) bool {
		return referencesRunPath(value, candidate) || referencesRunPath(value, absolute)
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return false, fmt.Errorf("read process table %s: %w", procRoot, err)
	}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil || !entry.IsDir() {
			continue
		}
		processDir := filepath.Join(procRoot, entry.Name())
		cwd, err := os.Readlink(filepath.Join(processDir, "cwd"))
		if err == nil && referencesCandidate(cwd) {
			return true, nil
		} else if err != nil && !processVanished(err) {
			return false, fmt.Errorf("inspect process %s working directory: %w", entry.Name(), err)
		}
		for _, filename := range []string{"cmdline", "environ"} {
			data, err := os.ReadFile(filepath.Join(processDir, filename))
			if err != nil {
				if processVanished(err) {
					continue
				}
				return false, fmt.Errorf("inspect process %s %s: %w", entry.Name(), filename, err)
			}
			if referencesCandidate(string(data)) {
				return true, nil
			}
		}
		fds := filepath.Join(processDir, "fd")
		fdEntries, err := os.ReadDir(fds)
		if err != nil {
			if processVanished(err) {
				continue
			}
			return false, fmt.Errorf("inspect process %s file descriptors: %w", entry.Name(), err)
		}
		for _, fd := range fdEntries {
			target, err := os.Readlink(filepath.Join(fds, fd.Name()))
			if err != nil {
				if processVanished(err) {
					continue
				}
				return false, fmt.Errorf("inspect process %s file descriptor %s: %w", entry.Name(), fd.Name(), err)
			}
			if referencesCandidate(target) {
				return true, nil
			}
		}
	}
	return false, nil
}

func processVanished(err error) bool {
	return errors.Is(err, os.ErrNotExist)
}

func referencesRunPath(value, candidate string) bool {
	for _, token := range strings.Split(value, "\x00") {
		start := 0
		for start < len(token) {
			index := strings.Index(token[start:], candidate)
			if index < 0 {
				break
			}
			index += start
			end := index + len(candidate)
			leftOK := index == 0 || pathTokenBoundary(token[index-1])
			rightOK := end == len(token) || pathTokenBoundary(token[end]) || token[end] == filepath.Separator
			if leftOK && rightOK {
				return true
			}
			start = end
		}
	}
	return false
}

func pathTokenBoundary(value byte) bool {
	switch value {
	case ' ', '\t', '\n', '\r', '=', ':', ',', ';', '\'', '"', '(', '[', '{':
		return true
	default:
		return false
	}
}
