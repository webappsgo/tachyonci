package backup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
)

var ErrNoBackupArchives = errors.New("no backup archives found")

type VerificationResult struct {
	Filename   string   `json:"filename"`
	AppVersion string   `json:"app_version,omitempty"`
	Verified   bool     `json:"verified"`
	Reason     string   `json:"reason,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
}

func SelectVerificationSet(directory, named string) ([]string, error) {
	if named != "" {
		if filepath.Base(named) != named || strings.ContainsAny(named, "/\\") {
			return nil, errors.New("invalid backup filename")
		}
		if !validArchiveName(named) {
			return nil, errors.New("unsupported backup file type")
		}
		path := filepath.Join(directory, named)
		if err := regularBackup(path); err != nil {
			return nil, err
		}
		return []string{path}, nil
	}
	var selected []string
	full, err := NewestFull(directory)
	if err != nil {
		return nil, err
	}
	if full != "" {
		selected = append(selected, full)
	}
	for _, cadence := range []string{"daily", "hourly"} {
		for _, suffix := range []string{".tar.gz", ".tar.gz.enc"} {
			path := filepath.Join(directory, paths.ProjectName+"-"+cadence+suffix)
			if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return nil, fmt.Errorf("inspect %s backup: %w", cadence, err)
			} else if err := regularBackup(path); err != nil {
				return nil, err
			} else {
				selected = append(selected, path)
			}
		}
	}
	if len(selected) == 0 {
		return nil, ErrNoBackupArchives
	}
	return selected, nil
}

func VerifySet(directory, named, password string, opts Options) ([]VerificationResult, error) {
	files, err := SelectVerificationSet(directory, named)
	if err != nil {
		return nil, err
	}
	results := make([]VerificationResult, 0, len(files))
	var failures []string
	for _, filename := range files {
		result := VerificationResult{Filename: filepath.Base(filename)}
		warnings, appVersion, err := VerifyWithOptionsAndWarnings(filename, password, opts)
		if err != nil {
			result.Reason = err.Error()
			if errors.Is(err, ErrPasswordMismatch) {
				result.Reason = "password_mismatch"
			}
			failures = append(failures, result.Filename+": "+result.Reason)
		} else {
			result.Verified = true
			result.AppVersion = appVersion
			result.Warnings = warnings
		}
		results = append(results, result)
	}
	if len(failures) != 0 {
		return results, fmt.Errorf("backup verification failed: %s", strings.Join(failures, "; "))
	}
	return results, nil
}

func validArchiveName(filename string) bool {
	return strings.HasSuffix(filename, ".tar.gz") || strings.HasSuffix(filename, ".tar.gz.enc")
}

func regularBackup(filename string) error {
	info, err := os.Lstat(filename)
	if err != nil {
		return fmt.Errorf("backup file is unavailable: %s", filepath.Base(filename))
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("backup file is not a regular file: %s", filepath.Base(filename))
	}
	return nil
}
