package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/backup"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

const maintenanceTempRetention = 7 * 24 * time.Hour

var maintenanceVolumeSpace = backup.VolumeSpace

var runDirectoryInUse = isRunDirectoryInUse

func cleanupDiskPressure(cfg *config.Config, backupDir string, now time.Time) (int64, error) {
	if cfg == nil {
		return 0, fmt.Errorf("maintenance cleanup configuration is unavailable")
	}
	threshold := cfg.Server.Maintenance.DiskThreshold
	if threshold < 1 || threshold > 100 {
		threshold = 90
	}
	var freed int64
	var failures []error
	targets := []struct {
		path  string
		clean func() (int64, error)
	}{
		{paths.LogDir(), func() (int64, error) {
			return cleanupOldLogs(paths.LogDir(), cfg.Server.Maintenance.LogRetentionDays, now)
		}},
		{backupDir, func() (int64, error) { return cleanupBackups(cfg, backupDir) }},
	}
	for _, target := range targets {
		if target.path == "" {
			continue
		}
		total, available, err := maintenanceVolumeSpace(target.path)
		if err != nil {
			failures = append(failures, fmt.Errorf("inspect filesystem for %s: %w", target.path, err))
			continue
		}
		if total <= 0 || available < 0 || (total-available)*100 <= total*int64(threshold) {
			continue
		}
		removed, err := target.clean()
		freed += removed
		if err != nil {
			failures = append(failures, fmt.Errorf("cleanup %s: %w", target.path, err))
		}
	}
	return freed, errorsJoin(failures)
}

func cleanupOldLogs(directory string, retentionDays int, now time.Time) (int64, error) {
	if retentionDays < 1 {
		retentionDays = 7
	}
	cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
	var freed int64
	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !entry.Type().IsRegular() {
			return nil
		}
		name := strings.ToLower(entry.Name())
		if strings.HasPrefix(name, "audit.") || name == "audit.log" || (!strings.Contains(name, ".log") && !strings.HasSuffix(name, ".log.gz")) {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.ModTime().After(cutoff) {
			return nil
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		freed += info.Size()
		return nil
	})
	if os.IsNotExist(err) {
		return 0, nil
	}
	return freed, err
}

func cleanupOldTemp(now time.Time) (int64, error) {
	projectTempRoot, err := paths.ProjectTempRoot()
	if err != nil {
		return 0, err
	}
	runsRoot := filepath.Join(projectTempRoot, "runs")
	entries, err := os.ReadDir(runsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	cutoff := now.Add(-maintenanceTempRetention)
	var freed int64
	var failures []error
	for _, entry := range entries {
		if !entry.IsDir() || entry.Type()&fs.ModeSymlink != 0 || !strings.HasPrefix(entry.Name(), paths.InternalName+"-") {
			continue
		}
		path := filepath.Join(runsRoot, entry.Name())
		info, err := entry.Info()
		if err != nil {
			failures = append(failures, fmt.Errorf("inspect temporary run %s: %w", entry.Name(), err))
			continue
		}
		if info.ModTime().After(cutoff) {
			continue
		}
		inUse, err := runDirectoryInUse(path)
		if err != nil {
			failures = append(failures, fmt.Errorf("preserve temporary run %s because use could not be ruled out: %w", entry.Name(), err))
			continue
		}
		if inUse {
			continue
		}
		size, err := directorySize(path)
		if err != nil {
			failures = append(failures, fmt.Errorf("measure stale temporary run %s: %w", entry.Name(), err))
			continue
		}
		if err := paths.RemoveRunTempDir(path); err != nil {
			failures = append(failures, fmt.Errorf("remove stale temporary run %s: %w", entry.Name(), err))
			continue
		}
		freed += size
	}
	return freed, errorsJoin(failures)
}

func scheduledTempCleanup(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := cleanupOldTemp(time.Now())
	return err
}

func directorySize(root string) (int64, error) {
	var size int64
	err := filepath.WalkDir(root, func(_ string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		size += info.Size()
		return nil
	})
	return size, err
}

func cleanupBackups(cfg *config.Config, directory string) (int64, error) {
	if directory == "" {
		return 0, nil
	}
	before, err := directorySize(directory)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	volumeBytes, err := backup.VolumeBytes(directory)
	if err != nil {
		return 0, err
	}
	retention := cfg.Server.Backup.Retention
	_, cleanupErr := backup.ApplyRetention(backup.Options{
		BackupDir: directory, MaxBackups: retention.MaxBackups, KeepWeekly: retention.KeepWeekly,
		KeepMonthly: retention.KeepMonthly, KeepYearly: retention.KeepYearly,
		MaxTotalSize: retention.MaxTotalSize, BackupVolumeBytes: volumeBytes,
		Audit: func(_ context.Context, action, details string, success bool) error {
			backupMaintenanceEvent(cfg, action, details, success)
			return nil
		},
	})
	after, sizeErr := directorySize(directory)
	if sizeErr != nil && !os.IsNotExist(sizeErr) {
		return 0, errorsJoin([]error{cleanupErr, sizeErr})
	}
	if after > before {
		return 0, cleanupErr
	}
	return before - after, cleanupErr
}

func errorsJoin(errs []error) error {
	filtered := errs[:0]
	for _, err := range errs {
		if err != nil {
			filtered = append(filtered, err)
		}
	}
	if len(filtered) == 0 {
		return nil
	}
	return errors.Join(filtered...)
}
