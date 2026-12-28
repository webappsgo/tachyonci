package app

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestCleanupOldLogsHonorsRetentionAndPreservesAuditFiles(t *testing.T) {
	directory := t.TempDir()
	old := filepath.Join(directory, "server.log.1.gz")
	fresh := filepath.Join(directory, "server.log")
	auditLog := filepath.Join(directory, "audit.log")
	for _, path := range []string{old, fresh, auditLog} {
		if err := os.WriteFile(path, []byte("log data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	if err := os.Chtimes(old, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	freed, err := cleanupOldLogs(directory, 7, time.Now())
	if err != nil {
		t.Fatalf("cleanupOldLogs() error = %v", err)
	}
	if freed != int64(len("log data")) {
		t.Fatalf("cleanupOldLogs() freed %d bytes", freed)
	}
	for _, path := range []string{old, fresh, auditLog} {
		_, err := os.Stat(path)
		if (path == old && !os.IsNotExist(err)) || (path != old && err != nil) {
			t.Fatalf("unexpected state for %s: %v", path, err)
		}
	}
}

func TestCleanupOldTempRemovesWholeEligibleRunAndPreservesOtherRuns(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("TMPDIR", directory)
	t.Setenv("PROJECT_TMP_DIR", "")
	projectRoot := filepath.Join(directory, "webappsgo", "tachyonci")
	runsRoot := filepath.Join(projectRoot, "runs")
	if err := os.MkdirAll(runsRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	oldProject := filepath.Join(runsRoot, "tachyonci-old")
	youngProject := filepath.Join(runsRoot, "tachyonci-young")
	activeProject := filepath.Join(runsRoot, "tachyonci-active")
	oldOther := filepath.Join(runsRoot, "unrelated-old")
	for _, path := range []string{oldProject, youngProject, activeProject, oldOther} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(path, "nested"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "nested", "data"), []byte("temporary"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, time.Now().Add(-8*24*time.Hour), time.Now().Add(-8*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(youngProject, time.Now().Add(-6*24*time.Hour), time.Now().Add(-6*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	previousChecker := runDirectoryInUse
	runDirectoryInUse = func(path string) (bool, error) {
		if path == activeProject {
			return true, nil
		}
		return false, nil
	}
	t.Cleanup(func() { runDirectoryInUse = previousChecker })
	freed, err := cleanupOldTemp(time.Now())
	if err != nil {
		t.Fatalf("cleanupOldTemp() error = %v", err)
	}
	if freed != int64(len("temporary")) {
		t.Fatalf("cleanupOldTemp() freed %d bytes", freed)
	}
	if _, err := os.Stat(oldProject); !os.IsNotExist(err) {
		t.Fatalf("stale project run still exists: %v", err)
	}
	for _, preserved := range []string{youngProject, activeProject, oldOther} {
		if _, err := os.Stat(preserved); err != nil {
			t.Fatalf("run %s should be preserved: %v", preserved, err)
		}
	}
}

func TestCleanupOldTempFailsClosedWhenUseCannotBeChecked(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("TMPDIR", directory)
	t.Setenv("PROJECT_TMP_DIR", "")
	runDir := filepath.Join(directory, "webappsgo", "tachyonci", "runs", "tachyonci-old")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "data"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(runDir, old, old); err != nil {
		t.Fatal(err)
	}
	previousChecker := runDirectoryInUse
	runDirectoryInUse = func(string) (bool, error) { return false, errors.New("process table unavailable") }
	t.Cleanup(func() { runDirectoryInUse = previousChecker })
	if _, err := cleanupOldTemp(time.Now()); err == nil {
		t.Fatal("cleanupOldTemp() succeeded without verifying run use")
	}
	if _, err := os.Stat(filepath.Join(runDir, "data")); err != nil {
		t.Fatalf("run was not preserved after an indeterminate use check: %v", err)
	}
}

func TestCleanupOldTempRemovesOwnerlessIdleRun(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("TMPDIR", directory)
	t.Setenv("PROJECT_TMP_DIR", "")
	runDir := filepath.Join(directory, "webappsgo", "tachyonci", "runs", "tachyonci-idle")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "data"), []byte("idle"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(runDir, old, old); err != nil {
		t.Fatal(err)
	}
	previousScan, previousLookup := processReferenceScan, lookupRuntimeExecutable
	procRoot := filepath.Join(directory, "proc")
	if err := os.Mkdir(procRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	processReferenceScan = func(path string) (bool, error) {
		return scanProcessReferencesAt(procRoot, path)
	}
	lookupRuntimeExecutable = func(string) (string, error) { return "", exec.ErrNotFound }
	t.Cleanup(func() { processReferenceScan, lookupRuntimeExecutable = previousScan, previousLookup })
	if _, err := cleanupOldTemp(time.Now()); err != nil {
		t.Fatalf("cleanupOldTemp() error = %v", err)
	}
	if _, err := os.Stat(runDir); !os.IsNotExist(err) {
		t.Fatalf("ownerless idle run remains: %v", err)
	}
}

func TestCleanupOldTempPreservesOwnerlessRunUsedByProcess(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("TMPDIR", directory)
	t.Setenv("PROJECT_TMP_DIR", "")
	runDir := filepath.Join(directory, "webappsgo", "tachyonci", "runs", "tachyonci-active")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "data"), []byte("active"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(runDir, old, old); err != nil {
		t.Fatal(err)
	}
	procRoot := filepath.Join(directory, "proc")
	if err := os.MkdirAll(procRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	processDir := filepath.Join(procRoot, "4242")
	if err := os.Mkdir(processDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(runDir, filepath.Join(processDir, "cwd")); err != nil {
		t.Fatal(err)
	}
	previousScan, previousLookup := processReferenceScan, lookupRuntimeExecutable
	processReferenceScan = func(path string) (bool, error) { return scanProcessReferencesAt(procRoot, path) }
	lookupRuntimeExecutable = func(string) (string, error) { return "", exec.ErrNotFound }
	t.Cleanup(func() { processReferenceScan, lookupRuntimeExecutable = previousScan, previousLookup })
	if _, err := cleanupOldTemp(time.Now()); err != nil {
		t.Fatalf("cleanupOldTemp() error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(runDir, "data")); err != nil {
		t.Fatalf("active ownerless run was removed: %v", err)
	}
}

func TestMaintenanceEventUsesAppendOnlyAuditLedger(t *testing.T) {
	logDirectory := t.TempDir()
	t.Setenv("LOG_DIR", logDirectory)
	maintenanceEvent(&config.Config{Server: config.ServerSettings{Logs: config.LoggingConfig{Audit: config.LogKindConfig{Enabled: true, Rotate: "daily", Keep: "30d"}}}}, "server.self_healing_exhausted", "reason=database_connection attempts=2", false)
	data, err := os.ReadFile(filepath.Join(logDirectory, "audit.log"))
	if err != nil {
		t.Fatalf("read maintenance audit event: %v", err)
	}
	var event map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &event); err != nil {
		t.Fatalf("decode audit event: %v", err)
	}
	if event["event"] != "server.self_healing_exhausted" || event["result"] != "failure" {
		t.Fatalf("audit record = %v", event)
	}
}

func TestCleanupDiskPressureUsesThresholdAndContinuesAfterVolumeErrors(t *testing.T) {
	root := t.TempDir()
	logDirectory := filepath.Join(root, "logs")
	backupDirectory := filepath.Join(root, "backups")
	if err := os.MkdirAll(logDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(backupDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOG_DIR", logDirectory)
	t.Setenv("TMPDIR", filepath.Join(root, "tmp"))
	oldLog := filepath.Join(logDirectory, "server.log.8")
	auditLog := filepath.Join(logDirectory, "audit.log")
	for _, path := range []string{oldLog, auditLog} {
		if err := os.WriteFile(path, []byte("log-entry"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(oldLog, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	previousVolumeSpace := maintenanceVolumeSpace
	maintenanceVolumeSpace = func(path string) (int64, int64, error) {
		if path == logDirectory {
			return 100, 0, nil
		}
		return 0, 0, errors.New("filesystem unavailable")
	}
	t.Cleanup(func() { maintenanceVolumeSpace = previousVolumeSpace })
	cfg := &config.Config{}
	cfg.Server.Maintenance.DiskThreshold = 101
	cfg.Server.Maintenance.LogRetentionDays = 1
	freed, err := cleanupDiskPressure(cfg, backupDirectory, time.Now())
	if err == nil || !strings.Contains(err.Error(), "filesystem unavailable") {
		t.Fatalf("cleanupDiskPressure() error = %v, want volume failure", err)
	}
	if freed != int64(len("log-entry")) {
		t.Fatalf("cleanupDiskPressure() freed %d bytes, want %d", freed, len("log-entry"))
	}
	if _, err := os.Stat(oldLog); !os.IsNotExist(err) {
		t.Fatalf("old log remains after high disk pressure cleanup: %v", err)
	}
	if _, err := os.Stat(auditLog); err != nil {
		t.Fatalf("audit log was removed during cleanup: %v", err)
	}
	if freed, err := cleanupDiskPressure(nil, "", time.Now()); err == nil || freed != 0 {
		t.Fatalf("cleanupDiskPressure(nil) = (%d, %v), want an error", freed, err)
	}
}
