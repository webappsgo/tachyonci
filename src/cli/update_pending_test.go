package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/webappsgo/tachyonci/src/paths"
)

func TestPendingUpdateRecordIsPrivateAndBoundToInstallPath(t *testing.T) {
	dir := updateTestTempDir(t)
	current := filepath.Join(dir, paths.ProjectName)
	record := pendingUpdate{PreviousVersion: "v1.0.0", AttemptedVersion: "v1.1.0", InstallPath: current}
	if err := writePendingUpdateAt(record, current); err != nil {
		t.Fatal(err)
	}
	got, exists, err := readPendingUpdateAt(current)
	if err != nil || !exists || got != record {
		t.Fatalf("read pending update = (%+v, %t, %v), want (%+v, true, nil)", got, exists, err, record)
	}
	path := pendingUpdatePathFor(current)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("pending record permissions = %o, want 600", info.Mode().Perm())
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readPendingUpdateAt(current); err == nil {
			t.Fatal("readPendingUpdateAt accepted a group-readable pending record")
		}
	}
	if err := writePendingUpdateAt(record, current); err == nil {
		t.Fatal("writePendingUpdateAt replaced an existing record")
	}
}

func TestReadPendingUpdateRejectsMalformedAndMismatchedRecords(t *testing.T) {
	dir := updateTestTempDir(t)
	current := filepath.Join(dir, paths.ProjectName)
	for name, body := range map[string]string{
		"malformed":       `{"previous_version":`,
		"mismatched path": `{"previous_version":"v1.0.0","attempted_version":"v1.1.0","install_path":"/other/tachyonci"}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := pendingUpdatePathFor(current)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Remove(path) })
			if _, _, err := readPendingUpdateAt(current); err == nil {
				t.Fatal("readPendingUpdateAt accepted an invalid pending record")
			}
		})
	}
}

func TestRecoverPendingUpdateFinalizesReadyCandidate(t *testing.T) {
	dir := updateTestTempDir(t)
	t.Setenv("DATA_DIR", dir)
	if err := os.MkdirAll(filepath.Join(dir, "update"), 0o700); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(dir, paths.ProjectName)
	record := pendingUpdate{PreviousVersion: "v1.0.0", AttemptedVersion: "v1.1.0", InstallPath: current}
	if err := writePendingUpdateAt(record, current); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current+".previous", []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := MarkUpdateReady(record.AttemptedVersion); err != nil {
		t.Fatal(err)
	}
	if recovered, err := recoverPendingUpdateAt(true, "", current); err != nil || !recovered {
		t.Fatalf("recover ready update = (%t, %v), want (true, nil)", recovered, err)
	}
	for _, path := range []string{pendingUpdatePathFor(current), current + ".previous"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("finalized update left %s: %v", filepath.Base(path), err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "update", record.AttemptedVersion+".ready")); !os.IsNotExist(err) {
		t.Errorf("finalized update left readiness marker: %v", err)
	}
}

func TestRecoverPendingUpdateRestoresPreviousBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows rollback requires service-aware process coordination")
	}
	dir := updateTestTempDir(t)
	t.Setenv("DATA_DIR", dir)
	if err := os.MkdirAll(filepath.Join(dir, "update"), 0o700); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(dir, paths.ProjectName)
	if err := os.WriteFile(current, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current+".previous", []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	record := pendingUpdate{PreviousVersion: "v1.0.0", AttemptedVersion: "v1.1.0", InstallPath: current}
	if err := writePendingUpdateAt(record, current); err != nil {
		t.Fatal(err)
	}
	if recovered, err := recoverPendingUpdateAt(true, "", current); err == nil || !recovered {
		t.Fatalf("recover unhealthy update = (%t, %v), want (true, error)", recovered, err)
	}
	data, err := os.ReadFile(current)
	if err != nil || string(data) != "previous" {
		t.Fatalf("restored executable = %q, %v; want previous binary", data, err)
	}
	if _, err := os.Lstat(pendingUpdatePathFor(current)); !os.IsNotExist(err) {
		t.Errorf("rolled-back update retained pending record: %v", err)
	}
}

func TestRecoverPendingUpdateDoesNotActWithoutPrivilegeOrDuringAttempt(t *testing.T) {
	dir := updateTestTempDir(t)
	current := filepath.Join(dir, paths.ProjectName)
	record := pendingUpdate{PreviousVersion: "v1.0.0", AttemptedVersion: "v1.1.0", InstallPath: current}
	if err := writePendingUpdateAt(record, current); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		elevated bool
		attempt  string
	}{
		{name: "not elevated"},
		{name: "candidate attempt", elevated: true, attempt: record.AttemptedVersion},
	} {
		t.Run(test.name, func(t *testing.T) {
			if recovered, err := recoverPendingUpdateAt(test.elevated, test.attempt, current); err != nil || recovered {
				t.Fatalf("recover = (%t, %v), want (false, nil)", recovered, err)
			}
		})
	}
	if _, exists, err := readPendingUpdateAt(current); err != nil || !exists {
		t.Fatalf("pending record after skipped recovery = (%t, %v), want (true, nil)", exists, err)
	}
}

func TestPendingUpdateAttemptDecision(t *testing.T) {
	record := pendingUpdate{AttemptedVersion: "v1.1.0", Attempt: "v1.1.0"}
	if !validUpdateAttempt(record, "v1.1.0") {
		t.Fatal("matching pending attempt was not recognized")
	}
	if validUpdateAttempt(record, "v1.2.0") || validUpdateAttempt(record, "") {
		t.Fatal("mismatched or empty attempt was recognized")
	}
	record.Attempt = ""
	if runtime.GOOS == "windows" && validUpdateAttempt(record, "v1.1.0") {
		t.Fatal("attempt was recognized without a persisted pending record value")
	}
}

func TestRecoverPendingUpdateFailsClosedWhenBackupIsMissing(t *testing.T) {
	dir := updateTestTempDir(t)
	t.Setenv("DATA_DIR", dir)
	if err := os.MkdirAll(filepath.Join(dir, "update"), 0o700); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(dir, paths.ProjectName)
	record := pendingUpdate{PreviousVersion: "v1.0.0", AttemptedVersion: "v1.1.0", InstallPath: current}
	if err := writePendingUpdateAt(record, current); err != nil {
		t.Fatal(err)
	}
	if recovered, err := recoverPendingUpdateAt(true, "", current); err == nil || recovered {
		t.Fatalf("recover without backup = (%t, %v), want (false, error)", recovered, err)
	}
	if _, exists, err := readPendingUpdateAt(current); err != nil || !exists {
		t.Fatalf("failed closed recovery lost pending record = (%t, %v)", exists, err)
	}
}

func TestPendingUpdateHelpersPreserveBinaryAndClearReadiness(t *testing.T) {
	dir := updateTestTempDir(t)
	t.Setenv("DATA_DIR", dir)
	if err := os.MkdirAll(filepath.Join(dir, "update"), 0o700); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(dir, paths.ProjectName)
	if err := os.WriteFile(current, []byte("installed"), 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(current)
	if err != nil {
		t.Fatal(err)
	}
	if err := preserveCurrentBinary(current, info); err != nil {
		t.Fatal(err)
	}
	previous, err := os.ReadFile(current + ".previous")
	if err != nil || string(previous) != "installed" {
		t.Fatalf("previous binary = %q, %v", previous, err)
	}
	previousInfo, err := os.Stat(current + ".previous")
	if err != nil || previousInfo.Mode().Perm() != info.Mode().Perm() {
		t.Fatalf("previous binary mode = %v, %v; want %v", previousInfo, err, info.Mode().Perm())
	}
	if err := MarkUpdateReady("v1.1.0"); err != nil {
		t.Fatal(err)
	}
	if err := clearUpdateReadyMarker("v1.1.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := updateReadyPath("../unsafe"); err == nil {
		t.Fatal("updateReadyPath accepted a path traversal version")
	}
}

func TestPendingUpdateStartupHelpersHandleMissingRecord(t *testing.T) {
	dir := updateTestTempDir(t)
	t.Setenv("DATA_DIR", dir)
	if recovered, err := RecoverPendingUpdate(false); err != nil || recovered {
		t.Fatalf("RecoverPendingUpdate without a pending record = (%t, %v)", recovered, err)
	}
	if err := RestartUpdatedCandidate(); err == nil {
		t.Fatal("RestartUpdatedCandidate accepted a missing pending record")
	}
}

func TestPendingUpdateReadRemoveAndPathValidation(t *testing.T) {
	dir := updateTestTempDir(t)
	current := filepath.Join(dir, paths.ProjectName)
	if record, exists, err := readPendingUpdateAt(current); err != nil || exists || record != (pendingUpdate{}) {
		t.Fatalf("missing pending record = (%+v, %t, %v), want empty, false, nil", record, exists, err)
	}
	if err := removePendingUpdateAt(current); err != nil {
		t.Fatalf("remove missing pending record: %v", err)
	}
	record := pendingUpdate{PreviousVersion: "v1.0.0", AttemptedVersion: "v1.1.0", InstallPath: current}
	if err := writePendingUpdate(record); err != nil {
		t.Fatalf("write pending record: %v", err)
	}
	if err := removePendingUpdateAt(current); err != nil {
		t.Fatalf("remove pending record: %v", err)
	}
	if _, exists, err := readPendingUpdateAt(current); err != nil || exists {
		t.Fatalf("pending record after removal = (exists %t, err %v), want false, nil", exists, err)
	}
	for _, version := range []string{"", "../unsafe", `nested\\version`} {
		if _, err := updateReadyPath(version); err == nil {
			t.Errorf("updateReadyPath(%q) accepted an invalid version", version)
		}
	}
}

func TestPendingUpdateRejectsSymlinkAndNonRegularRecord(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows reparse-point validation has a platform-specific implementation")
	}
	dir := updateTestTempDir(t)
	current := filepath.Join(dir, paths.ProjectName)
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte(`{"previous_version":"v1.0.0","attempted_version":"v1.1.0","install_path":"`+current+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	path := pendingUpdatePathFor(current)
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readPendingUpdateAt(current); err == nil {
		t.Fatal("readPendingUpdateAt accepted a symlink")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readPendingUpdateAt(current); err == nil {
		t.Fatal("readPendingUpdateAt accepted a directory")
	}
}

func TestPreserveCurrentBinaryRefusesStaleBackup(t *testing.T) {
	dir := updateTestTempDir(t)
	current := filepath.Join(dir, paths.ProjectName)
	if err := os.WriteFile(current, []byte("installed"), 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(current)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current+".previous", []byte("stale"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := preserveCurrentBinary(current, info); err == nil {
		t.Fatal("preserveCurrentBinary replaced a stale backup")
	}
	backup, err := os.ReadFile(current + ".previous")
	if err != nil || string(backup) != "stale" {
		t.Fatalf("stale backup = %q, %v; want unchanged", backup, err)
	}
}

func TestOpenStagedBinaryRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows reparse-point validation has a platform-specific implementation")
	}
	dir := updateTestTempDir(t)
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "staged")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if file, err := openStagedBinary(link); err == nil {
		_ = file.Close()
		t.Fatal("openStagedBinary accepted a symlink")
	}
}
