package paths

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestProjectTempRootHonorsExplicitProjectRoot(t *testing.T) {
	base := t.TempDir()
	projectRoot := filepath.Join(base, "custom", "tachyonci")
	t.Setenv("PROJECT_TMP_DIR", projectRoot)
	t.Setenv("TMPDIR", filepath.Join(base, "system-temp"))

	got, err := ProjectTempRoot()
	if err != nil {
		t.Fatalf("ProjectTempRoot() error = %v", err)
	}
	if got != projectRoot {
		t.Fatalf("ProjectTempRoot() = %q, want %q", got, projectRoot)
	}
	info, err := os.Stat(got)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("project temp root stat = %v, %v; want private directory", info, err)
	}
}

func TestNewRunTempDirUsesCanonicalProjectScopedRunsDirectory(t *testing.T) {
	base := t.TempDir()
	t.Setenv("PROJECT_TMP_DIR", "")
	t.Setenv("TMPDIR", filepath.Join(base, "system-temp"))
	t.Setenv("HOME", filepath.Join(base, "home"))

	dir, err := NewRunTempDir()
	if err != nil {
		t.Fatalf("NewRunTempDir() error = %v", err)
	}
	t.Cleanup(func() {
		if err := RemoveRunTempDir(dir); err != nil {
			t.Errorf("remove run temp directory: %v", err)
		}
	})
	wantRoot := filepath.Join(base, "system-temp", ProjectOrg, InternalName, "runs")
	if filepath.Dir(dir) != wantRoot {
		t.Fatalf("NewRunTempDir() = %q, want a child of %q", dir, wantRoot)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("run temp directory mode = %v, %v; want 0700", info, err)
	}
	active, err := RunTempDirOwnerActive(dir)
	if err != nil || !active {
		t.Fatalf("RunTempDirOwnerActive() = %v, %v; want active owner", active, err)
	}
}

func TestRunTempDirOwnerActiveDetectsDeadOwner(t *testing.T) {
	dir := t.TempDir()
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(runTempOwner{PID: 2147483647, Hostname: hostname})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".owner.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	active, err := RunTempDirOwnerActive(dir)
	if err != nil || active {
		t.Fatalf("RunTempDirOwnerActive() = %v, %v; want dead owner", active, err)
	}
}

func TestRemoveRunTempDirRemovesWholeExactRunDirectory(t *testing.T) {
	base := t.TempDir()
	projectRoot := filepath.Join(base, "project")
	t.Setenv("PROJECT_TMP_DIR", projectRoot)
	dir := filepath.Join(projectRoot, "runs", InternalName+"-test")
	nested := filepath.Join(dir, "nested", "file")
	if err := os.MkdirAll(filepath.Dir(nested), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nested, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveRunTempDir(dir); err != nil {
		t.Fatalf("RemoveRunTempDir() error = %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("run directory remains after removal: %v", err)
	}
}

func TestRemoveRunTempDirRejectsPathsOutsideRunDirectory(t *testing.T) {
	base := t.TempDir()
	projectRoot := filepath.Join(base, "project")
	t.Setenv("PROJECT_TMP_DIR", projectRoot)
	for _, path := range []string{projectRoot, filepath.Join(projectRoot, "runs"), filepath.Join(base, "elsewhere", InternalName+"-run")} {
		if err := RemoveRunTempDir(path); err == nil {
			t.Errorf("RemoveRunTempDir(%q) unexpectedly succeeded", path)
		}
	}
}
