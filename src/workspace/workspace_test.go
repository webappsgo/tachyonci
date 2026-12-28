package workspace

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/paths"
)

func TestWorkspaceLifecycleAndSize(t *testing.T) {
	manager := NewManager(t.TempDir())
	path, err := manager.Create(12, 34)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if want := filepath.Join(manager.baseDir, "project-12", "build-34"); path != want {
		t.Fatalf("Create() path = %q, want %q", path, want)
	}
	if !manager.Exists(12, 34) {
		t.Fatal("Exists() = false after Create(), want true")
	}
	if err := os.WriteFile(filepath.Join(path, "artifact.bin"), []byte("12345"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	size, err := manager.GetSize(12, 34)
	if err != nil {
		t.Fatalf("GetSize() error = %v", err)
	}
	if size != 5 {
		t.Fatalf("GetSize() = %d, want 5", size)
	}
	if err := manager.Cleanup(12, 34); err != nil {
		t.Fatalf("Cleanup() error = %v", err)
	}
	if manager.Exists(12, 34) {
		t.Fatal("Exists() = true after Cleanup(), want false")
	}
}

func TestDefaultWorkspacePathUsesConfiguredDataDirectory(t *testing.T) {
	base := workspaceTestTempDir(t)
	t.Setenv("DATA_DIR", base)
	manager := NewManager("")
	if want := filepath.Join(base, "workspaces", "project-2", "build-5"); manager.GetPath(2, 5) != want {
		t.Fatalf("default workspace path = %q, want %q", manager.GetPath(2, 5), want)
	}
}

func workspaceTestTempDir(t *testing.T) string {
	t.Helper()
	root := filepath.Join(os.TempDir(), paths.ProjectOrg)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(root, paths.InternalName+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestCleanupOldRemovesOnlyOlderBuildDirectories(t *testing.T) {
	manager := NewManager(t.TempDir())
	oldPath, err := manager.Create(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	newPath, err := manager.Create(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(oldPath, oldTime(), oldTime()); err != nil {
		t.Fatal(err)
	}
	if err := manager.CleanupOld(100); err != nil {
		t.Fatalf("CleanupOld() error = %v", err)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("old workspace stat error = %v, want not-exist", err)
	}
	if _, err := os.Stat(newPath); err != nil {
		t.Fatalf("new workspace should remain: %v", err)
	}
}

func oldTime() time.Time { return time.Unix(1, 0) }
