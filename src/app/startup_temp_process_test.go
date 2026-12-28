package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanProcessReferencesAtFindsCwdCommandEnvironmentAndFD(t *testing.T) {
	for _, reference := range []string{"cwd", "cmdline", "environ", "fd"} {
		t.Run(reference, func(t *testing.T) {
			candidate := filepath.Join(t.TempDir(), "run")
			if err := os.Mkdir(candidate, 0o700); err != nil {
				t.Fatal(err)
			}
			procRoot := filepath.Join(t.TempDir(), "proc")
			processDir := filepath.Join(procRoot, "4242")
			if err := os.MkdirAll(filepath.Join(processDir, "fd"), 0o700); err != nil {
				t.Fatal(err)
			}
			switch reference {
			case "cwd":
				if err := os.Symlink(candidate, filepath.Join(processDir, "cwd")); err != nil {
					t.Fatal(err)
				}
			case "cmdline":
				if err := os.WriteFile(filepath.Join(processDir, "cmdline"), []byte("worker\x00--dir="+candidate), 0o600); err != nil {
					t.Fatal(err)
				}
			case "environ":
				if err := os.WriteFile(filepath.Join(processDir, "environ"), []byte("TMP_RUN="+candidate+"\x00"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "fd":
				if err := os.Symlink(candidate, filepath.Join(processDir, "fd", "3")); err != nil {
					t.Fatal(err)
				}
			}
			inUse, err := scanProcessReferencesAt(procRoot, candidate)
			if err != nil || !inUse {
				t.Fatalf("scanProcessReferencesAt() = %v, %v; want path use", inUse, err)
			}
		})
	}
}

func TestScanProcessReferencesAtReportsIndeterminateProcessState(t *testing.T) {
	procRoot := filepath.Join(t.TempDir(), "proc")
	processDir := filepath.Join(procRoot, "4242")
	if err := os.MkdirAll(filepath.Join(processDir, "cmdline"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := scanProcessReferencesAt(procRoot, t.TempDir()); err == nil {
		t.Fatal("scanProcessReferencesAt() succeeded with incomplete process metadata")
	}
}
