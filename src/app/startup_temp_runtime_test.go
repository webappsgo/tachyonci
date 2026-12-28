package app

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/paths"
)

func TestContainerReferencesRunDirectoryDetectsDockerBindMount(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	previousLookup, previousRun := lookupRuntimeExecutable, runRuntimeCommand
	lookupRuntimeExecutable = func(name string) (string, error) {
		if name == "docker" {
			return "/fake/docker", nil
		}
		return "", exec.ErrNotFound
	}
	runRuntimeCommand = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		switch args[0] {
		case "ps":
			return []byte(paths.ProjectName + "-12345678\n"), nil
		case "inspect":
			return []byte(`[{"Source":"` + directory + `"}] null`), nil
		default:
			return nil, errors.New("unexpected docker command")
		}
	}
	t.Cleanup(func() {
		lookupRuntimeExecutable, runRuntimeCommand = previousLookup, previousRun
	})
	inUse, err := containerReferencesRunDirectory(directory)
	if err != nil || !inUse {
		t.Fatalf("containerReferencesRunDirectory() = %v, %v; want active bind mount", inUse, err)
	}
}

func TestContainerReferencesRunDirectoryFailsClosedWhenDockerUnavailable(t *testing.T) {
	previousLookup, previousRun := lookupRuntimeExecutable, runRuntimeCommand
	lookupRuntimeExecutable = func(name string) (string, error) {
		if name == "docker" {
			return "/fake/docker", nil
		}
		return "", exec.ErrNotFound
	}
	runRuntimeCommand = func(context.Context, string, ...string) ([]byte, error) {
		return []byte("daemon unavailable"), errors.New("connection refused")
	}
	t.Cleanup(func() {
		lookupRuntimeExecutable, runRuntimeCommand = previousLookup, previousRun
	})
	inUse, err := containerReferencesRunDirectory(filepath.Join(t.TempDir(), "run"))
	if err == nil || inUse || !strings.Contains(err.Error(), "docker") {
		t.Fatalf("containerReferencesRunDirectory() = %v, %v; want fail-closed Docker error", inUse, err)
	}
}

func TestContainerReferencesRunDirectoryDetectsIncusDeviceSource(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	previousLookup, previousRun := lookupRuntimeExecutable, runRuntimeCommand
	lookupRuntimeExecutable = func(name string) (string, error) {
		if name == "incus" {
			return "/fake/incus", nil
		}
		return "", exec.ErrNotFound
	}
	runRuntimeCommand = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		switch args[0] {
		case "list":
			return []byte(`[{"name":"` + paths.ProjectName + `-12345678","status":"Running"}]`), nil
		case "config":
			return []byte(`{"devices":{"temp":{"type":"disk","source":"` + directory + `"}}}`), nil
		default:
			return nil, errors.New("unexpected Incus command")
		}
	}
	t.Cleanup(func() {
		lookupRuntimeExecutable, runRuntimeCommand = previousLookup, previousRun
	})
	inUse, err := containerReferencesRunDirectory(directory)
	if err != nil || !inUse {
		t.Fatalf("containerReferencesRunDirectory() = %v, %v; want active Incus device source", inUse, err)
	}
}

func TestContainerReferencesRunDirectoryIgnoresUnavailableRuntimes(t *testing.T) {
	previousLookup, previousRun := lookupRuntimeExecutable, runRuntimeCommand
	lookupRuntimeExecutable = func(string) (string, error) { return "", exec.ErrNotFound }
	runRuntimeCommand = func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("runtime command ran although no runtime is installed")
		return nil, nil
	}
	t.Cleanup(func() {
		lookupRuntimeExecutable, runRuntimeCommand = previousLookup, previousRun
	})
	inUse, err := containerReferencesRunDirectory(filepath.Join(t.TempDir(), "run"))
	if err != nil || inUse {
		t.Fatalf("containerReferencesRunDirectory() = %v, %v; want no reference and no error", inUse, err)
	}
}
