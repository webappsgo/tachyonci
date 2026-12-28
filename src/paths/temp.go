package paths

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ProjectTempRoot resolves and creates the stable project-scoped temporary root.
func ProjectTempRoot() (string, error) {
	if root := strings.TrimSpace(os.Getenv("PROJECT_TMP_DIR")); root != "" {
		if err := os.MkdirAll(root, 0o700); err != nil {
			return "", fmt.Errorf("create project temp root: %w", err)
		}
		if err := os.Chmod(root, 0o700); err != nil {
			return "", fmt.Errorf("secure project temp root: %w", err)
		}
		return root, nil
	}
	base := strings.TrimSpace(os.Getenv("TMPDIR"))
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory for temp root: %w", err)
		}
		base = filepath.Join(home, ".local", "tmp")
	}
	root := filepath.Join(base, ProjectOrg, InternalName)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", fmt.Errorf("create project temp root: %w", err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return "", fmt.Errorf("secure project temp root: %w", err)
	}
	return root, nil
}

// NewRunTempDir creates a private disposable directory under the project run root.
func NewRunTempDir() (string, error) {
	root, err := ProjectTempRoot()
	if err != nil {
		return "", err
	}
	runs := filepath.Join(root, "runs")
	if err := os.MkdirAll(runs, 0o700); err != nil {
		return "", fmt.Errorf("create project temp runs directory: %w", err)
	}
	if err := os.Chmod(runs, 0o700); err != nil {
		return "", fmt.Errorf("secure project temp runs directory: %w", err)
	}
	dir, err := os.MkdirTemp(runs, InternalName+"-")
	if err != nil {
		return "", fmt.Errorf("create project temp run directory: %w", err)
	}
	if err := writeRunTempOwner(dir); err != nil {
		cleanupErr := os.RemoveAll(dir)
		return "", errors.Join(fmt.Errorf("record temporary run owner: %w", err), cleanupErr)
	}
	return dir, nil
}

type runTempOwner struct {
	PID      int    `json:"pid"`
	Hostname string `json:"hostname"`
}

func writeRunTempOwner(dir string) error {
	hostname, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("resolve temporary run owner host: %w", err)
	}
	data, err := json.Marshal(runTempOwner{PID: os.Getpid(), Hostname: hostname})
	if err != nil {
		return fmt.Errorf("encode temporary run owner: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".owner.json"), data, 0o600); err != nil {
		return fmt.Errorf("write temporary run owner: %w", err)
	}
	return nil
}

// RunTempDirOwnerActive checks the process lease recorded when a run directory was created.
func RunTempDirOwnerActive(dir string) (bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, ".owner.json"))
	if err != nil {
		return false, fmt.Errorf("read temporary run owner: %w", err)
	}
	var owner runTempOwner
	if err := json.Unmarshal(data, &owner); err != nil {
		return false, fmt.Errorf("decode temporary run owner: %w", err)
	}
	if owner.PID <= 0 || owner.Hostname == "" {
		return false, errors.New("temporary run owner metadata is incomplete")
	}
	hostname, err := os.Hostname()
	if err != nil {
		return false, fmt.Errorf("resolve current host for temporary run: %w", err)
	}
	if hostname != owner.Hostname {
		return false, fmt.Errorf("temporary run belongs to host %q; owner liveness cannot be checked", owner.Hostname)
	}
	return processIsAlive(owner.PID)
}

// RemoveRunTempDir removes one complete run directory beneath the project run root.
func RemoveRunTempDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("temporary run directory is empty")
	}
	root, err := ProjectTempRoot()
	if err != nil {
		return err
	}
	runsRoot, err := filepath.Abs(filepath.Join(root, "runs"))
	if err != nil {
		return fmt.Errorf("resolve project temp runs directory: %w", err)
	}
	target, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("resolve temporary run directory: %w", err)
	}
	rel, err := filepath.Rel(runsRoot, target)
	if err != nil || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("refuse to remove path outside project temporary runs: %s", dir)
	}
	if filepath.Dir(rel) != "." || !strings.HasPrefix(filepath.Base(rel), InternalName+"-") {
		return fmt.Errorf("refuse to remove non-run temporary path: %s", dir)
	}
	return os.RemoveAll(target)
}
