package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/paths"
)

var (
	lookupRuntimeExecutable = exec.LookPath
	processReferenceScan    = scanProcessReferences
	runRuntimeCommand       = func(ctx context.Context, executable string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, executable, args...).CombinedOutput()
	}
)

func isRunDirectoryInUse(directory string) (bool, error) {
	active, err := paths.RunTempDirOwnerActive(directory)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if active {
		return true, nil
	}
	active, err = processReferenceScan(directory)
	if err != nil {
		return false, err
	}
	if active {
		return true, nil
	}
	return containerReferencesRunDirectory(directory)
}

func containerReferencesRunDirectory(directory string) (bool, error) {
	for _, runtime := range []string{"docker", "incus"} {
		executable, err := lookupRuntimeExecutable(runtime)
		if errors.Is(err, exec.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("locate %s runtime: %w", runtime, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		var inUse bool
		if runtime == "docker" {
			inUse, err = dockerReferencesRunDirectory(ctx, executable, directory)
		} else {
			inUse, err = incusReferencesRunDirectory(ctx, executable, directory)
		}
		cancel()
		if err != nil {
			return false, fmt.Errorf("check %s containers for temporary run use: %w", runtime, err)
		}
		if inUse {
			return true, nil
		}
	}
	return false, nil
}

func dockerReferencesRunDirectory(ctx context.Context, executable, directory string) (bool, error) {
	output, err := runRuntimeCommand(ctx, executable, "ps", "--filter", "name=^/"+paths.ProjectName+"-", "--format", "{{.Names}}")
	if err != nil {
		return false, fmt.Errorf("list running project containers: %w: %s", err, strings.TrimSpace(string(output)))
	}
	for _, name := range strings.Fields(string(output)) {
		if !strings.HasPrefix(name, paths.ProjectName+"-") {
			continue
		}
		output, err := runRuntimeCommand(ctx, executable, "inspect", "--format", "{{json .Mounts}} {{json .HostConfig.Devices}}", name)
		if err != nil {
			return false, fmt.Errorf("inspect project container %s: %w: %s", name, err, strings.TrimSpace(string(output)))
		}
		var mounts []struct {
			Source string `json:"Source"`
		}
		var devices []struct {
			PathOnHost string `json:"PathOnHost"`
		}
		decoder := json.NewDecoder(strings.NewReader(strings.TrimSpace(string(output))))
		if err := decoder.Decode(&mounts); err != nil {
			return false, fmt.Errorf("decode Docker mounts for %s: %w", name, err)
		}
		if err := decoder.Decode(&devices); err != nil {
			return false, fmt.Errorf("decode Docker devices for %s: %w", name, err)
		}
		for _, mount := range mounts {
			matches, err := pathsOverlap(mount.Source, directory)
			if err != nil {
				return false, fmt.Errorf("resolve Docker mount source %q for %s: %w", mount.Source, name, err)
			}
			if matches {
				return true, nil
			}
		}
		for _, device := range devices {
			matches, err := pathsOverlap(device.PathOnHost, directory)
			if err != nil {
				return false, fmt.Errorf("resolve Docker device source %q for %s: %w", device.PathOnHost, name, err)
			}
			if matches {
				return true, nil
			}
		}
	}
	return false, nil
}

func incusReferencesRunDirectory(ctx context.Context, executable, directory string) (bool, error) {
	output, err := runRuntimeCommand(ctx, executable, "list", "--format=json")
	if err != nil {
		return false, fmt.Errorf("list instances: %w: %s", err, strings.TrimSpace(string(output)))
	}
	var instances []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(output, &instances); err != nil {
		return false, fmt.Errorf("decode instance list: %w", err)
	}
	for _, instance := range instances {
		if !strings.HasPrefix(instance.Name, paths.ProjectName+"-") || !strings.EqualFold(instance.Status, "Running") {
			continue
		}
		output, err := runRuntimeCommand(ctx, executable, "config", "show", instance.Name, "--expanded", "--format=json")
		if err != nil {
			return false, fmt.Errorf("inspect project instance %s: %w: %s", instance.Name, err, strings.TrimSpace(string(output)))
		}
		var expanded struct {
			Devices map[string]map[string]string `json:"devices"`
		}
		if err := json.Unmarshal(output, &expanded); err != nil {
			return false, fmt.Errorf("decode expanded instance %s: %w", instance.Name, err)
		}
		for _, device := range expanded.Devices {
			matches, err := pathsOverlap(device["source"], directory)
			if err != nil {
				return false, fmt.Errorf("resolve Incus device source %q for %s: %w", device["source"], instance.Name, err)
			}
			if matches {
				return true, nil
			}
		}
	}
	return false, nil
}

func pathsOverlap(source, directory string) (bool, error) {
	if source == "" {
		return false, nil
	}
	source, err := filepath.Abs(source)
	if err != nil {
		return false, err
	}
	directory, err = filepath.Abs(directory)
	if err != nil {
		return false, err
	}
	if pathContains(source, directory) || pathContains(directory, source) {
		return true, nil
	}
	source, err = filepath.EvalSymlinks(source)
	if err != nil {
		return false, err
	}
	directory, err = filepath.EvalSymlinks(directory)
	if err != nil {
		return false, err
	}
	return pathContains(source, directory) || pathContains(directory, source), nil
}

func pathContains(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && (rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}
