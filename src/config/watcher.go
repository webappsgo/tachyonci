package config

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/paths"
)

// RuntimeChange describes a successfully loaded configuration and/or an asset
// tree change. AssetsChanged is true when files under data_dir/assets change.
type RuntimeChange struct {
	Config        *Config
	AssetsChanged bool
}

// WatchRuntime polls server.yml, server.d/, secrets.yml, and assets/ and invokes
// onChange when a file is added, changed, or removed. A failed configuration
// reload keeps the last successfully loaded Config; malformed YAML files use
// their last parseable contents from loadFileConfig. The function returns when
// ctx is cancelled.
func WatchRuntime(ctx context.Context, interval time.Duration, onChange func(RuntimeChange)) error {
	if onChange == nil {
		return fmt.Errorf("configuration change callback is required")
	}
	if interval <= 0 {
		interval = time.Second
	}
	configState, assetsState, err := runtimeWatchState()
	if err != nil {
		return err
	}
	lastConfig, err := LoadRuntime()
	if err != nil {
		return fmt.Errorf("load initial runtime configuration: %w", err)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			nextConfigState, nextAssetsState, err := runtimeWatchState()
			if err != nil {
				log.Printf("WARN: config: could not inspect watched files: %v", err)
				continue
			}
			configChanged := nextConfigState != configState
			assetsChanged := nextAssetsState != assetsState
			configState, assetsState = nextConfigState, nextAssetsState
			if !configChanged && !assetsChanged {
				continue
			}
			if configChanged {
				loaded, loadErr := LoadRuntime()
				if loadErr != nil {
					log.Printf("WARN: config: reload failed; keeping last good configuration: %v", loadErr)
				} else {
					lastConfig = loaded
				}
			}
			onChange(RuntimeChange{Config: lastConfig, AssetsChanged: assetsChanged})
		}
	}
}

func runtimeWatchState() (string, string, error) {
	configDir := paths.ConfigDir()
	configFiles := make([]string, 0, 2)
	for _, name := range []string{"server.yml", "secrets.yml"} {
		candidate := filepath.Join(configDir, name)
		target, exists, err := secureConfigFile(candidate)
		if err != nil {
			log.Printf("WARN: config: excluding unsafe watched file %s: %v", name, err)
			continue
		}
		if exists {
			configFiles = append(configFiles, target)
		}
	}
	areaDir := paths.ConfigDropInDir()
	entries, err := os.ReadDir(areaDir)
	if err != nil && !os.IsNotExist(err) {
		return "", "", err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		candidate := filepath.Join(areaDir, name)
		target, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			if !os.IsNotExist(err) {
				log.Printf("WARN: config: could not inspect watched drop-in %s: %v", name, err)
			}
			continue
		}
		relative, err := filepath.Rel(areaDir, target)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			continue
		}
		info, err := os.Stat(target)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		configFiles = append(configFiles, target)
	}
	configDigest, err := digestWatchedFiles(configFiles)
	if err != nil {
		return "", "", err
	}
	assetsDigest, err := digestAssetTree(filepath.Join(paths.DataDir(), "assets"))
	if err != nil {
		return "", "", err
	}
	return configDigest, assetsDigest, nil
}

func digestWatchedFiles(files []string) (string, error) {
	sort.Strings(files)
	hash := sha256.New()
	for _, path := range files {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(hash, "%s\x00", filepath.Clean(path))
		_, _ = hash.Write(data)
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func digestAssetTree(root string) (string, error) {
	hash := sha256.New()
	if _, err := os.Stat(root); os.IsNotExist(err) {
		return fmt.Sprintf("%x", hash.Sum(nil)), nil
	} else if err != nil {
		return "", err
	}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(hash, "%s\x00%d\x00%d\x00%d\n", relative, info.Size(), info.ModTime().UnixNano(), info.Mode())
		if info.Mode().IsRegular() {
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			_, _ = hash.Write(content)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(hash, "%s\n", target)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}
