package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRuntimeWatchStateTracksConfigurationAndAssetContents(t *testing.T) {
	configDir := configTestTempDir(t)
	dataDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("DATA_DIR", dataDir)
	areaDir := filepath.Join(configDir, "server.d")
	assetsDir := filepath.Join(dataDir, "assets")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(assetsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mainConfig := filepath.Join(configDir, "server.yml")
	areaConfig := filepath.Join(areaDir, "10-settings.yml")
	asset := filepath.Join(assetsDir, "logo.svg")
	for path, content := range map[string]string{
		mainConfig: "server:\n  mode: development\n",
		areaConfig: "server:\n  mode: debug\n",
		asset:      "<svg>logo-a</svg>",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	initialConfig, initialAssets, err := runtimeWatchState()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(areaConfig, []byte("server:\n  mode: release\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nextConfig, nextAssets, err := runtimeWatchState()
	if err != nil {
		t.Fatal(err)
	}
	if nextConfig == initialConfig || nextAssets != initialAssets {
		t.Fatalf("drop-in change produced config/assets digests %q/%q, want config change only", nextConfig, nextAssets)
	}
	if err := os.WriteFile(asset, []byte("<svg>logo-b</svg>"), 0o600); err != nil {
		t.Fatal(err)
	}
	assetConfig, assetState, err := runtimeWatchState()
	if err != nil {
		t.Fatal(err)
	}
	if assetConfig != nextConfig || assetState == nextAssets {
		t.Fatalf("asset change produced config/assets digests %q/%q, want assets change only", assetConfig, assetState)
	}
}

func TestRuntimeWatchStateExcludesDropInSymlinksOutsideAreaDirectory(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	areaDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(configTestTempDir(t), "external.yml")
	if err := os.WriteFile(external, []byte("server:\n  mode: development\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(areaDir, "external.yml")); err != nil {
		t.Fatal(err)
	}
	before, _, err := runtimeWatchState()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(external, []byte("server:\n  mode: debug\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	after, _, err := runtimeWatchState()
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("external drop-in symlink changed config digest from %q to %q", before, after)
	}
}
