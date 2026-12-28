package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestURLDetectionDefaultsAndOverrides(t *testing.T) {
	defaults, err := buildURLDetectionSettings(fileURLDetection{})
	if err != nil {
		t.Fatal(err)
	}
	if !defaults.Learning || defaults.MinSamples != 3 || defaults.SampleWindow != 5*time.Minute || !defaults.LogChanges || !defaults.LiveReload {
		t.Fatalf("URL detection defaults = %+v", defaults)
	}
	off := false
	minSamples := 7
	settings, err := buildURLDetectionSettings(fileURLDetection{
		Learning: &off, MinSamples: &minSamples, SampleWindow: "12m", LogChanges: &off, LiveReload: &off,
	})
	if err != nil {
		t.Fatal(err)
	}
	if settings.Learning || settings.MinSamples != 7 || settings.SampleWindow != 12*time.Minute || settings.LogChanges || settings.LiveReload {
		t.Fatalf("URL detection overrides = %+v", settings)
	}
}

func TestValidatePublicOrigin(t *testing.T) {
	for _, value := range []string{"", "https://example.test", "http://127.0.0.1:8080", "http://service.onion"} {
		if err := ValidatePublicOrigin(value); err != nil {
			t.Errorf("ValidatePublicOrigin(%q) = %v", value, err)
		}
	}
	for _, value := range []string{
		"http://example.test", "https://example.test/path", "https://user@example.test",
		"https://example.test?query=1", "https://example.test:70000", "https://8.8.8.8",
	} {
		if err := ValidatePublicOrigin(value); err == nil {
			t.Errorf("ValidatePublicOrigin(%q) accepted an invalid origin", value)
		}
	}
}

func TestSetURLSettingsPersistsDropIn(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	want := URLDetectionSettings{Learning: false, MinSamples: 4, SampleWindow: 10 * time.Minute, LogChanges: false, LiveReload: true}
	if err := SetURLSettings(want, "https://public.example.test"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.d", "url.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"public_origin: https://public.example.test", "learning: false", "min_samples: 4", "sample_window: 10m", "log_changes: false", "live_reload: true"} {
		if !strings.Contains(string(data), value) {
			t.Errorf("URL settings drop-in is missing %q:\n%s", value, data)
		}
	}
	loaded, err := LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.URLDetection != want || loaded.Server.PublicOrigin != "https://public.example.test" {
		t.Fatalf("loaded URL settings = %+v, public origin %q", loaded.Server.URLDetection, loaded.Server.PublicOrigin)
	}
}
