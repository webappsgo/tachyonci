package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOutputPreferencesLoadFromServerYAMLAndEnvironment(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("TACHYONCI_OUTPUT_COLOR", "")
	t.Setenv("TACHYONCI_OUTPUT_EMOJI", "")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("output:\n  color: yes\n  emoji: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	preferences, err := ReadOutputPreferences()
	if err != nil {
		t.Fatal(err)
	}
	if preferences.Color != "on" || preferences.Emoji == nil || *preferences.Emoji {
		t.Fatalf("file output preferences = %+v, want on and emoji false", preferences)
	}

	t.Setenv("TACHYONCI_OUTPUT_COLOR", "disabled")
	t.Setenv("TACHYONCI_OUTPUT_EMOJI", "oui")
	preferences, err = ReadOutputPreferences()
	if err != nil || preferences.Color != "off" || preferences.Emoji == nil || !*preferences.Emoji {
		t.Fatalf("environment output preferences = %+v, %v", preferences, err)
	}

	t.Setenv("TACHYONCI_OUTPUT_COLOR", "invalid")
	t.Setenv("TACHYONCI_OUTPUT_EMOJI", "invalid")
	preferences, err = ReadOutputPreferences()
	if err != nil || preferences.Color != "auto" || preferences.Emoji != nil {
		t.Fatalf("invalid environment output preferences = %+v, %v; want automatic defaults", preferences, err)
	}
	t.Setenv("TACHYONCI_OUTPUT_COLOR", "")
	t.Setenv("TACHYONCI_OUTPUT_EMOJI", "")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("output:\n  color: [invalid]\n  emoji: maybe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	preferences, err = ReadOutputPreferences()
	if err != nil || preferences.Color != "auto" || preferences.Emoji != nil {
		t.Fatalf("invalid file output preferences = %+v, %v; want automatic defaults", preferences, err)
	}
}
