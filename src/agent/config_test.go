package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLoadAgentConfigReadsDurationValuesAndOverrides(t *testing.T) {
	dir := t.TempDir()
	config := `lang: en
server:
  primary: https://agent.example.test
  timeout: 12s
  retry_delay: 2s
  reconnect_delay: 7s
collection:
  interval: 30s
health:
  interval: 15s
update:
  check_interval: 3h
`
	if err := os.WriteFile(filepath.Join(dir, "agent.yml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadAgentConfig(ConfigOverrides{ConfigDir: dir, Server: "http://localhost:8080"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != "http://localhost:8080" {
		t.Fatalf("server override was not applied: %q", cfg.Server.Primary)
	}
	if time.Duration(cfg.Server.Timeout) != 12*time.Second || time.Duration(cfg.Collection.Interval) != 30*time.Second || time.Duration(cfg.Update.CheckInterval) != 3*time.Hour {
		t.Fatalf("duration config not parsed: timeout=%s collection=%s update=%s", time.Duration(cfg.Server.Timeout), time.Duration(cfg.Collection.Interval), time.Duration(cfg.Update.CheckInterval))
	}
}

func TestLoadAgentOutputPreferencesAndEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TACHYONCI_OUTPUT_COLOR", "")
	t.Setenv("TACHYONCI_OUTPUT_EMOJI", "")
	content := "output:\n  color: enabled\n  emoji: false\n"
	if err := os.WriteFile(filepath.Join(dir, "agent.yml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadAgentConfig(ConfigOverrides{ConfigDir: dir})
	if err != nil || cfg.Output.Color != "on" || !cfg.Output.Emoji.Set || cfg.Output.Emoji.Value {
		t.Fatalf("file output preferences = %+v, %v", cfg.Output, err)
	}
	t.Setenv("TACHYONCI_OUTPUT_COLOR", "no")
	t.Setenv("TACHYONCI_OUTPUT_EMOJI", "oui")
	cfg, _, err = loadAgentConfig(ConfigOverrides{ConfigDir: dir})
	if err != nil || cfg.Output.Color != "off" || !cfg.Output.Emoji.Set || !cfg.Output.Emoji.Value {
		t.Fatalf("environment output preferences = %+v, %v", cfg.Output, err)
	}
	cfg, _, err = loadAgentConfig(ConfigOverrides{ConfigDir: dir, OutputColor: "1", OutputColorSet: true})
	if err != nil || cfg.Output.Color != "on" {
		t.Fatalf("CLI output color override = %+v, %v", cfg.Output, err)
	}
	t.Setenv("TACHYONCI_OUTPUT_COLOR", "")
	t.Setenv("TACHYONCI_OUTPUT_EMOJI", "")
	if err := os.WriteFile(filepath.Join(dir, "agent.yml"), []byte("output:\n  color: [invalid]\n  emoji: maybe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err = loadAgentConfig(ConfigOverrides{ConfigDir: dir})
	if err != nil || cfg.Output.Color != "auto" || cfg.Output.Emoji.Set {
		t.Fatalf("invalid file output preferences = %+v, %v; want automatic defaults", cfg.Output, err)
	}
}

func TestSaveAgentConfigStoresTokenInPrivateConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "agent.yml")
	cfg := defaultAgentConfig()
	cfg.Auth.Token = testToken
	if err := saveAgentConfig(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	configContent, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(configContent) == "" || !contains(string(configContent), testToken) {
		t.Fatal("agent token was not saved in the YAML config")
	}
	configInfo, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if configInfo.Mode().Perm() != 0o600 {
		if runtime.GOOS != "windows" {
			t.Fatalf("config permissions = %o, want 600", configInfo.Mode().Perm())
		}
	}
	if _, err := readPrivateAgentConfig(configPath); err != nil {
		t.Fatalf("readPrivateAgentConfig() rejected saved config: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(configPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readPrivateAgentConfig(configPath); err == nil {
			t.Fatal("readPrivateAgentConfig() accepted a group/world-readable file")
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "agent.token")); !os.IsNotExist(err) {
		t.Fatalf("saveAgentConfig created legacy token file: %v", err)
	}
}

func TestReadAgentTokenFileAndStandardInput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte(testToken+"\nignored"), 0o600); err != nil {
		t.Fatal(err)
	}
	token, err := readPrivateAgentToken(path)
	if err != nil || token != testToken {
		t.Fatalf("readPrivateAgentToken() = %q, %v", token, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readPrivateAgentToken(path); err == nil {
			t.Fatal("readPrivateAgentToken() accepted a group/world-readable file")
		}
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.WriteString(testToken + "\nignored\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	token, err = readAgentTokenLine(reader)
	_ = reader.Close()
	if err != nil || token != testToken {
		t.Fatalf("readAgentTokenLine() = %q, %v", token, err)
	}
}

type failingAgentTokenReader struct{}

func (failingAgentTokenReader) Read([]byte) (int, error) {
	return 0, errors.New("token stream failed")
}

func TestReadAgentTokenLineExitCodes(t *testing.T) {
	for _, test := range []struct {
		name   string
		reader io.Reader
		want   int
	}{
		{name: "empty input is invalid token", reader: strings.NewReader("\n"), want: 77},
		{name: "oversized input is invalid token", reader: strings.NewReader(strings.Repeat("x", 4098)), want: 77},
		{name: "stream error is I/O failure", reader: failingAgentTokenReader{}, want: 74},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := readAgentTokenLine(test.reader); err == nil {
				t.Fatal("readAgentTokenLine() returned no error")
			} else if got := agentExitCode(err); got != test.want {
				t.Fatalf("agentExitCode(readAgentTokenLine()) = %d, want %d", got, test.want)
			}
		})
	}
}

func contains(value, needle string) bool {
	for i := 0; i+len(needle) <= len(value); i++ {
		if value[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
