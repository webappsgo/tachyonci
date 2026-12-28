package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestFromCommandLineCopiesRuntimeOptionsAndHandlesNil(t *testing.T) {
	if got := FromCommandLine(nil); got != nil {
		t.Fatalf("FromCommandLine(nil) = %#v, want nil", got)
	}

	parsed := &config.CommandLine{
		Mode: "development", ConfigDir: "/etc/tachyonci", DataDir: "/var/lib/tachyonci",
		CacheDir: "/var/cache/tachyonci", LogDir: "/var/log/tachyonci", BackupDir: "/var/backups/tachyonci",
		PIDFile: "/run/tachyonci.pid", Address: "127.0.0.1", Port: 64580, BaseURL: "/tachyonci",
		Daemon: true, Debug: true, Color: "off", Lang: "en", ShowHelp: true,
		ShowVersion: true, ShowStatus: true, Service: "restart", Maintenance: "restore",
		MaintenanceArg: "backup.tar", Update: "branch", UpdateBranch: "beta",
		Shell: "completions", ShellArg: "zsh",
	}
	want := &Config{
		Mode: "development", ConfigDir: "/etc/tachyonci", DataDir: "/var/lib/tachyonci",
		CacheDir: "/var/cache/tachyonci", LogDir: "/var/log/tachyonci", BackupDir: "/var/backups/tachyonci",
		PIDFile: "/run/tachyonci.pid", Address: "127.0.0.1", Port: 64580, BaseURL: "/tachyonci",
		Daemon: true, Debug: true, Color: "off", Lang: "en", ShowHelp: true,
		ShowVersion: true, ShowStatus: true, Service: "restart", Maintenance: "restore",
		MaintenanceArg: "backup.tar", Update: "branch", UpdateBranch: "beta",
		Shell: "completions", ShellArg: "zsh",
	}
	if got := FromCommandLine(parsed); *got != *want {
		t.Fatalf("FromCommandLine() = %#v, want %#v", got, want)
	}
}

func TestParseArgsNormalizesAndRejectsInvalidServerOptions(t *testing.T) {
	got, err := ParseArgs([]string{
		"--mode", "devel", "--port", "64580", "--baseurl", "/tachyonci", "--color", "no", "--debug",
	}, "test-version")
	if err != nil {
		t.Fatalf("ParseArgs(valid options) error = %v", err)
	}
	if got.Mode != "development" || got.Port != 64580 || got.BaseURL != "/tachyonci" || got.Color != "off" || !got.Debug {
		t.Fatalf("ParseArgs(valid options) = %#v", got)
	}

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{name: "unknown flag", args: []string{"--unknown"}, want: "flag provided but not defined"},
		{name: "port out of range", args: []string{"--port", "65536"}, want: "invalid --port"},
		{name: "unrooted base URL", args: []string{"--baseurl", "tachyonci"}, want: "absolute URL path"},
		{name: "directory traversal", args: []string{"--config", "../etc/tachyonci"}, want: "path traversal is not allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseArgs(tc.args, "test-version")
			if err == nil || got != nil || !containsError(err, tc.want) {
				t.Fatalf("ParseArgs(%v) = (%#v, %v), want error containing %q", tc.args, got, err, tc.want)
			}
		})
	}
}

func containsError(err error, want string) bool {
	return err != nil && strings.Contains(err.Error(), want)
}

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name   string
		config Config
		valid  bool
	}{
		{name: "defaults", valid: true},
		{name: "supported values", config: Config{Mode: "development", Color: "YES", Port: 65535, BaseURL: "/tachyonci"}, valid: true},
		{name: "mode shortcuts", config: Config{Mode: "devel"}, valid: true},
		{name: "invalid mode", config: Config{Mode: "testing"}},
		{name: "invalid color falls back to auto", config: Config{Color: "sometimes"}, valid: true},
		{name: "port too low", config: Config{Port: -1}},
		{name: "port too high", config: Config{Port: 65536}},
		{name: "base URL must be rooted", config: Config{BaseURL: "tachyonci"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.validate()
			if (err == nil) != tt.valid {
				t.Fatalf("validate() error = %v, valid = %v", err, tt.valid)
			}
		})
	}
	for _, tc := range []struct{ input, want string }{{"dev", "development"}, {"devel", "development"}, {"prod", "production"}} {
		cfg := Config{Mode: tc.input}
		if err := cfg.validate(); err != nil || cfg.Mode != tc.want {
			t.Errorf("validate mode %q = %q, %v; want %q", tc.input, cfg.Mode, err, tc.want)
		}
	}
}

func TestShouldRunServer(t *testing.T) {
	if !(&Config{}).ShouldRunServer() {
		t.Fatal("empty config should run the server")
	}
	for _, config := range []Config{
		{ShowHelp: true},
		{ShowVersion: true},
		{ShowStatus: true},
		{Shell: "help"},
		{Service: "help"},
		{Maintenance: "help"},
		{Update: "check"},
	} {
		if config.ShouldRunServer() {
			t.Errorf("config %#v should not run the server", config)
		}
	}
}

func TestApplyEnvironmentExportsSetValues(t *testing.T) {
	cfg := &Config{ConfigDir: "/tmp/config", DataDir: "/tmp/data", CacheDir: "/tmp/cache", LogDir: "/tmp/log", BackupDir: "/tmp/backup", Mode: "debug", Address: "127.0.0.1", Port: 8080}
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "MODE", "LISTEN", "PORT", "DEBUG"} {
		t.Setenv(name, os.Getenv(name))
	}
	t.Setenv("DEBUG", "false")
	cfg.Debug = true
	if err := cfg.ApplyEnvironment(); err != nil {
		t.Fatalf("ApplyEnvironment() error = %v", err)
	}
	for name, want := range map[string]string{
		"CONFIG_DIR": cfg.ConfigDir, "DATA_DIR": cfg.DataDir, "CACHE_DIR": cfg.CacheDir,
		"LOG_DIR": cfg.LogDir, "BACKUP_DIR": cfg.BackupDir, "MODE": cfg.Mode,
		"LISTEN": cfg.Address, "PORT": "8080",
		"DEBUG": "true",
	} {
		if got := os.Getenv(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}
