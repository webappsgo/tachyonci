package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadParsesArgumentsBeforeReadingFiles(t *testing.T) {
	root := filepath.Join(t.TempDir(), "config-not-created")
	t.Setenv("CONFIG_DIR", "")
	cfg, err := Load([]string{"--help", "--config", root})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Arguments == nil || !cfg.Arguments.ShowHelp {
		t.Fatalf("arguments = %+v, want help command", cfg.Arguments)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("Load() touched file-backed config directory before app startup: stat error = %v", err)
	}
}

func TestLoadAppliesValidatedArgumentOverrides(t *testing.T) {
	for _, key := range []string{"MODE", "LISTEN", "PORT", "DEBUG", "CONFIG_DIR"} {
		t.Setenv(key, "")
	}
	configDir := filepath.Join(t.TempDir(), "config")
	cfg, err := Load([]string{"--mode", "devel", "--address", "127.0.0.1", "--port", "8123", "--config", configDir})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Arguments.Mode != "development" || cfg.Arguments.Port != 8123 {
		t.Fatalf("parsed arguments = %+v", cfg.Arguments)
	}
	for key, want := range map[string]string{"MODE": "development", "LISTEN": "127.0.0.1", "PORT": "8123", "CONFIG_DIR": configDir} {
		if got := os.Getenv(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
}

func TestExplicitDebugFalseOverridesDebugMode(t *testing.T) {
	t.Setenv("MODE", "")
	t.Setenv("DEBUG", "")
	if _, err := Load([]string{"--mode", "debug", "--debug=false"}); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got := os.Getenv("MODE"); got != "debug" {
		t.Errorf("MODE = %q, want debug", got)
	}
	if got := os.Getenv("DEBUG"); got != "false" {
		t.Errorf("DEBUG = %q, want explicit false", got)
	}
}

func TestPortFlagAcceptsDualListenerForm(t *testing.T) {
	t.Setenv("PORT", "")
	arguments, err := ParseArgs([]string{"--port", "8090,8443"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if arguments.Port != 8090 || arguments.HTTPSPort != 8443 || !arguments.PortSet {
		t.Fatalf("dual-port arguments = %+v", arguments)
	}
	if err := arguments.ApplyEnvironment(); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("PORT"); got != "8090,8443" {
		t.Fatalf("PORT = %q, want dual listener value", got)
	}
	if _, err := ParseArgs([]string{"--port", "8090,8443,9443"}, "test"); err == nil {
		t.Fatal("--port accepted more than two listeners")
	}
}

func TestParseArgsMarksUsageFailures(t *testing.T) {
	for _, args := range [][]string{
		{"--unknown"},
		{"--port", "8090,8443,9443"},
		{"--mode", "invalid"},
		{"--service", "restart", "unexpected"},
	} {
		if _, err := ParseArgs(args, "test"); !IsArgumentError(err) {
			t.Errorf("ParseArgs(%v) error = %v, want ArgumentError", args, err)
		}
	}
}

func TestColorFlagAcceptsTruthyAndFalsyValues(t *testing.T) {
	for _, test := range []struct{ input, want string }{{"on", "on"}, {"enabled", "on"}, {"yes", "on"}, {"off", "off"}, {"0", "off"}, {"no", "off"}, {"auto", "auto"}} {
		arguments, err := ParseArgs([]string{"--color", test.input}, "test")
		if err != nil || arguments.Color != test.want {
			t.Errorf("ParseArgs(--color %s) = (%+v, %v), want color %q", test.input, arguments, err, test.want)
		}
	}
	if arguments, err := ParseArgs([]string{"--color", "sometimes"}, "test"); err != nil || arguments.Color != "auto" {
		t.Fatalf("invalid --color should fall back to auto: arguments=%+v error=%v", arguments, err)
	}
}

func TestSafeDirPathPreservesDirectoriesAndRejectsUnsafeInput(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
		bad   bool
	}{
		{input: "/var/lib/tachyonci", want: filepath.Clean("/var/lib/tachyonci")},
		{input: "./runtime/../cache", bad: true},
		{input: "runtime/cache", want: filepath.Clean("runtime/cache")},
		{input: "runtime\ncache", bad: true},
		{input: "", bad: true},
	} {
		got, err := SafeDirPath(test.input)
		if test.bad {
			if err == nil {
				t.Errorf("SafeDirPath(%q) = %q, want error", test.input, got)
			}
			continue
		}
		if err != nil || got != test.want {
			t.Errorf("SafeDirPath(%q) = (%q, %v), want %q", test.input, got, err, test.want)
		}
	}
}

func TestSafeBaseURL(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
		bad   bool
	}{
		{input: "", want: "/"},
		{input: "/", want: "/"},
		{input: "/myproject", want: "/myproject"},
		{input: "/nested/app_1", want: "/nested/app_1"},
		{input: "myproject", bad: true},
		{input: "/myproject/", bad: true},
		{input: "/../private", bad: true},
		{input: "/api.v1", bad: true},
		{input: "/a%2fb", bad: true},
	} {
		got, err := SafeBaseURL(test.input)
		if test.bad {
			if err == nil {
				t.Errorf("SafeBaseURL(%q) = %q, want error", test.input, got)
			}
			continue
		}
		if err != nil || got != test.want {
			t.Errorf("SafeBaseURL(%q) = (%q, %v), want %q", test.input, got, err, test.want)
		}
	}
}

func TestExplicitEmptyBaseURLSelectsRoot(t *testing.T) {
	arguments, err := ParseArgs([]string{"--baseurl", ""}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if !arguments.BaseURLSet || arguments.BaseURL != "/" {
		t.Fatalf("empty --baseurl parsed as %+v, want explicit root prefix", arguments)
	}
}
