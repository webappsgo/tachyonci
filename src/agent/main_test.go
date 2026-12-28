package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func captureAgentOutput(t *testing.T, target **os.File, run func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := *target
	*target = writer
	defer func() { *target = previous }()
	run()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if _, err := output.ReadFrom(reader); err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	return output.String()
}

func TestAgentRunHelpVersionAndArgumentErrors(t *testing.T) {
	oldArgs := os.Args
	os.Args = []string{"/usr/local/bin/tachyonci-agent"}
	t.Cleanup(func() { os.Args = oldArgs })
	help := captureAgentOutput(t, &os.Stdout, func() {
		if err := run([]string{"--help"}); err != nil {
			t.Fatalf("run(--help) error = %v", err)
		}
	})
	if !strings.Contains(help, "Usage: tachyonci-agent") || !strings.Contains(help, "--service CMD") {
		t.Fatalf("agent help output is incomplete: %q", help)
	}

	version := captureAgentOutput(t, &os.Stdout, func() {
		if err := run([]string{"--version"}); err != nil {
			t.Fatalf("run(--version) error = %v", err)
		}
	})
	if !strings.Contains(version, "tachyonci-agent "+Version) || !strings.Contains(version, "Built: "+BuildDate) {
		t.Fatalf("agent version output is incomplete: %q", version)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{args: []string{"--color", "purple"}, want: "agent token is required"},
		{args: []string{"--update", "nightly"}, want: "--update must be check or yes"},
		{args: []string{"unknown"}, want: "unknown command"},
	} {
		if err := run(tc.args); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("run(%v) error = %v, want %q", tc.args, err, tc.want)
		}
	}
}

func TestAgentStartupBannerUsesSharedPlainLayout(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	oldArgs := os.Args
	os.Args = []string{"/usr/local/bin/tachyonci-agent"}
	t.Cleanup(func() { os.Args = oldArgs })
	output := captureAgentOutput(t, &os.Stdout, func() {
		printAgentStartupBanner(&Agent{
			config: AgentConfig{
				Language: "en",
				Server:   ServerConfig{Primary: "https://ci.example.test"},
				Identity: IdentityConfig{Hostname: "builder-01", Tags: []string{"linux", "amd64"}},
			},
			state: runtimeState{Status: "starting", StartedAt: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)},
		})
	})
	for _, expected := range []string{
		"tachyonci-agent · devel", "Running in mode:", "Server: https://ci.example.test",
		"Hostname: builder-01", "Tags: linux, amd64", "Waiting for server (retrying)", "Agent started on",
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("banner missing %q: %s", expected, output)
		}
	}
	if strings.Contains(output, "🚀") || strings.Contains(output, "╭") {
		t.Fatalf("plain banner contains decoration: %s", output)
	}
}

func TestAgentShellDetectionAndOutput(t *testing.T) {
	for _, tc := range []struct{ shell, want string }{
		{shell: "/bin/zsh", want: "zsh"},
		{shell: "powershell.exe", want: "powershell"},
		{shell: "pwsh.exe", want: "pwsh"},
	} {
		t.Setenv("SHELL", tc.shell)
		t.Setenv("COMSPEC", "")
		if got := detectShell(); got != tc.want {
			t.Errorf("detectShell() = %q, want %q", got, tc.want)
		}
	}
	t.Setenv("SHELL", "")
	t.Setenv("COMSPEC", `C:\Windows\System32\cmd.exe`)
	if got := detectShell(); got != "cmd" {
		t.Fatalf("detectShell(COMSPEC) = %q, want cmd", got)
	}

	completions := captureAgentOutput(t, &os.Stdout, func() {
		if err := printShell("completions", "bash"); err != nil {
			t.Fatalf("printShell(completions) error = %v", err)
		}
	})
	if !strings.Contains(completions, "complete -F") {
		t.Fatalf("bash completions output = %q", completions)
	}
	init := captureAgentOutput(t, &os.Stdout, func() {
		if err := printShell("init", "fish"); err != nil {
			t.Fatalf("printShell(init) error = %v", err)
		}
	})
	if !strings.Contains(init, "| source") {
		t.Fatalf("fish init output = %q", init)
	}
	for _, tc := range []struct{ operation, shell, want string }{
		{"unsupported", "bash", "operation must be"},
		{"init", "", "shell name is required"},
		{"completions", "unsupported", "unsupported shell"},
	} {
		if err := printShell(tc.operation, tc.shell); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("printShell(%q, %q) error = %v, want %q", tc.operation, tc.shell, err, tc.want)
		}
	}
}

func TestNormalizeAgentArgsAndParseInterval(t *testing.T) {
	got := normalizeAgentArgs([]string{"--service", "--install", "--update", "yes", "--service", "run"})
	want := []string{"--service", "install", "--update", "yes", "--service", "run"}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("normalizeAgentArgs() = %v, want %v", got, want)
	}
	for _, tc := range []struct {
		input string
		want  time.Duration
		bad   bool
	}{
		{input: "3m", want: 3 * time.Minute},
		{input: "90", want: 90 * time.Second},
		{input: "0", bad: true},
		{input: "invalid", bad: true},
	} {
		got, err := parseInterval(tc.input)
		if (err != nil) != tc.bad || (!tc.bad && got != tc.want) {
			t.Errorf("parseInterval(%q) = (%s, %v), want %s (error=%t)", tc.input, got, err, tc.want, tc.bad)
		}
	}
}

func TestAgentShowStatusReportsHealthyAndUnhealthyState(t *testing.T) {
	dataDir := t.TempDir()
	statusPath := filepath.Join(dataDir, "agent", "status.json")
	if err := os.MkdirAll(filepath.Dir(statusPath), 0o700); err != nil {
		t.Fatal(err)
	}
	writeState := func(state runtimeState) {
		t.Helper()
		content, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statusPath, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeState(runtimeState{AgentID: "agent-1", Name: "builder", Server: "https://server.example", Status: "connected", LastHeartbeat: time.Now()})
	output := captureAgentOutput(t, &os.Stdout, func() {
		if err := showStatus(dataDir); err != nil {
			t.Fatalf("showStatus(healthy) error = %v", err)
		}
	})
	if !strings.Contains(output, "Hostname: builder") || !strings.Contains(output, "Status: [OK] connected") {
		t.Fatalf("healthy status output = %q", output)
	}
	writeState(runtimeState{Status: "disconnected"})
	if err := showStatus(dataDir); err == nil || !strings.Contains(err.Error(), "unhealthy or disconnected") {
		t.Fatalf("showStatus(disconnected) error = %v", err)
	}
	output = captureAgentOutput(t, &os.Stdout, func() {
		if err := checkStatus(dataDir); err == nil || !strings.Contains(err.Error(), "unhealthy or disconnected") {
			t.Fatalf("checkStatus(disconnected) error = %v", err)
		} else if got := agentExitCode(err); got != 1 {
			t.Fatalf("checkStatus(disconnected) exit code = %d, want 1", got)
		}
	})
	if output != "" {
		t.Fatalf("unhealthy --status output went to stdout: %q", output)
	}
	if err := os.WriteFile(statusPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := showStatus(dataDir); err == nil || !strings.Contains(err.Error(), "decode agent status") {
		t.Fatalf("showStatus(malformed) error = %v", err)
	}
}

func TestAgentRejectsTokenCommandLineFlag(t *testing.T) {
	err := run([]string{"--token", testToken})
	if err == nil || !strings.Contains(err.Error(), "flag provided but not defined") {
		t.Fatalf("run(--token) error = %v; want unsupported flag error", err)
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatal("unsupported token flag error exposed the token value")
	}
}

func TestLoadAgentConfigReadsTokenFileFromStandardInput(t *testing.T) {
	t.Setenv("TACHYONCI_AGENT_TOKEN", "")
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
	previous := os.Stdin
	os.Stdin = reader
	t.Cleanup(func() {
		os.Stdin = previous
		_ = reader.Close()
	})
	cfg, _, err := loadAgentConfig(ConfigOverrides{ConfigDir: t.TempDir(), TokenFile: "-"})
	if err != nil || cfg.Auth.Token != testToken {
		t.Fatalf("loadAgentConfig(--token-file -) = token present %t, error %v", cfg.Auth.Token != "", err)
	}
}
