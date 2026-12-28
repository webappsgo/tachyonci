package cli

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestCompletionScriptsCoverSupportedShells(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "sh", "dash", "ksh", "powershell", "pwsh"} {
		t.Run(shell, func(t *testing.T) {
			script, err := completionScript(shell)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(script, "--help") || !strings.Contains(script, "--shell") {
				t.Fatalf("completion script omits server flags: %q", script)
			}
		})
	}
	if _, err := completionScript("unknown"); err == nil {
		t.Fatal("completionScript(unknown) succeeded")
	}
}

func TestCompletionScriptUsesProvidedBinaryAndCommands(t *testing.T) {
	script, err := completionScriptFor("tachyonci-cli", "--server --lang projects", "bash")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "tachyonci-cli") || !strings.Contains(script, "--server") || !strings.Contains(script, "projects") {
		t.Fatalf("client completion script omitted its name or commands: %q", script)
	}
	if strings.Contains(script, "--maintenance") {
		t.Fatalf("client completion script contains server-only commands: %q", script)
	}
}

func TestDetectedShellAndCommandHelp(t *testing.T) {
	t.Setenv("SHELL", "/usr/bin/zsh")
	if got := detectedShell(); got != "zsh" {
		t.Fatalf("detectedShell() = %q, want zsh", got)
	}
	for _, args := range [][]string{
		{"--shell", "--help"},
		{"--shell", "-h"},
		{"--shell", "help"},
		{"--update", "--help"},
	} {
		if got := commandHelp(args, "shell", "update"); got == "" {
			t.Errorf("commandHelp(%v) = empty command", args)
		}
	}
	if got := commandHelp([]string{"--port", "--help"}, "shell"); got != "" {
		t.Fatal("commandHelp matched an unrelated flag")
	}
}

func TestHandleShellRejectsInvalidCommands(t *testing.T) {
	if err := HandleShell("unknown", "bash"); err == nil {
		t.Fatal("unknown shell command succeeded")
	}
	if err := HandleShell("completions", "unknown"); err == nil {
		t.Fatal("unknown shell succeeded")
	}

	oldArgs := os.Args
	t.Cleanup(func() { os.Args = oldArgs })
	os.Args = []string{"tachyonci", "--shell", "--help"}
	cfg, err := Parse("test")
	if err != nil || cfg.Shell != "help" {
		t.Fatalf("Parse(--shell --help) = (%+v, %v)", cfg, err)
	}
	os.Args = []string{"tachyonci", "--service", "--help"}
	cfg, err = Parse("test")
	if err != nil || cfg.Service != "help" || cfg.Shell != "" {
		t.Fatalf("Parse(--service --help) = (%+v, %v)", cfg, err)
	}
}

func TestHandleShellReturnsIOExitCodeWhenStdoutFails(t *testing.T) {
	writeErr := errors.New("pipe closed")
	for _, test := range []struct {
		name    string
		command string
		shell   string
		writer  io.Writer
	}{
		{name: "completion writer error", command: "completions", shell: "bash", writer: failingShellWriter{err: writeErr}},
		{name: "init short write", command: "init", shell: "bash", writer: shortShellWriter{}},
		{name: "help unavailable", command: "help"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := handleShellForBinary(test.writer, "tachyonci", test.command, test.shell, "--help")
			if err == nil {
				t.Fatal("handleShellForBinary() succeeded")
			}
			if code := ExitCode(err); code != 74 {
				t.Fatalf("ExitCode(%v) = %d, want 74", err, code)
			}
			if test.name == "completion writer error" && !errors.Is(err, writeErr) {
				t.Fatalf("write error %v does not wrap %v", err, writeErr)
			}
		})
	}
}

type failingShellWriter struct {
	err error
}

func (w failingShellWriter) Write([]byte) (int, error) {
	return 0, w.err
}

type shortShellWriter struct{}

func (shortShellWriter) Write(data []byte) (int, error) {
	return len(data) - 1, nil
}

func TestShellQuoteEscapesSingleQuotes(t *testing.T) {
	if got, want := shellQuote("path with 'quotes'"), `'path with '\''quotes'\'''`; got != want {
		t.Fatalf("shellQuote() = %q, want %q", got, want)
	}
}

func TestShellHelpDocumentsOutputIOExitCodeLast(t *testing.T) {
	help := shellHelp()
	if !strings.HasSuffix(strings.TrimSpace(help), "Exit Codes: 0 success, 1 general error, 2 usage, 74 I/O") {
		t.Fatalf("shell help does not end with the codes it can return: %q", help)
	}
}
