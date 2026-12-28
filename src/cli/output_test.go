package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestColorAndEmojiOutputPreferences(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	if ColorEnabled("yes") != isTerminal(os.Stdout) {
		t.Fatal("truthy color did not respect terminal output")
	}
	if ColorEnabled("no") || ColorEnabled("off") || ColorEnabled("0") {
		t.Fatal("falsey color value enabled ANSI output")
	}
	if EmojiEnabled() != isTerminal(os.Stdout) {
		t.Fatal("emoji output did not respect terminal output")
	}
	t.Setenv("NO_COLOR", "1")
	if ColorEnabled("auto") || EmojiEnabled() {
		t.Fatal("plain-output preference did not disable color and emoji")
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if ColorEnabled("auto") || EmojiEnabled() {
		t.Fatal("TERM=dumb did not disable automatic color and emoji")
	}
	if ColorEnabled("on") != isTerminal(os.Stdout) {
		t.Fatal("explicit color did not respect terminal output under TERM=dumb")
	}
}

func TestTerminalColorUsesANSI256Index(t *testing.T) {
	if got := terminalColor("saved", "10"); got != "\033[38;5;10msaved\033[0m" {
		t.Fatalf("terminalColor() = %q", got)
	}
	t.Setenv("NO_COLOR", "1")
	if got := Colorize("saved", ColorSuccess, "dark", "on"); got != "saved" {
		t.Fatalf("Colorize with NO_COLOR = %q, want plain text", got)
	}
}

func TestIsTerminalForRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "output")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if isTerminal(file) {
		t.Fatal("regular file was detected as a terminal")
	}
}

func TestWritePIDFileIsDisabledInsideContainer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "server.pid")
	if err := WritePIDFile(path); err != nil {
		t.Fatalf("WritePIDFile() in container = %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("container wrote a host PID file: stat error = %v", err)
	}
}
