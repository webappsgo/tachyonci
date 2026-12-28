package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigureLogOutputUsesConfiguredSlogLevel(t *testing.T) {
	for _, test := range []struct {
		name    string
		level   string
		visible []string
		hidden  []string
	}{
		{name: "debug", level: "debug", visible: []string{"debug message", "info message", "warn message", "error message"}},
		{name: "default", visible: []string{"info message", "warn message", "error message"}, hidden: []string{"debug message"}},
		{name: "info", level: "info", visible: []string{"info message", "warn message", "error message"}, hidden: []string{"debug message"}},
		{name: "warn", level: "warn", visible: []string{"warn message", "error message"}, hidden: []string{"debug message", "info message"}},
		{name: "error", level: "error", visible: []string{"error message"}, hidden: []string{"debug message", "info message", "warn message"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			previous := slog.Default()
			t.Cleanup(func() { slog.SetDefault(previous) })

			var output bytes.Buffer
			if err := configureLogOutput(&output, test.level); err != nil {
				t.Fatalf("configureLogOutput: %v", err)
			}
			slog.Debug("debug message")
			slog.Info("info message")
			slog.Warn("warn message")
			slog.Error("error message")

			got := output.String()
			for _, message := range test.visible {
				if !strings.Contains(got, message) {
					t.Errorf("level %q omitted %q from structured text output %q", test.level, message, got)
				}
			}
			for _, message := range test.hidden {
				if strings.Contains(got, message) {
					t.Errorf("level %q logged filtered message %q in %q", test.level, message, got)
				}
			}
		})
	}
}

func TestConfigureLogOutputRejectsUnsupportedLevel(t *testing.T) {
	if err := configureLogOutput(&bytes.Buffer{}, "verbose"); err == nil {
		t.Fatal("configureLogOutput accepted unsupported level")
	}
}

func TestParseLogSize(t *testing.T) {
	for _, test := range []struct {
		input string
		want  int64
	}{
		{"2KB", 2 * 1024},
		{"3 mb", 3 * 1024 * 1024},
		{"1GB", 1024 * 1024 * 1024},
		{"0", 10 * 1024 * 1024},
		{"invalid", 10 * 1024 * 1024},
	} {
		if got := parseLogSize(test.input); got != test.want {
			t.Errorf("parseLogSize(%q) = %d, want %d", test.input, got, test.want)
		}
	}
}

func TestRotatingLogWriterRotatesAndCloses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	writer := &rotatingLogWriter{path: path, maxSize: 5, maxFiles: 2}
	if n, err := writer.Write([]byte("first")); err != nil || n != 5 {
		t.Fatalf("first Write() = %d, %v", n, err)
	}
	if n, err := writer.Write([]byte("next")); err != nil || n != 4 {
		t.Fatalf("second Write() = %d, %v", n, err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{path: "next", path + ".1": "first"} {
		got, err := os.ReadFile(name)
		if err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	if err := writer.Close(); err != nil {
		t.Errorf("second Close() = %v", err)
	}
}

func TestRotatingLogWriterWithoutBackupsTruncates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	writer := &rotatingLogWriter{path: path, maxSize: 3}
	_, _ = writer.Write([]byte("old"))
	if _, err := writer.Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "new" {
		t.Fatalf("log content = %q, %v", got, err)
	}
}
