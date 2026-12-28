package banner

import (
	"os"
	"strings"
	"testing"
)

func TestRenderBoxUsesDisplayWidthAndRejectsOverflow(t *testing.T) {
	groups := [][]Line{{{Plain: "TachyonCI", Fancy: "🚀 TachyonCI"}}, {{Plain: "Listening on https://example.test"}}}
	boxed, ok := renderBox(groups, 80)
	if !ok {
		t.Fatal("expected banner to fit")
	}
	if !strings.Contains(boxed, "├") || !strings.Contains(boxed, "🚀 TachyonCI") {
		t.Fatalf("boxed banner missing decoration or group divider: %q", boxed)
	}
	if _, ok := renderBox(groups, 20); ok {
		t.Fatal("oversized banner unexpectedly fit")
	}
}

func TestRenderUsesPlainLinesForPipedOutputAndKeepsAfterLines(t *testing.T) {
	original := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	t.Cleanup(func() {
		os.Stdout = original
		_ = reader.Close()
		_ = writer.Close()
	})
	got := Render(Banner{
		Groups: [][]Line{{{Icon: "🚀", Plain: "TachyonCI", Fancy: "🚀 TachyonCI"}}, {{Icon: "📡", Plain: "Listening on https://example.test"}}},
		Micro:  "TachyonCI https://example.test",
		After:  []string{"Setup URL: https://example.test/setup"},
		Color:  true,
	})
	if strings.Contains(got, "🚀") || strings.Contains(got, "📡") || strings.Contains(got, "╭") {
		t.Fatalf("piped output contains decoration: %q", got)
	}
	if !strings.Contains(got, "TachyonCI\nListening on https://example.test\nSetup URL:") {
		t.Fatalf("plain banner lines are missing or out of order: %q", got)
	}
}
