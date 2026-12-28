package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/webappsgo/tachyonci/src/common/terminal"
)

func TestSetupResizeUsesTerminalSizeMode(t *testing.T) {
	model := setupModel{sizeMode: terminal.SizeModeStandard}
	updated, command := model.Update(tea.WindowSizeMsg{Width: 30, Height: 7})
	if command != nil {
		t.Fatal("resize returned an unexpected command")
	}
	result := updated.(setupModel)
	if result.width != 30 || result.height != 7 || result.sizeMode != terminal.SizeModeMicro {
		t.Fatalf("resized model = width %d, height %d, mode %v", result.width, result.height, result.sizeMode)
	}
}

func TestCompactSetupShowsOnlyFocusedControlAndMasksToken(t *testing.T) {
	model := setupModel{
		styles:   CurrentTUIStyles("dark"),
		focus:    1,
		token:    "private-token-value",
		width:    60,
		height:   18,
		sizeMode: terminal.SizeModeCompact,
	}
	content := model.View().Content
	if !strings.Contains(content, "Step 2/7: API token (optional)") {
		t.Fatalf("compact setup does not identify the focused step: %q", content)
	}
	if strings.Contains(content, model.token) {
		t.Fatal("compact setup exposed the API token")
	}
	if strings.Contains(content, "Server URL:") {
		t.Fatal("compact setup rendered an unfocused control")
	}
}

func TestMicroSetupFitsNarrowTerminal(t *testing.T) {
	model := setupModel{
		styles:    CurrentTUIStyles("dark"),
		serverURL: "https://example.invalid/a-very-long-server-path",
		width:     30,
		height:    7,
		sizeMode:  terminal.SizeModeMicro,
	}
	content := model.View().Content
	for _, line := range strings.Split(content, "\n") {
		if width := len([]rune(line)); width > model.width {
			t.Errorf("micro setup line is %d columns at width %d: %q", width, model.width, line)
		}
	}
	if !strings.Contains(content, "Tab/Enter") || !strings.Contains(content, "Esc/q") {
		t.Fatalf("micro setup omitted its keyboard instructions: %q", content)
	}
}

func TestSetupQExitsFromControlFocus(t *testing.T) {
	model := setupModel{focus: 2}
	updated, command := model.Update(tea.KeyPressMsg(tea.Key{Code: 'q', Text: "q"}))
	if command == nil || !updated.(setupModel).cancelled {
		t.Fatal("q did not cancel setup from the control list")
	}
}
