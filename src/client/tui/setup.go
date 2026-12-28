package tui

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/webappsgo/tachyonci/src/common/terminal"
)

type SetupResult struct {
	ServerURL    string
	Token        string
	Save         bool
	SetAsDefault bool
}

type setupTestResult struct{ err error }

type setupModel struct {
	styles       TUIStyles
	serverURL    string
	token        string
	focus        int
	save         bool
	setAsDefault bool
	connecting   bool
	connected    bool
	status       string
	statusError  bool
	cancelled    bool
	test         func(string, string) error
	width        int
	height       int
	sizeMode     terminal.SizeMode
}

func RunSetup(themeMode string, test func(string, string) error) (SetupResult, bool, error) {
	size := terminal.GetTerminalSize()
	model := setupModel{styles: CurrentTUIStyles(themeMode), save: true, test: test, width: size.Cols, height: size.Rows, sizeMode: size.Mode}
	program := tea.NewProgram(model)
	result, err := program.Run()
	if err != nil {
		return SetupResult{}, false, err
	}
	completed, ok := result.(setupModel)
	if !ok {
		return SetupResult{}, false, errors.New("setup wizard stopped without returning its result")
	}
	if completed.cancelled {
		return SetupResult{}, false, nil
	}
	return SetupResult{ServerURL: strings.TrimSpace(completed.serverURL), Token: completed.token, Save: completed.save, SetAsDefault: completed.setAsDefault}, true, nil
}

func (model setupModel) Init() tea.Cmd { return nil }

func (model setupModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch message := message.(type) {
	case tea.WindowSizeMsg:
		model.width = max(message.Width, 1)
		model.height = max(message.Height, 1)
		model.sizeMode = terminal.SizeModeForDimensions(message.Width, message.Height)
		return model, nil
	case setupTestResult:
		model.connecting = false
		if message.err != nil {
			model.connected = false
			model.status = "Connection failed: " + message.err.Error()
			model.statusError = true
		} else {
			model.connected = true
			model.status = "Connection verified. Select Continue to open the client."
			model.statusError = false
		}
		return model, nil
	case tea.KeyPressMsg:
		key := message.String()
		if key == "ctrl+c" || key == "esc" {
			model.cancelled = true
			return model, tea.Quit
		}
		if key == "q" && model.focus >= 2 {
			model.cancelled = true
			return model, tea.Quit
		}
		if key == "tab" || key == "shift+tab" {
			if key == "shift+tab" {
				model.focus = (model.focus + 6) % 7
			} else {
				model.focus = (model.focus + 1) % 7
			}
			return model, nil
		}
		switch model.focus {
		case 0:
			if key == "backspace" {
				model.serverURL = trimLastRune(model.serverURL)
			} else if message.Text != "" {
				model.serverURL += message.Text
				model.connected = false
				model.status = ""
			}
		case 1:
			if key == "backspace" {
				model.token = trimLastRune(model.token)
			} else if message.Text != "" {
				model.token += message.Text
				model.connected = false
				model.status = ""
			}
		case 2:
			if key == "space" || key == "enter" {
				model.save = !model.save
			}
		case 3:
			if key == "space" || key == "enter" {
				model.setAsDefault = !model.setAsDefault
			}
		case 4:
			if key == "enter" && !model.connecting {
				if model.test == nil {
					model.status = "Connection test is unavailable."
					return model, nil
				}
				model.connecting = true
				model.status = "Testing connection…"
				return model, func() tea.Msg { return setupTestResult{err: model.test(model.serverURL, model.token)} }
			}
		case 5:
			if key == "enter" {
				if !model.connected {
					model.status = "Test the connection before continuing."
					return model, nil
				}
				return model, tea.Quit
			}
		case 6:
			if key == "enter" {
				model.cancelled = true
				return model, tea.Quit
			}
		}
	}
	return model, nil
}

func (model setupModel) View() tea.View {
	var output strings.Builder
	layout := GetLayoutConfig(model.sizeMode)
	width := model.width
	if width <= 0 {
		width = 80
	}
	contentWidth := width
	if layout.TruncateAt > 0 {
		contentWidth = min(contentWidth, layout.TruncateAt)
	}
	if layout.ShowHeader {
		output.WriteString(model.styles.Title.Render(fitSetupText("TachyonCI CLI Setup", contentWidth)))
		output.WriteString("\n")
	}
	if model.sizeMode <= terminal.SizeModeCompact {
		model.writeCompactSetup(&output, layout, contentWidth)
		view := tea.NewView(output.String())
		view.AltScreen = true
		return view
	}
	output.WriteString("\n")
	output.WriteString(fitSetupText("Connect to a TachyonCI server. The token is optional.", contentWidth) + "\n\n")
	fields := []struct {
		name  string
		value string
	}{{name: "Server URL", value: fitSetupText(model.serverURL, contentWidth-15)}, {name: "API token (optional)", value: maskedSetupToken(model.token, contentWidth-22)}}
	for index, field := range fields {
		marker := "  "
		if model.focus == index {
			marker = "> "
		}
		line := fitSetupText(marker+field.name+": "+field.value, contentWidth)
		if model.focus == index {
			line = model.styles.Title.Render(line)
		}
		output.WriteString(line + "\n")
	}
	output.WriteString("\n")
	output.WriteString(fitSetupText(setupChoice(model.focus == 2, model.save, "Save to configuration"), contentWidth) + "\n")
	output.WriteString(fitSetupText(setupChoice(model.focus == 3, model.setAsDefault, "Set as default server"), contentWidth) + "\n")
	output.WriteString("\n")
	buttons := setupButton(model.focus == 4, "Test connection") + "  " + setupButton(model.focus == 5, "Continue") + "  " + setupButton(model.focus == 6, "Cancel")
	output.WriteString(fitSetupText(buttons, contentWidth) + "\n\n")
	if model.status != "" {
		style := model.styles.Success
		if model.statusError {
			style = model.styles.Error
		}
		output.WriteString(style.Render(fitSetupText(model.status, contentWidth)) + "\n")
	}
	if layout.ShowFooter {
		output.WriteString(fitSetupText("Tab or Shift+Tab moves focus. Enter activates a control. Esc or q cancels.", contentWidth) + "\n")
	}
	view := tea.NewView(output.String())
	view.AltScreen = true
	return view
}

func (model setupModel) writeCompactSetup(output *strings.Builder, layout LayoutConfig, width int) {
	if layout.ShowHeader {
		output.WriteString("\n")
	}
	labels := []string{"Server URL", "API token (optional)", "Save to configuration", "Set as default server", "Test connection", "Continue", "Cancel"}
	step := fitSetupText("Step "+strconv.Itoa(model.focus+1)+"/7: "+labels[model.focus], width)
	output.WriteString(step + "\n")
	switch model.focus {
	case 0:
		output.WriteString(fitSetupText("> URL: "+model.serverURL+"_", width) + "\n")
	case 1:
		output.WriteString(fitSetupText("> Token: "+maskedSetupToken(model.token, width-9)+"_", width) + "\n")
	case 2:
		output.WriteString(fitSetupText(setupChoice(true, model.save, "Save configuration"), width) + "\n")
	case 3:
		output.WriteString(fitSetupText(setupChoice(true, model.setAsDefault, "Set as default"), width) + "\n")
	case 4:
		output.WriteString(fitSetupText(setupButton(true, "Test connection"), width) + "\n")
	case 5:
		output.WriteString(fitSetupText(setupButton(true, "Continue"), width) + "\n")
	case 6:
		output.WriteString(fitSetupText(setupButton(true, "Cancel"), width) + "\n")
	}
	if model.status != "" {
		style := model.styles.Success
		if model.statusError {
			style = model.styles.Error
		}
		output.WriteString(style.Render(fitSetupText(model.status, width)) + "\n")
	}
	if layout.ShowFooter || model.sizeMode == terminal.SizeModeMicro {
		footer := "Tab next · Enter select · Esc/q cancel"
		if layout.UseAbbrev {
			footer = "Tab/Enter · Esc/q exit"
		}
		output.WriteString(fitSetupText(footer, width) + "\n")
	}
}

func fitSetupText(value string, width int) string {
	if width <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= width {
		return value
	}
	if width == 1 {
		return "…"
	}
	return string(runes[:width-1]) + "…"
}

func maskedSetupToken(value string, width int) string {
	if width <= 0 || value == "" {
		return ""
	}
	count := utf8.RuneCountInString(value)
	visible := min(count, width)
	masked := strings.Repeat("•", visible)
	if visible < count && width > 1 {
		masked = strings.Repeat("•", width-1) + "…"
	}
	return masked
}

func setupChoice(focused, checked bool, label string) string {
	marker := " "
	if focused {
		marker = ">"
	}
	check := " "
	if checked {
		check = "x"
	}
	return marker + " [" + check + "] " + label
}

func setupButton(focused bool, label string) string {
	if focused {
		return "[> " + label + " <]"
	}
	return "[ " + label + " ]"
}

func trimLastRune(value string) string {
	if value == "" {
		return value
	}
	_, size := utf8.DecodeLastRuneInString(value)
	return value[:len(value)-size]
}
