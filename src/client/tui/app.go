package tui

import (
	"errors"
	"strings"

	"charm.land/bubbles/v2/list"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/webappsgo/tachyonci/src/common/terminal"
	"github.com/webappsgo/tachyonci/src/common/theme"
)

type menuItem struct {
	label   string
	detail  string
	command string
	prompt  string
}

func (item menuItem) Title() string       { return item.label }
func (item menuItem) Description() string { return item.detail }
func (item menuItem) FilterValue() string { return item.label + " " + item.detail }

type menuModel struct {
	styles    TUIStyles
	items     list.Model
	width     int
	height    int
	sizeMode  terminal.SizeMode
	input     string
	prompt    string
	command   string
	cancelled bool
	showHelp  bool
}

func Run(themeMode string) (string, error) {
	items := []list.Item{
		direct("Server health", "View server and service health", "status"),
		direct("Projects · list", "List projects owned by this account", "projects list"),
		prompt("Projects · create", "Create a project from a repository", "projects create NAME REPOSITORY_URL [BRANCH]"),
		prompt("Projects · show", "Read an owned project", "projects show ID"),
		prompt("Projects · update", "Update an owned project with a JSON object", "projects update ID JSON_BODY"),
		prompt("Projects · delete", "Delete an owned project", "projects delete ID"),
		prompt("Projects · pipelines", "List detected or configured project pipelines", "projects pipelines PROJECT_ID"),
		prompt("Projects · pipeline detail", "Read one project pipeline", "projects pipelines PROJECT_ID show PIPELINE_ID"),
		prompt("Projects · builds", "List project builds", "projects builds PROJECT_ID"),
		prompt("Projects · start build", "Start a project build with a JSON request", "projects builds PROJECT_ID create JSON_BODY"),
		prompt("Builds · show", "Read an owned build", "builds show BUILD_ID"),
		prompt("Builds · cancel", "Cancel an owned build", "builds cancel BUILD_ID"),
		prompt("Builds · logs", "Read build logs", "builds logs BUILD_ID"),
		prompt("Builds · artifacts", "List build artifacts", "builds artifacts BUILD_ID"),
		prompt("Builds · download artifact", "Save an artifact to a new file", "builds artifact BUILD_ID ARTIFACT_ID OUTPUT_FILE"),
		direct("Infrastructure · list connections", "List owned infrastructure connections", "infrastructure connections list"),
		prompt("Infrastructure · create connection", "Create an owned connection with a JSON object", "infrastructure connections create JSON_BODY"),
		prompt("Infrastructure · show connection", "Read safe connection metadata", "infrastructure connections show ID"),
		prompt("Infrastructure · update connection", "Update a connection with a JSON object", "infrastructure connections update ID JSON_BODY"),
		prompt("Infrastructure · delete connection", "Revoke an owned connection", "infrastructure connections delete ID"),
		direct("Infrastructure · destroy hourly instances", "Destroy this user's hourly instances", "infrastructure destroy-hourly"),
		direct("Budgets · show", "Read spending budgets", "budgets show"),
		prompt("Budgets · set", "Replace spending budgets with a JSON object", "budgets set JSON_BODY"),
		direct("Security · list reports", "List owned build security reports", "security reports list"),
		prompt("Security · show report", "Read one owned build security report", "security reports REPORT_ID"),
		direct("Security · configuration", "Read administrator scan settings", "security config"),
		prompt("Security · update configuration", "Update scan settings with a JSON object", "security config update JSON_BODY"),
		direct("Security · statistics", "Read administrator scan statistics", "security statistics"),
		direct("Notifications · list", "List notification integrations", "notifications list"),
		prompt("Notifications · create", "Create an integration with a JSON object", "notifications create JSON_BODY"),
		direct("Notifications · types", "List notification channel types", "notifications types"),
		direct("Notifications · events", "List notification event types", "notifications events"),
		prompt("Notifications · show", "Read a notification integration", "notifications show ID"),
		prompt("Notifications · update", "Update an integration with a JSON object", "notifications update ID JSON_BODY"),
		prompt("Notifications · delete", "Remove an integration", "notifications delete ID"),
		prompt("Notifications · test", "Send a test notification", "notifications test ID"),
		direct("Credentials · list", "List user credential metadata", "credentials user list"),
		prompt("Credentials · create", "Create an encrypted user credential", "credentials user create JSON_BODY"),
		prompt("Credentials · show", "Read safe credential metadata", "credentials user show ID"),
		prompt("Credentials · update", "Update a credential with a JSON object", "credentials user update ID JSON_BODY"),
		prompt("Credentials · delete", "Remove an owned credential", "credentials user delete ID"),
		direct("Audit · events", "Query caller-owned audit events", "audit events"),
		direct("Audit · status", "Read administrator audit status", "audit status"),
		direct("Audit · configuration", "Read administrator audit settings", "audit config"),
		prompt("Audit · update configuration", "Update audit settings with a JSON object", "audit config update JSON_BODY"),
		direct("Audit · cleanup", "Run audit retention cleanup", "audit cleanup"),
		direct("Compliance · configuration", "Read compliance settings", "compliance config"),
		prompt("Compliance · update configuration", "Update compliance settings with JSON", "compliance config update JSON_BODY"),
		direct("Compliance · modes", "List available compliance modes", "compliance modes"),
		prompt("Compliance · set mode", "Set the active compliance mode with JSON", "compliance mode JSON_BODY"),
		direct("Compliance · preset", "Read the active compliance preset", "compliance preset"),
		prompt("Compliance · check", "Run a compliance check", "compliance check [JSON_BODY]"),
		direct("Account · show", "Read current account settings", "account show"),
		prompt("Account · update", "Update account settings with a JSON object", "account update JSON_BODY"),
		direct("Account · appearance", "Read appearance settings", "account appearance show"),
		prompt("Account · update appearance", "Update appearance settings with JSON", "account appearance update JSON_BODY"),
		direct("Account · privacy", "Read privacy settings", "account privacy show"),
		prompt("Account · update privacy", "Update privacy settings with JSON", "account privacy update JSON_BODY"),
		prompt("API request", "Call any documented versioned API endpoint", "api METHOD /resource [JSON_BODY]"),
		prompt("Log in", "Authenticate; enter the password after leaving the TUI", "login USERNAME"),
		menuItem{label: "Help", detail: "Keyboard: arrows/jk move, Enter selects, / searches, ? shows help, q/Esc exits", prompt: "Help: choose an action or run its command. Press Esc to return."},
	}
	palette := theme.GetTerminalPalette(themeMode)
	delegate := list.NewDefaultDelegate()
	delegate.Styles.NormalTitle = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Foreground))
	delegate.Styles.NormalDesc = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Muted))
	delegate.Styles.SelectedTitle = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Primary)).Bold(true)
	delegate.Styles.SelectedDesc = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Muted))
	menu := list.New(items, delegate, 80, 24)
	menu.Title = ""
	menu.SetShowTitle(false)
	menu.SetShowHelp(true)
	menu.SetShowStatusBar(true)
	menu.SetStatusBarItemName("action", "actions")
	menu.SetFilteringEnabled(true)
	size := terminal.GetTerminalSize()
	menu.SetSize(size.Cols, max(size.Rows-4, 1))
	program := tea.NewProgram(menuModel{styles: CurrentTUIStyles(themeMode), items: menu, width: size.Cols, height: size.Rows, sizeMode: size.Mode})
	result, err := program.Run()
	if err != nil {
		return "", err
	}
	model, ok := result.(menuModel)
	if !ok {
		return "", errors.New("TUI stopped without returning a command")
	}
	if model.cancelled {
		return "", nil
	}
	return model.command, nil
}

func direct(label, detail, command string) list.Item {
	return menuItem{label: label, detail: detail, command: command}
}

func prompt(label, detail, syntax string) list.Item {
	return menuItem{label: label, detail: detail, prompt: "Enter the full command: " + syntax}
}

func (model menuModel) Init() tea.Cmd { return nil }

func (model menuModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	if size, ok := message.(tea.WindowSizeMsg); ok {
		model.width = size.Width
		model.height = size.Height
		model.sizeMode = terminal.SizeModeForDimensions(size.Width, size.Height)
		model.items.SetSize(max(size.Width, 1), max(size.Height-4, 1))
		return model, nil
	}
	if key, ok := message.(tea.KeyPressMsg); ok {
		if key.String() == "ctrl+c" || key.String() == "q" {
			model.cancelled = true
			return model, tea.Quit
		}
		if key.String() == "?" && model.prompt == "" {
			model.showHelp = !model.showHelp
			return model, nil
		}
		if model.prompt != "" {
			switch key.String() {
			case "esc":
				model.prompt = ""
				model.input = ""
			case "enter":
				if strings.TrimSpace(model.input) != "" {
					model.command = strings.TrimSpace(model.input)
					return model, tea.Quit
				}
			case "backspace":
				if len(model.input) > 0 {
					model.input = model.input[:len(model.input)-1]
				}
			default:
				if key.Text != "" && !strings.ContainsRune(key.Text, '\x00') {
					model.input += key.Text
				}
			}
			return model, nil
		}
		if key.String() == "esc" {
			model.cancelled = true
			return model, tea.Quit
		}
		if key.String() == "enter" {
			if item, ok := model.items.SelectedItem().(menuItem); ok {
				if item.command != "" {
					model.command = item.command
					return model, tea.Quit
				}
				model.prompt = item.prompt
			}
		}
	}
	var command tea.Cmd
	model.items, command = model.items.Update(message)
	return model, command
}

func (model menuModel) View() tea.View {
	var output strings.Builder
	layout := GetLayoutConfig(model.sizeMode)
	if layout.ShowHeader {
		output.WriteString(model.styles.Title.Render("TachyonCI CLI"))
		output.WriteString("\n")
	}
	if model.prompt != "" {
		output.WriteString(model.styles.Warning.Render(model.prompt))
		if !strings.HasPrefix(model.prompt, "Help:") {
			output.WriteString("\n")
			output.WriteString(model.styles.Base.Render("> " + model.input))
			output.WriteString("_\n")
		}
		output.WriteString("\nEnter submits; Esc returns to the action list.\n")
	} else if model.showHelp {
		output.WriteString(model.styles.Title.Render("Keyboard help"))
		output.WriteString("\n↑/↓ or j/k moves; Enter selects; / searches; ? toggles help; Esc or q exits.\n")
	} else {
		if !layout.ShowFooter {
			output.WriteString("Actions · Enter select · ? help · q exit\n")
		} else if model.sizeMode <= terminal.SizeModeCompact {
			output.WriteString("Actions · arrows/jk move · Enter select · ? help · q exit\n")
		} else {
			output.WriteString("Choose or search for an action. Press ? for help; q or Esc exits.\n\n")
		}
		output.WriteString(model.items.View())
	}
	view := tea.NewView(output.String())
	view.AltScreen = true
	return view
}
