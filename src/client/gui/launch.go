//go:build gui && (linux || darwin || windows)

package gui

import (
	"fmt"
	"log"
	"strings"

	"github.com/gogpu/gg"
	_ "github.com/gogpu/gg/gpu"
	"github.com/gogpu/gg/integration/ggcanvas"
	"github.com/gogpu/gogpu"
	"github.com/gogpu/ui/app"
	"github.com/gogpu/ui/core/button"
	"github.com/gogpu/ui/core/checkbox"
	"github.com/gogpu/ui/core/textfield"
	"github.com/gogpu/ui/primitives"
	"github.com/gogpu/ui/render"
	"github.com/gogpu/ui/state"
	uitheme "github.com/gogpu/ui/theme"
	"github.com/gogpu/ui/widget"
)

type Action struct {
	Label string
	Run   func() error
}

type SetupResult struct {
	ServerURL    string
	Token        string
	Save         bool
	SetAsDefault bool
}

func LaunchSetup(test func(string, string) error) (SetupResult, bool, error) {
	appWindow := gogpu.NewApp(gogpu.DefaultConfig().WithTitle("TachyonCI CLI Setup").WithSize(720, 560))
	uiApp := app.New(
		app.WithWindowProvider(appWindow),
		app.WithPlatformProvider(appWindow),
		app.WithEventSource(appWindow.EventSource()),
	)
	if DetectSystemTheme() == SystemThemeDark {
		uiApp.SetTheme(uitheme.DefaultDark())
	} else {
		uiApp.SetTheme(uitheme.DefaultLight())
	}
	serverURL := state.NewSignal("")
	token := state.NewSignal("")
	save := state.NewSignal(true)
	setDefault := state.NewSignal(false)
	status := state.NewSignal("Enter a server URL and test the connection before continuing.")
	verified := false
	completed := false
	uiApp.SetRoot(primitives.Box(
		primitives.Text("Connect to TachyonCI").FontSize(24).Bold(),
		primitives.Text("Enter a server URL and optional API token.").FontSize(15),
		primitives.Text("Server URL").FontSize(14).Bold(),
		textfield.New(textfield.A11yLabel("Server URL"), textfield.Placeholder("https://server.example"), textfield.ValueSignal(serverURL)).Padding(10),
		primitives.Text("API token (optional)").FontSize(14).Bold(),
		textfield.New(textfield.A11yLabel("API token"), textfield.InputTypeOpt(textfield.TypePassword), textfield.ValueSignal(token)).Padding(10),
		checkbox.New(checkbox.Label("Save to configuration"), checkbox.CheckedSignal(save)).Padding(8),
		checkbox.New(checkbox.Label("Set as default server"), checkbox.CheckedSignal(setDefault)).Padding(8),
		button.New(button.Text("Test connection"), button.OnClick(func() {
			verified = false
			if test == nil {
				status.Set("Connection test is unavailable.")
				return
			}
			if err := test(serverURL.Get(), token.Get()); err != nil {
				status.Set("Connection failed: " + err.Error())
				return
			}
			verified = true
			status.Set("Connection verified. Continue to open the client.")
		})).Padding(10),
		button.New(button.Text("Continue"), button.OnClick(func() {
			if !verified {
				status.Set("Test the connection before continuing.")
				return
			}
			completed = true
			appWindow.Close()
		})).Padding(10),
		button.New(button.Text("Cancel"), button.OnClick(appWindow.Close)).Padding(10),
		primitives.Text("").ContentSignal(status).MaxLines(3),
	).Padding(28).Gap(12))

	var canvas *ggcanvas.Canvas
	appWindow.OnDraw(func(dc *gogpu.Context) {
		width, height := dc.Width(), dc.Height()
		if width <= 0 || height <= 0 {
			return
		}
		if canvas == nil {
			provider := appWindow.GPUContextProvider()
			if provider == nil {
				return
			}
			var err error
			canvas, err = ggcanvas.New(provider, width, height)
			if err != nil {
				log.Printf("initialize setup canvas: %v", err)
				return
			}
		}
		uiApp.Frame()
		canvasWidth, canvasHeight := canvas.Size()
		if canvasWidth != width || canvasHeight != height {
			if err := canvas.Resize(width, height); err != nil {
				log.Printf("resize setup canvas: %v", err)
				return
			}
			canvasWidth, canvasHeight = width, height
		}
		canvas.Draw(func(context *gg.Context) {
			context.SetRGBA(0, 0, 0, 0)
			context.DrawRectangle(0, 0, float64(canvasWidth), float64(canvasHeight))
			context.Fill()
			uiApp.Window().DrawTo(render.NewCanvas(context, canvasWidth, canvasHeight))
		})
		if err := canvas.Render(dc.RenderTarget()); err != nil {
			log.Printf("render setup canvas: %v", err)
		}
	})
	if err := appWindow.Run(); err != nil {
		return SetupResult{}, false, err
	}
	if !completed {
		return SetupResult{}, false, nil
	}
	return SetupResult{ServerURL: strings.TrimSpace(serverURL.Get()), Token: token.Get(), Save: save.Get(), SetAsDefault: setDefault.Get()}, true, nil
}

func LaunchGUI(actions []Action, runCommand func([]string) error) error {
	gogpuApp := gogpu.NewApp(gogpu.DefaultConfig().WithTitle("TachyonCI CLI").WithSize(960, 720))
	uiApp := app.New(
		app.WithWindowProvider(gogpuApp),
		app.WithPlatformProvider(gogpuApp),
		app.WithEventSource(gogpuApp.EventSource()),
	)
	if DetectSystemTheme() == SystemThemeDark {
		uiApp.SetTheme(uitheme.DefaultDark())
	} else {
		uiApp.SetTheme(uitheme.DefaultLight())
	}
	uiApp.SetRoot(buildMainWindow(actions, runCommand))

	var canvas *ggcanvas.Canvas
	gogpuApp.OnDraw(func(dc *gogpu.Context) {
		width, height := dc.Width(), dc.Height()
		if width <= 0 || height <= 0 {
			return
		}
		if canvas == nil {
			provider := gogpuApp.GPUContextProvider()
			if provider == nil {
				return
			}
			var err error
			canvas, err = ggcanvas.New(provider, width, height)
			if err != nil {
				log.Printf("initialize GUI canvas: %v", err)
				return
			}
		}
		uiApp.Frame()
		canvasWidth, canvasHeight := canvas.Size()
		if canvasWidth != width || canvasHeight != height {
			if err := canvas.Resize(width, height); err != nil {
				log.Printf("resize GUI canvas: %v", err)
				return
			}
			canvasWidth, canvasHeight = width, height
		}
		canvas.Draw(func(context *gg.Context) {
			context.SetRGBA(0, 0, 0, 0)
			context.DrawRectangle(0, 0, float64(canvasWidth), float64(canvasHeight))
			context.Fill()
			uiApp.Window().DrawTo(render.NewCanvas(context, canvasWidth, canvasHeight))
		})
		if err := canvas.Render(dc.RenderTarget()); err != nil {
			log.Printf("render GUI canvas: %v", err)
		}
	})
	return gogpuApp.Run()
}

func buildMainWindow(actions []Action, runCommand func([]string) error) *primitives.BoxWidget {
	status := state.NewSignal("Choose a server action. Keyboard focus is available for each button.")
	commandText := state.NewSignal("")
	children := []widget.Widget{
		primitives.Text("TachyonCI CLI").FontSize(28).Bold(),
		primitives.Text("Manage your TachyonCI server").FontSize(16),
		primitives.Text("Command").FontSize(14).Bold(),
		textfield.New(textfield.A11yLabel("CLI command"), textfield.Placeholder("projects list"), textfield.ValueSignal(commandText)).Padding(10),
		button.New(button.Text("Run command"), button.A11yHint("Run any documented CLI command"), button.OnClick(func() {
			args, err := splitGUICommand(commandText.Get())
			if err == nil && runCommand != nil {
				err = runCommand(args)
			}
			if err != nil {
				status.Set("Command failed: " + err.Error())
				return
			}
			status.Set("Command completed.")
		})).MinWidth(280),
	}
	for _, action := range actions {
		current := action
		children = append(children, button.New(
			button.Text(current.Label),
			button.A11yHint("Run the selected TachyonCI command"),
			button.OnClick(func() {
				if current.Run == nil {
					status.Set("This action is unavailable.")
					return
				}
				if err := current.Run(); err != nil {
					status.Set(fmt.Sprintf("%s failed: %v", current.Label, err))
					return
				}
				status.Set(current.Label + " completed.")
			}),
		).MinWidth(280))
	}
	children = append(children, primitives.Text("").ContentSignal(status).MaxLines(3))
	return primitives.Box(children...).Padding(32).Gap(16)
}

func splitGUICommand(value string) ([]string, error) {
	var arguments []string
	var current strings.Builder
	quote := rune(0)
	escaped := false
	started := false
	for _, character := range strings.TrimSpace(value) {
		if escaped {
			current.WriteRune(character)
			escaped = false
			started = true
			continue
		}
		if character == '\\' && quote == '"' {
			escaped = true
			continue
		}
		if quote != 0 {
			if character == quote {
				quote = 0
			} else {
				current.WriteRune(character)
			}
			started = true
			continue
		}
		if character == '\'' || character == '"' {
			quote = character
			started = true
			continue
		}
		if character == ' ' || character == '\t' || character == '\n' || character == '\r' {
			if started {
				arguments = append(arguments, current.String())
				current.Reset()
				started = false
			}
			continue
		}
		current.WriteRune(character)
		started = true
	}
	if escaped || quote != 0 {
		return nil, fmt.Errorf("command has an unfinished quote or escape")
	}
	if started {
		arguments = append(arguments, current.String())
	}
	if len(arguments) == 0 {
		return nil, fmt.Errorf("enter a CLI command")
	}
	return arguments, nil
}
