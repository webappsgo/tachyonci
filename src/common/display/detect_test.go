package display

import "testing"

func TestAutoDetectDisplayMode(t *testing.T) {
	tests := []struct {
		name string
		env  DisplayEnv
		want DisplayMode
	}{
		{name: "headless", env: DisplayEnv{}, want: DisplayModeHeadless},
		{name: "dumb terminal wins over display", env: DisplayEnv{HasDisplay: true, IsTerminal: true, TerminalType: "dumb"}, want: DisplayModeCLI},
		{name: "local display wins over terminal", env: DisplayEnv{HasDisplay: true, IsTerminal: true}, want: DisplayModeGUI},
		{name: "remote display uses terminal", env: DisplayEnv{HasDisplay: true, IsTerminal: true, IsSSH: true}, want: DisplayModeTUI},
		{name: "mosh display uses terminal", env: DisplayEnv{HasDisplay: true, IsTerminal: true, IsMosh: true}, want: DisplayModeTUI},
		{name: "terminal", env: DisplayEnv{IsTerminal: true}, want: DisplayModeTUI},
		{name: "display without terminal", env: DisplayEnv{HasDisplay: true}, want: DisplayModeGUI},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.env.autoDetectDisplayMode(); got != test.want {
				t.Fatalf("autoDetectDisplayMode() = %v, want %v", got, test.want)
			}
		})
	}
}
