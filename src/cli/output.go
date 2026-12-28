package cli

import (
	"fmt"
	"os"
	"sync"

	"github.com/webappsgo/tachyonci/src/common/theme"
	"github.com/webappsgo/tachyonci/src/config"
)

type ColorRole string

const (
	ColorForeground ColorRole = "foreground"
	ColorMuted      ColorRole = "muted"
	ColorPrimary    ColorRole = "primary"
	ColorSuccess    ColorRole = "success"
	ColorWarning    ColorRole = "warning"
	ColorError      ColorRole = "error"
	ColorInfo       ColorRole = "info"
	ColorBorder     ColorRole = "border"
)

var outputPreferenceMu sync.RWMutex
var configuredOutputColor = "auto"
var configuredOutputEmoji *bool

// SetOutputPreferences applies this process's server.yml and environment settings.
func SetOutputPreferences(color string, emoji *bool) {
	outputPreferenceMu.Lock()
	defer outputPreferenceMu.Unlock()
	configuredOutputColor = config.NormalizeColorOrDefault("output.color", color)
	configuredOutputEmoji = nil
	if emoji != nil {
		value := *emoji
		configuredOutputEmoji = &value
	}
}

// ColorEnabled reports whether ANSI color should be emitted.
// Priority: the --color flag, then NO_COLOR, then TTY and TERM auto-detection.
func ColorEnabled(flagValue string) bool {
	return colorEnabled(flagValue, "")
}

func Colorize(text string, role ColorRole, themeMode, flagValue string) string {
	if !ColorEnabled(flagValue) {
		return text
	}
	palette := theme.GetTerminalPalette(themeMode)
	var color string
	switch role {
	case ColorForeground:
		color = palette.Foreground
	case ColorMuted:
		color = palette.Muted
	case ColorPrimary:
		color = palette.Primary
	case ColorSuccess:
		color = palette.Success
	case ColorWarning:
		color = palette.Warning
	case ColorError:
		color = palette.Error
	case ColorInfo:
		color = palette.Info
	case ColorBorder:
		color = palette.Border
	default:
		return text
	}
	return terminalColor(text, color)
}

func terminalColor(text, color string) string {
	return fmt.Sprintf("\033[38;5;%sm%s\033[0m", color, text)
}

func colorEnabled(flagValue, configValue string) bool {
	if !isTerminal(os.Stdout) || os.Getenv("NO_COLOR") != "" {
		return false
	}
	if normalized, err := config.NormalizeColor(flagValue); err == nil && normalized != "auto" {
		return normalized == "on"
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	if configValue == "" {
		outputPreferenceMu.RLock()
		configValue = configuredOutputColor
		outputPreferenceMu.RUnlock()
	}
	if normalized, err := config.NormalizeColor(configValue); err == nil && normalized != "auto" {
		return normalized == "on"
	}
	return true
}

// EmojiEnabled reports whether emoji should appear in terminal output.
// NO_COLOR and TERM=dumb both request plain output.
func EmojiEnabled() bool {
	if !isTerminal(os.Stdout) || os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	outputPreferenceMu.RLock()
	preference := configuredOutputEmoji
	if preference != nil {
		value := *preference
		outputPreferenceMu.RUnlock()
		return value
	}
	outputPreferenceMu.RUnlock()
	return true
}

// isTerminal reports whether f refers to a character device.
// Checking the file mode avoids pulling in a terminal dependency for what is
// only ever used to decide whether to colorize.
func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// icon returns the emoji when emoji output is enabled, or a plain-text marker
// so that NO_COLOR output stays readable.
func icon(emoji, plain string) string {
	if EmojiEnabled() {
		return emoji
	}
	return plain
}
