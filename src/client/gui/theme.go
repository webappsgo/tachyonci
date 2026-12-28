//go:build gui

package gui

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type SystemTheme int

const (
	SystemThemeDark SystemTheme = iota
	SystemThemeLight
)

func DetectSystemTheme() SystemTheme {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var command *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		command = exec.CommandContext(ctx, "gsettings", "get", "org.gnome.desktop.interface", "color-scheme")
	case "darwin":
		command = exec.CommandContext(ctx, "defaults", "read", "-g", "AppleInterfaceStyle")
	case "windows":
		command = exec.CommandContext(ctx, "reg", "query", `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, "/v", "AppsUseLightTheme")
	default:
		return SystemThemeDark
	}
	output, err := command.CombinedOutput()
	if err != nil {
		if runtime.GOOS == "darwin" && strings.Contains(strings.ToLower(string(output)), "does not exist") {
			return SystemThemeLight
		}
		return SystemThemeDark
	}
	value := strings.ToLower(strings.TrimSpace(string(output)))
	switch runtime.GOOS {
	case "linux":
		if strings.Contains(value, "prefer-light") {
			return SystemThemeLight
		}
	case "darwin":
		if strings.Contains(value, "dark") {
			return SystemThemeDark
		}
		return SystemThemeLight
	case "windows":
		if strings.HasSuffix(value, "0x0") {
			return SystemThemeDark
		}
		if strings.HasSuffix(value, "0x1") {
			return SystemThemeLight
		}
	}
	return SystemThemeDark
}
