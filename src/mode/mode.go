package mode

import (
	"os"
	"runtime"
	"strings"

	"github.com/webappsgo/tachyonci/src/config"
)

type AppMode int

const (
	AppModeProduction AppMode = iota
	AppModeDevelopment
	AppModeDebug
)

var (
	currentMode   = AppModeProduction
	debugEnabled  bool
	debugExplicit bool
)

func (m AppMode) String() string {
	switch m {
	case AppModeDevelopment:
		return "development"
	case AppModeDebug:
		return "debug"
	default:
		return "production"
	}
}

// NormalizeAppMode maps documented mode aliases to their canonical name.
func NormalizeAppMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "dev", "devel", "development":
		return "development"
	case "prod", "production", "":
		return "production"
	case "debug":
		return "debug"
	default:
		return ""
	}
}

func SetAppMode(value string) {
	switch NormalizeAppMode(value) {
	case "development":
		currentMode = AppModeDevelopment
		setDebugDefault(false)
	case "debug":
		currentMode = AppModeDebug
		setDebugDefault(true)
	default:
		currentMode = AppModeProduction
		setDebugDefault(false)
	}
	updateAppModeProfilingSettings()
}

func SetDebugEnabled(enabled bool) {
	debugExplicit = true
	debugEnabled = enabled
	updateAppModeProfilingSettings()
}

func setDebugDefault(enabled bool) {
	if !debugExplicit {
		debugEnabled = enabled
		updateAppModeProfilingSettings()
	}
}

func updateAppModeProfilingSettings() {
	if debugEnabled {
		runtime.SetBlockProfileRate(1)
		runtime.SetMutexProfileFraction(1)
		return
	}
	runtime.SetBlockProfileRate(0)
	runtime.SetMutexProfileFraction(0)
}

func GetCurrentAppMode() AppMode { return currentMode }

func IsAppModeDev() bool { return currentMode == AppModeDevelopment || currentMode == AppModeDebug }

func IsAppModeProd() bool { return currentMode == AppModeProduction }

func IsDebugEnabled() bool { return debugEnabled }

func GetAppModeString() string {
	value := currentMode.String()
	if debugEnabled {
		value += " [debugging]"
	}
	return value
}

func FromEnv() {
	if value := os.Getenv("MODE"); value != "" {
		SetAppMode(value)
	}
	if value, ok := os.LookupEnv("DEBUG"); ok && value != "" {
		SetDebugEnabled(config.IsTruthy(value))
	}
}
