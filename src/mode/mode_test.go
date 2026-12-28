package mode

import "testing"

func TestNormalizeAppMode(t *testing.T) {
	for input, want := range map[string]string{
		"": "production", "prod": "production", "production": "production",
		"dev": "development", "devel": "development", "development": "development",
		"debug": "debug", "invalid": "",
	} {
		if got := NormalizeAppMode(input); got != want {
			t.Errorf("NormalizeAppMode(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestModeAndDebugEnvironmentPrecedence(t *testing.T) {
	previousMode, previousDebug, previousExplicit := currentMode, debugEnabled, debugExplicit
	t.Cleanup(func() {
		currentMode, debugEnabled, debugExplicit = previousMode, previousDebug, previousExplicit
		updateAppModeProfilingSettings()
	})
	t.Setenv("MODE", "debug")
	t.Setenv("DEBUG", "false")
	FromEnv()
	if GetCurrentAppMode() != AppModeDebug || !IsAppModeDev() || IsAppModeProd() || IsDebugEnabled() || GetAppModeString() != "debug" {
		t.Fatalf("MODE=debug DEBUG=false state = %v, app_dev=%t, app_prod=%t, debug=%t, mode=%q", GetCurrentAppMode(), IsAppModeDev(), IsAppModeProd(), IsDebugEnabled(), GetAppModeString())
	}

	t.Setenv("MODE", "development")
	t.Setenv("DEBUG", "yes")
	FromEnv()
	if GetCurrentAppMode() != AppModeDevelopment || !IsDebugEnabled() || GetAppModeString() != "development [debugging]" {
		t.Fatalf("MODE=development DEBUG=yes state = %v, %t, %q", GetCurrentAppMode(), IsDebugEnabled(), GetAppModeString())
	}

	SetDebugEnabled(false)
	SetAppMode("debug")
	if GetCurrentAppMode() != AppModeDebug || IsDebugEnabled() || GetAppModeString() != "debug" {
		t.Fatalf("explicit DEBUG=false followed by MODE=debug = %v, %t, %q", GetCurrentAppMode(), IsDebugEnabled(), GetAppModeString())
	}
}
