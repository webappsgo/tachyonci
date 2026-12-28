package theme

import "testing"

func TestThemePaletteSelectionUsesTerminalBackground(t *testing.T) {
	tests := []struct {
		name      string
		colorFGBG string
		wantDark  bool
		wantLight bool
	}{
		{name: "dark background", colorFGBG: "15;6", wantDark: true},
		{name: "light background", colorFGBG: "0;7", wantLight: true},
		{name: "maximum light background", colorFGBG: "15;15", wantLight: true},
		{name: "out of range defaults dark", colorFGBG: "1;16", wantDark: true},
		{name: "malformed defaults dark", colorFGBG: "1;unknown", wantDark: true},
		{name: "missing defaults dark", colorFGBG: "", wantDark: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("COLORFGBG", test.colorFGBG)
			if got := IsSystemDarkTheme(); got != test.wantDark {
				t.Errorf("IsSystemDarkTheme() = %t, want %t", got, test.wantDark)
			}
			if got := GetThemePalette("auto"); (got == ThemePaletteLight) != test.wantLight {
				t.Errorf("GetThemePalette(auto) selected %q", got.Background)
			}
			if got := GetTerminalPalette("system"); test.wantLight && got != TerminalPaletteLight || test.wantDark && got != TerminalPaletteDark {
				t.Errorf("GetTerminalPalette(system) = %+v", got)
			}
		})
	}
}

func TestTerminalPaletteValues(t *testing.T) {
	if TerminalPaletteDark.Foreground != "15" || TerminalPaletteDark.Muted != "7" || TerminalPaletteDark.Primary != "13" || TerminalPaletteDark.Success != "10" || TerminalPaletteDark.Warning != "11" || TerminalPaletteDark.Error != "9" || TerminalPaletteDark.Info != "12" || TerminalPaletteDark.Border != "13" {
		t.Fatalf("dark terminal palette = %+v", TerminalPaletteDark)
	}
	if TerminalPaletteLight.Foreground != "0" || TerminalPaletteLight.Muted != "8" || TerminalPaletteLight.Primary != "4" || TerminalPaletteLight.Success != "2" || TerminalPaletteLight.Warning != "3" || TerminalPaletteLight.Error != "1" || TerminalPaletteLight.Info != "4" || TerminalPaletteLight.Border != "4" {
		t.Fatalf("light terminal palette = %+v", TerminalPaletteLight)
	}
}
