package graphql

import (
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/common/theme"
)

func TestThemeCSSUsesSharedPalettes(t *testing.T) {
	css := ThemeCSS()
	for selector, palette := range map[string]theme.ThemePalette{"html.theme-dark .graphiql-container{": theme.ThemePaletteDark, "html.theme-light .graphiql-container{": theme.ThemePaletteLight, "html.theme-auto .graphiql-container{": theme.ThemePaletteDark} {
		start := strings.Index(css, selector)
		if start < 0 {
			t.Fatalf("GraphiQL theme CSS lacks %q", selector)
		}
		open := strings.IndexByte(css[start:], '{') + start
		close := strings.IndexByte(css[open:], '}') + open
		block := css[open+1 : close]
		for token, value := range map[string]string{"--tachyonci-bg": palette.Background, "--tachyonci-text": palette.Foreground, "--tachyonci-primary": palette.Primary} {
			if !strings.Contains(block, token+":"+value) {
				t.Errorf("%s has incorrect %s value", selector, token)
			}
		}
	}
	if !strings.Contains(css, "@media(prefers-color-scheme:light){html.theme-auto .graphiql-container{--tachyonci-bg:"+theme.ThemePaletteLight.Background) {
		t.Fatal("GraphiQL auto theme lacks the light system preference palette")
	}
	for name, palette := range map[string]theme.ThemePalette{"dark": theme.ThemePaletteDark, "light": theme.ThemePaletteLight} {
		for _, color := range []string{
			palette.Background, palette.Foreground, palette.Primary, palette.Secondary, palette.Accent,
			palette.Success, palette.Warning, palette.Error, palette.Info, palette.Surface,
			palette.SurfaceAlt, palette.Border, palette.Muted,
		} {
			if !strings.Contains(css, color) {
				t.Errorf("%s GraphiQL theme is missing shared palette color %s", name, color)
			}
		}
	}
}
