package graphql

import (
	"fmt"

	"github.com/webappsgo/tachyonci/src/common/theme"
)

func ThemeCSS() string {
	const variables = `--tachyonci-bg:%s;--tachyonci-surface:%s;--tachyonci-surface-alt:%s;--tachyonci-text:%s;--tachyonci-muted:%s;--tachyonci-border:%s;--tachyonci-primary:%s;--tachyonci-secondary:%s;--tachyonci-accent:%s;--tachyonci-success:%s;--tachyonci-warning:%s;--tachyonci-error:%s;--tachyonci-info:%s`
	template := `html.theme-dark .graphiql-container{` + variables + `}html.theme-light .graphiql-container{` + variables + `}@media(prefers-color-scheme:dark){html.theme-auto .graphiql-container{` + variables + `}}@media(prefers-color-scheme:light){html.theme-auto .graphiql-container{` + variables + `}}.graphiql-container{background:var(--tachyonci-bg);color:var(--tachyonci-text)}.graphiql-container .topBar,.graphiql-container .docExplorerWrap,.graphiql-container .doc-explorer-title-bar,.graphiql-container .historyPane{background:var(--tachyonci-surface-alt);color:var(--tachyonci-text);border-color:var(--tachyonci-border)}.graphiql-container .toolbar-button,.graphiql-container a{color:var(--tachyonci-primary)}.graphiql-container button{background:var(--tachyonci-surface);border-color:var(--tachyonci-border);color:var(--tachyonci-text)}.graphiql-container .execute-button{background:var(--tachyonci-primary);border-color:var(--tachyonci-primary);color:var(--tachyonci-bg)}.graphiql-container .doc-explorer-contents,.graphiql-container .historyPane .historyItem{color:var(--tachyonci-muted)}.graphiql-container .result-window,.graphiql-container .query-editor{background:var(--tachyonci-surface);color:var(--tachyonci-text)}.graphiql-container .error,.graphiql-container .error-message{color:var(--tachyonci-error)}.graphiql-container .success{color:var(--tachyonci-success)}.graphiql-container .warning{color:var(--tachyonci-warning)}.graphiql-container .info{color:var(--tachyonci-info)}`
	values := append(paletteValues(theme.ThemePaletteDark), paletteValues(theme.ThemePaletteLight)...)
	values = append(values, paletteValues(theme.ThemePaletteDark)...)
	values = append(values, paletteValues(theme.ThemePaletteLight)...)
	return fmt.Sprintf(template, values...)
}

func paletteValues(palette theme.ThemePalette) []any {
	return []any{
		palette.Background, palette.Surface, palette.SurfaceAlt, palette.Foreground, palette.Muted,
		palette.Border, palette.Primary, palette.Secondary, palette.Accent, palette.Success,
		palette.Warning, palette.Error, palette.Info,
	}
}
