package swagger

import (
	"fmt"

	"github.com/webappsgo/tachyonci/src/common/theme"
)

func ThemeCSS() string {
	const cssTemplate = `html.theme-dark .swagger-ui{--tachyonci-bg:%s;--tachyonci-surface:%s;--tachyonci-surface-alt:%s;--tachyonci-text:%s;--tachyonci-muted:%s;--tachyonci-border:%s;--tachyonci-primary:%s;--tachyonci-secondary:%s;--tachyonci-accent:%s;--tachyonci-success:%s;--tachyonci-warning:%s;--tachyonci-error:%s;--tachyonci-info:%s}html.theme-light .swagger-ui{--tachyonci-bg:%s;--tachyonci-surface:%s;--tachyonci-surface-alt:%s;--tachyonci-text:%s;--tachyonci-muted:%s;--tachyonci-border:%s;--tachyonci-primary:%s;--tachyonci-secondary:%s;--tachyonci-accent:%s;--tachyonci-success:%s;--tachyonci-warning:%s;--tachyonci-error:%s;--tachyonci-info:%s}@media(prefers-color-scheme:dark){html.theme-auto .swagger-ui{--tachyonci-bg:%s;--tachyonci-surface:%s;--tachyonci-surface-alt:%s;--tachyonci-text:%s;--tachyonci-muted:%s;--tachyonci-border:%s;--tachyonci-primary:%s;--tachyonci-secondary:%s;--tachyonci-accent:%s;--tachyonci-success:%s;--tachyonci-warning:%s;--tachyonci-error:%s;--tachyonci-info:%s}}@media(prefers-color-scheme:light){html.theme-auto .swagger-ui{--tachyonci-bg:%s;--tachyonci-surface:%s;--tachyonci-surface-alt:%s;--tachyonci-text:%s;--tachyonci-muted:%s;--tachyonci-border:%s;--tachyonci-primary:%s;--tachyonci-secondary:%s;--tachyonci-accent:%s;--tachyonci-success:%s;--tachyonci-warning:%s;--tachyonci-error:%s;--tachyonci-info:%s}}.swagger-ui{background:var(--tachyonci-bg);color:var(--tachyonci-text)}.swagger-ui .topbar{background:var(--tachyonci-surface-alt)}.swagger-ui .info .title,.swagger-ui .info a{color:var(--tachyonci-primary)}.swagger-ui .opblock{background:var(--tachyonci-surface);border-color:var(--tachyonci-border)}.swagger-ui .opblock-tag{color:var(--tachyonci-text);border-color:var(--tachyonci-border)}.swagger-ui .opblock .opblock-summary-description,.swagger-ui .parameter__name,.swagger-ui .response-col_status{color:var(--tachyonci-text)}.swagger-ui .parameter__type,.swagger-ui .parameter__in,.swagger-ui .response-col_description{color:var(--tachyonci-muted)}.swagger-ui .opblock-summary-method{background:var(--tachyonci-primary);color:var(--tachyonci-bg)}.swagger-ui .btn.execute{background:var(--tachyonci-primary);border-color:var(--tachyonci-primary);color:var(--tachyonci-bg)}.swagger-ui .response-col_status{color:var(--tachyonci-success)}.swagger-ui .model-box,.swagger-ui section.models{background:var(--tachyonci-surface-alt);border-color:var(--tachyonci-border)}html.theme-light .swagger-ui{color-scheme:light}@media(prefers-color-scheme:light){html.theme-auto .swagger-ui{color-scheme:light}}html.theme-dark .swagger-ui{color-scheme:dark}`
	values := append(paletteValues(theme.ThemePaletteDark), paletteValues(theme.ThemePaletteLight)...)
	values = append(values, paletteValues(theme.ThemePaletteDark)...)
	values = append(values, paletteValues(theme.ThemePaletteLight)...)
	return fmt.Sprintf(cssTemplate, values...)
}

func paletteValues(palette theme.ThemePalette) []any {
	return []any{
		palette.Background, palette.Surface, palette.SurfaceAlt, palette.Foreground, palette.Muted,
		palette.Border, palette.Primary, palette.Secondary, palette.Accent, palette.Success,
		palette.Warning, palette.Error, palette.Info,
	}
}
