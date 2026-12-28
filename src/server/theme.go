package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/common/theme"
	"github.com/webappsgo/tachyonci/src/config"
)

func (s *Server) handleRuntimeCSS(w http.ResponseWriter, r *http.Request) {
	accent := strings.TrimSpace(s.config.Server.UI.Accent)
	css := runtimeThemeCSS(accent, s.config.Server.WebUINotifications)
	digest := sha256.Sum256([]byte(css))
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("ETag", etag)
	if matchesETag(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(css))
}

func runtimeCSSVersion(accent string, notifications config.WebUINotificationConfig) string {
	digest := sha256.Sum256([]byte(runtimeThemeCSS(accent, notifications)))
	return hex.EncodeToString(digest[:8])
}

func runtimeThemeCSS(accent string, notifications config.WebUINotificationConfig) string {
	css := fmt.Sprintf("@layer tokens { :root { --toast-duration: %ds; --toast-duration-warning: %ds; } }\n", notifications.Duration, notifications.WarningDuration)
	if len(accent) != 7 || accent[0] != '#' {
		return css
	}
	dark := ensureThemeContrast(accent, theme.ThemePaletteDark.Background, true)
	light := ensureThemeContrast(accent, theme.ThemePaletteLight.Background, false)
	dr, dg, db := parseHexColor(dark)
	lr, lg, lb := parseHexColor(light)
	return css + fmt.Sprintf("@layer tokens { :root { --color-primary: %s; --color-primary-bg: rgba(%d, %d, %d, 0.15); } html.theme-light { --color-primary: %s; --color-primary-bg: rgba(%d, %d, %d, 0.12); } @media (prefers-color-scheme: light) { html.theme-auto { --color-primary: %s; --color-primary-bg: rgba(%d, %d, %d, 0.12); } } }\n", dark, dr, dg, db, light, lr, lg, lb, light, lr, lg, lb)
}

func ensureThemeContrast(color, background string, dark bool) string {
	r, g, b := parseHexColor(color)
	h, s, l := rgbToHSL(r, g, b)
	for i := 0; i <= 100; i++ {
		candidateL := l
		if dark {
			candidateL += float64(i) / 100
		} else {
			candidateL -= float64(i) / 100
		}
		candidateL = math.Max(0, math.Min(1, candidateL))
		cr, cg, cb := hslToRGB(h, s, candidateL)
		candidate := fmt.Sprintf("#%02X%02X%02X", cr, cg, cb)
		if contrastRatio(candidate, background) >= 4.5 {
			return candidate
		}
	}
	if dark {
		return "#FFFFFF"
	}
	return "#000000"
}

func parseHexColor(value string) (uint8, uint8, uint8) {
	if len(value) != 7 || value[0] != '#' {
		return 0, 0, 0
	}
	parsed := [3]uint64{}
	for i := range parsed {
		parsed[i], _ = strconv.ParseUint(value[1+i*2:3+i*2], 16, 8)
	}
	return uint8(parsed[0]), uint8(parsed[1]), uint8(parsed[2])
}

func rgbToHSL(r8, g8, b8 uint8) (float64, float64, float64) {
	r, g, b := float64(r8)/255, float64(g8)/255, float64(b8)/255
	max, min := math.Max(r, math.Max(g, b)), math.Min(r, math.Min(g, b))
	l := (max + min) / 2
	if max == min {
		return 0, 0, l
	}
	d := max - min
	s := d / (1 - math.Abs(2*l-1))
	var h float64
	switch max {
	case r:
		h = math.Mod((g-b)/d, 6)
	case g:
		h = (b-r)/d + 2
	default:
		h = (r-g)/d + 4
	}
	return h / 6, s, l
}

func hslToRGB(h, s, l float64) (uint8, uint8, uint8) {
	chroma := (1 - math.Abs(2*l-1)) * s
	x := chroma * (1 - math.Abs(math.Mod(h*6, 2)-1))
	m := l - chroma/2
	var r, g, b float64
	switch int(math.Floor(h*6)) % 6 {
	case 0:
		r, g = chroma, x
	case 1:
		r, g = x, chroma
	case 2:
		g, b = chroma, x
	case 3:
		g, b = x, chroma
	case 4:
		r, b = x, chroma
	default:
		r, b = chroma, x
	}
	return uint8(math.Round((r + m) * 255)), uint8(math.Round((g + m) * 255)), uint8(math.Round((b + m) * 255))
}

func contrastRatio(foreground, background string) float64 {
	l1, l2 := relativeLuminance(foreground), relativeLuminance(background)
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}

func relativeLuminance(color string) float64 {
	r, g, b := parseHexColor(color)
	linear := func(channel uint8) float64 {
		value := float64(channel) / 255
		if value <= 0.04045 {
			return value / 12.92
		}
		return math.Pow((value+0.055)/1.055, 2.4)
	}
	return 0.2126*linear(r) + 0.7152*linear(g) + 0.0722*linear(b)
}
