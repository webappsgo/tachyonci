package tui

import "github.com/webappsgo/tachyonci/src/common/theme"

func CurrentTUIStyles(name string) TUIStyles {
	return StylesFromTerminalPalette(theme.GetTerminalPalette(name))
}
