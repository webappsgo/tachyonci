package tui

import (
	"charm.land/lipgloss/v2"
	"github.com/webappsgo/tachyonci/src/common/theme"
)

type TUIStyles struct {
	Base     lipgloss.Style
	Title    lipgloss.Style
	Selected lipgloss.Style
	Error    lipgloss.Style
	Success  lipgloss.Style
	Warning  lipgloss.Style
	Muted    lipgloss.Style
	Border   lipgloss.Style
}

func StylesFromTerminalPalette(palette theme.TerminalPalette) TUIStyles {
	return TUIStyles{
		Base:     lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Foreground)),
		Title:    lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Primary)).Bold(true),
		Selected: lipgloss.NewStyle().Reverse(true),
		Error:    lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Error)),
		Success:  lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Success)),
		Warning:  lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Warning)),
		Muted:    lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Muted)),
		Border:   lipgloss.NewStyle().BorderForeground(lipgloss.Color(palette.Border)),
	}
}
