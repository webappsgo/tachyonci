package tui

import (
	"testing"

	"github.com/webappsgo/tachyonci/src/common/terminal"
)

func TestGetLayoutConfig(t *testing.T) {
	tests := []struct {
		mode        terminal.SizeMode
		maxColumns  int
		truncateAt  int
		showHeader  bool
		showSidebar bool
		vertical    bool
		multiPane   bool
		tileLayout  bool
	}{
		{mode: terminal.SizeModeMicro, maxColumns: 2, truncateAt: 30, vertical: true},
		{mode: terminal.SizeModeMinimal, maxColumns: 3, truncateAt: 40, showHeader: true, vertical: true},
		{mode: terminal.SizeModeCompact, maxColumns: 4, truncateAt: 60, showHeader: true, vertical: true},
		{mode: terminal.SizeModeStandard, maxColumns: 6, truncateAt: 80, showHeader: true, vertical: true},
		{mode: terminal.SizeModeWide, maxColumns: 8, truncateAt: 120, showHeader: true, showSidebar: true, vertical: true},
		{mode: terminal.SizeModeUltrawide, maxColumns: 12, truncateAt: 200, showHeader: true, showSidebar: true, multiPane: true},
		{mode: terminal.SizeModeMassive, maxColumns: 20, showHeader: true, showSidebar: true, multiPane: true, tileLayout: true},
	}
	for _, tt := range tests {
		got := GetLayoutConfig(tt.mode)
		if got.MaxColumns != tt.maxColumns || got.TruncateAt != tt.truncateAt || got.ShowHeader != tt.showHeader || got.ShowSidebar != tt.showSidebar || got.VerticalScroll != tt.vertical || got.MultiPane != tt.multiPane || got.TileLayout != tt.tileLayout {
			t.Errorf("GetLayoutConfig(%v) = %+v", tt.mode, got)
		}
	}
}
