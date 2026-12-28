package terminal

import "testing"

func TestCalculateMode(t *testing.T) {
	tests := []struct {
		name string
		cols int
		rows int
		want SizeMode
	}{
		{name: "micro by columns", cols: 39, rows: 24, want: SizeModeMicro},
		{name: "micro by rows", cols: 80, rows: 9, want: SizeModeMicro},
		{name: "minimal", cols: 40, rows: 16, want: SizeModeMinimal},
		{name: "compact", cols: 60, rows: 23, want: SizeModeCompact},
		{name: "standard", cols: 80, rows: 24, want: SizeModeStandard},
		{name: "wide", cols: 120, rows: 40, want: SizeModeWide},
		{name: "ultrawide", cols: 200, rows: 60, want: SizeModeUltrawide},
		{name: "massive", cols: 400, rows: 80, want: SizeModeMassive},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := calculateMode(tt.cols, tt.rows); got != tt.want {
				t.Fatalf("calculateMode(%d, %d) = %v, want %v", tt.cols, tt.rows, got, tt.want)
			}
		})
	}
}

func TestSizeModeCapabilities(t *testing.T) {
	tests := []struct {
		mode    SizeMode
		borders bool
		sidebar bool
		icons   bool
	}{
		{mode: SizeModeMicro, borders: false, sidebar: false, icons: false},
		{mode: SizeModeMinimal, borders: false, sidebar: false, icons: true},
		{mode: SizeModeCompact, borders: true, sidebar: false, icons: true},
		{mode: SizeModeWide, borders: true, sidebar: true, icons: true},
	}
	for _, tt := range tests {
		if tt.mode.ShowBorders() != tt.borders || tt.mode.ShowSidebar() != tt.sidebar || tt.mode.ShowIcons() != tt.icons {
			t.Errorf("mode %v capabilities = (%t, %t, %t), want (%t, %t, %t)", tt.mode, tt.mode.ShowBorders(), tt.mode.ShowSidebar(), tt.mode.ShowIcons(), tt.borders, tt.sidebar, tt.icons)
		}
	}
}

func TestSizeModeMaxTableColumns(t *testing.T) {
	tests := []struct {
		mode SizeMode
		want int
	}{
		{mode: SizeModeMicro, want: 2},
		{mode: SizeModeMinimal, want: 3},
		{mode: SizeModeCompact, want: 4},
		{mode: SizeModeStandard, want: 6},
		{mode: SizeModeWide, want: 10},
		{mode: SizeModeUltrawide, want: 10},
		{mode: SizeModeMassive, want: 10},
	}
	for _, tt := range tests {
		if got := tt.mode.MaxTableColumns(); got != tt.want {
			t.Errorf("mode %v MaxTableColumns() = %d, want %d", tt.mode, got, tt.want)
		}
	}
}
