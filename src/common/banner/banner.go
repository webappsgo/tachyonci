package banner

import (
	"os"
	"strings"

	"github.com/mattn/go-runewidth"
	"github.com/webappsgo/tachyonci/src/cli"
	"github.com/webappsgo/tachyonci/src/common/logging"
	"golang.org/x/term"
)

type Line struct {
	Icon  string
	Plain string
	Fancy string
}

func (line Line) fancy() string {
	if line.Fancy != "" {
		return line.Fancy
	}
	if line.Icon != "" {
		return line.Icon + " " + line.Plain
	}
	return line.Plain
}

type Banner struct {
	Groups [][]Line
	Micro  string
	After  []string
	Color  bool
}

func Render(b Banner) string {
	fd := int(os.Stdout.Fd())
	width, _, err := term.GetSize(fd)
	var out strings.Builder
	color := b.Color && term.IsTerminal(fd) && os.Getenv("NO_COLOR") == ""
	plain := err != nil || !term.IsTerminal(fd) || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" || !cli.EmojiEnabled()
	lines := func(fancy bool) {
		for _, group := range b.Groups {
			for _, line := range group {
				value := line.Plain
				if fancy {
					value = line.fancy()
				}
				writeLine(&out, value, color)
			}
		}
	}
	switch {
	case plain:
		lines(false)
	case width < 40:
		writeLine(&out, b.Micro, color)
	case width < 60:
		lines(false)
	case width < 80:
		lines(true)
	default:
		if box, ok := renderBox(b.Groups, width); ok {
			if color {
				out.WriteString("\033[36m")
			}
			out.WriteString(box)
			if color {
				out.WriteString("\033[0m")
			}
		} else {
			lines(true)
		}
	}
	for _, line := range b.After {
		writeLine(&out, line, color)
	}
	return out.String()
}

func writeLine(out *strings.Builder, value string, color bool) {
	if color {
		out.WriteString("\033[36m")
	}
	out.WriteString(value)
	if color {
		out.WriteString("\033[0m")
	}
	out.WriteByte('\n')
}

func renderBox(groups [][]Line, width int) (string, bool) {
	inner := 0
	for _, group := range groups {
		for _, line := range group {
			inner = max(inner, runewidth.StringWidth(line.fancy()))
		}
	}
	if inner+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", inner+4)
	var out strings.Builder
	out.WriteString("╭" + bar + "╮\n")
	for index, group := range groups {
		if index > 0 {
			out.WriteString("├" + bar + "┤\n")
		}
		for _, line := range group {
			value := line.fancy()
			out.WriteString("│  " + value + strings.Repeat(" ", inner-runewidth.StringWidth(value)) + "  │\n")
		}
	}
	out.WriteString("╰" + bar + "╯\n")
	return out.String(), true
}

func Print(b Banner) {
	logging.ConsoleMu.Lock()
	defer logging.ConsoleMu.Unlock()
	_, _ = os.Stdout.WriteString(Render(b))
}
