package server

import (
	"strings"
	"unicode"

	"golang.org/x/net/html"
)

// HTML2TextConverter renders server-generated HTML as readable terminal text.
func HTML2TextConverter(source string, width int) string {
	if width < 20 {
		width = 80
	}
	doc, err := html.Parse(strings.NewReader(source))
	if err != nil {
		return strings.TrimSpace(htmlTextFallback(source))
	}
	var out strings.Builder
	textNode(&out, doc, width)
	return strings.TrimSpace(collapseBlankLines(out.String())) + "\n"
}

func textNode(out *strings.Builder, node *html.Node, width int) {
	if node.Type == html.ElementNode {
		switch node.Data {
		case "script", "style", "form", "input", "button", "select", "textarea", "svg", "noscript":
			return
		case "h1", "h2", "h3", "p", "li", "pre", "blockquote", "hr", "br", "table", "a":
			textElement(out, node, width)
			return
		}
	}
	if node.Type == html.TextNode {
		writeCollapsedText(out, node.Data)
		return
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		textNode(out, child, width)
	}
}

func textElement(out *strings.Builder, node *html.Node, width int) {
	content := strings.TrimSpace(plainText(node))
	switch node.Data {
	case "h1":
		line := strings.Repeat("═", width)
		out.WriteString("\n" + line + "\n" + centerText(strings.ToUpper(content), width) + "\n" + line + "\n\n")
	case "h2":
		out.WriteString("\n─── " + content + " ───\n\n")
	case "h3":
		out.WriteString("\n► " + content + "\n\n")
	case "p":
		out.WriteString(wrapText(content, width) + "\n\n")
	case "li":
		out.WriteString("  • " + wrapText(content, width-4) + "\n")
	case "pre":
		for _, line := range strings.Split(content, "\n") {
			out.WriteString("    " + line + "\n")
		}
		out.WriteByte('\n')
	case "blockquote":
		for _, line := range strings.Split(wrapText(content, width-2), "\n") {
			out.WriteString("│ " + line + "\n")
		}
		out.WriteByte('\n')
	case "hr":
		out.WriteString("\n" + strings.Repeat("─", width) + "\n\n")
	case "br":
		out.WriteByte('\n')
	case "a":
		href := attribute(node, "href")
		if href != "" {
			out.WriteString(content + " [" + href + "]")
		} else {
			out.WriteString(content)
		}
	case "table":
		out.WriteString("\n" + plainText(node) + "\n\n")
	}
}

func plainText(node *html.Node) string {
	var out strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && (n.Data == "script" || n.Data == "style") {
			return
		}
		if n.Type == html.TextNode {
			out.WriteString(n.Data)
		} else if n.Type == html.ElementNode && n.Data == "br" {
			out.WriteByte('\n')
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
		if n.Type == html.ElementNode && (n.Data == "td" || n.Data == "th") {
			out.WriteString("  │  ")
		} else if n.Type == html.ElementNode && n.Data == "tr" {
			out.WriteByte('\n')
		}
	}
	walk(node)
	return strings.Join(strings.Fields(out.String()), " ")
}

func writeCollapsedText(out *strings.Builder, value string) {
	for _, r := range value {
		if unicode.IsSpace(r) {
			if out.Len() > 0 && !strings.HasSuffix(out.String(), " ") && !strings.HasSuffix(out.String(), "\n") {
				out.WriteByte(' ')
			}
			continue
		}
		out.WriteRune(r)
	}
}

func attribute(node *html.Node, key string) string {
	for _, attr := range node.Attr {
		if attr.Key == key {
			return attr.Val
		}
	}
	return ""
}

func wrapText(value string, width int) string {
	if width < 1 {
		width = 1
	}
	words := strings.Fields(value)
	var lines []string
	line := ""
	for _, word := range words {
		if line != "" && len(line)+1+len(word) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	if line != "" {
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func centerText(value string, width int) string {
	if len(value) >= width {
		return value
	}
	return strings.Repeat(" ", (width-len(value))/2) + value
}

func collapseBlankLines(value string) string {
	lines := strings.Split(value, "\n")
	result := make([]string, 0, len(lines))
	blank := false
	for _, line := range lines {
		isBlank := strings.TrimSpace(line) == ""
		if isBlank && blank {
			continue
		}
		result = append(result, line)
		blank = isBlank
	}
	return strings.Join(result, "\n")
}

func htmlTextFallback(source string) string {
	return strings.Map(func(r rune) rune {
		if r == '<' || r == '>' {
			return -1
		}
		return r
	}, source)
}
