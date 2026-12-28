package server

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/css"
)

func TestProjectStylesheetsParse(t *testing.T) {
	files, err := fs.Glob(staticFS, "static/css/*.css")
	if err != nil {
		t.Fatalf("glob embedded stylesheets: %v", err)
	}

	var checked int
	for _, file := range files {
		if strings.HasSuffix(file, "/light.css") || strings.HasSuffix(file, "/dracula.css") || strings.HasSuffix(file, "/email-templates.css") {
			continue
		}
		checked++
		t.Run(file, func(t *testing.T) {
			data, err := staticFS.ReadFile(file)
			if err != nil {
				t.Fatalf("read stylesheet: %v", err)
			}
			for _, violation := range projectStylesheetViolations(file, data) {
				t.Error(violation)
			}
			parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
			for {
				grammar, _, _ := parser.Next()
				if grammar == css.ErrorGrammar {
					if err := parser.Err(); err != nil && err != io.EOF {
						t.Fatalf("parse stylesheet: %v", err)
					}
					break
				}
			}
		})
	}
	if checked == 0 {
		t.Fatal("no project stylesheets were checked")
	}
}

func TestProjectStylesheetGateRejectsUnregisteredFilesAndTemplateActions(t *testing.T) {
	tests := []struct {
		name string
		file string
		data string
		want string
	}{
		{name: "unregistered file", file: "static/css/page.css", data: ".page { color: red; }", want: "unregistered project stylesheet"},
		{name: "template action", file: "static/css/public.css", data: ".page { color: {{.Color}}; }", want: "template action"},
		{name: "allowed stylesheet", file: "static/css/components.css", data: ".page { color: var(--color-text); }"},
		{name: "css closing braces", file: "static/css/components.css", data: ".page { content: \"}}\"; }"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			violations := projectStylesheetViolations(test.file, []byte(test.data))
			if test.want == "" {
				if len(violations) != 0 {
					t.Fatalf("unexpected violations: %v", violations)
				}
				return
			}
			if len(violations) == 0 || !strings.Contains(violations[0], test.want) {
				t.Fatalf("expected %q violation, got %v", test.want, violations)
			}
		})
	}
}

func projectStylesheetViolations(file string, data []byte) []string {
	base := strings.TrimPrefix(file, "static/css/")
	allowed := map[string]bool{
		"common.css": true, "components.css": true, "public.css": true, "admin.css": true,
	}
	var violations []string
	if !allowed[base] {
		violations = append(violations, fmt.Sprintf("%s: unregistered project stylesheet", file))
	}
	if regexp.MustCompile(`\{\{\s*(?:[.$A-Za-z_])`).Match(data) {
		violations = append(violations, fmt.Sprintf("%s: template action in project stylesheet", file))
	}
	return violations
}

func TestProjectStyleRulesAreInsideCascadeLayers(t *testing.T) {
	files, err := fs.Glob(staticFS, "static/css/*.css")
	if err != nil {
		t.Fatalf("glob embedded stylesheets: %v", err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "/light.css") || strings.HasSuffix(file, "/dracula.css") || strings.HasSuffix(file, "/email-templates.css") {
			continue
		}
		data, err := staticFS.ReadFile(file)
		if err != nil {
			t.Fatalf("read stylesheet: %v", err)
		}
		t.Run(file, func(t *testing.T) {
			parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
			var atRules []bool
			for {
				grammar, _, value := parser.Next()
				if grammar == css.ErrorGrammar {
					if err := parser.Err(); err != nil && err != io.EOF {
						t.Fatalf("parse stylesheet: %v", err)
					}
					return
				}
				switch grammar {
				case css.BeginAtRuleGrammar:
					header := strings.Builder{}
					header.Write(value)
					for _, token := range parser.Values() {
						header.Write(token.Data)
					}
					atRules = append(atRules, strings.Contains(strings.ToLower(header.String()), "@layer"))
				case css.EndAtRuleGrammar:
					if len(atRules) == 0 {
						t.Fatal("CSS parser reported an unmatched at-rule end")
					}
					atRules = atRules[:len(atRules)-1]
				case css.BeginRulesetGrammar:
					layered := false
					for _, isLayer := range atRules {
						layered = layered || isLayer
					}
					if !layered {
						t.Errorf("style rule is not inside a cascade layer: %q", value)
					}
				}
			}
		})
	}
}

func TestLongStringCSSContracts(t *testing.T) {
	data, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatalf("read component stylesheet: %v", err)
	}
	stylesheet := string(data)
	for _, required := range []string{
		".long-string,",
		".api-token:not(.copy-value)",
		"word-break: break-all;",
		"overflow-wrap: break-word;",
		".onion-address,",
		".i2p-address,",
		".copy-value,",
		"white-space: nowrap;",
		"overflow-x: auto;",
	} {
		if !strings.Contains(stylesheet, required) {
			t.Errorf("component stylesheet is missing long-string contract %q", required)
		}
	}
}

func TestStylesheetsUseLogicalDirectionProperties(t *testing.T) {
	files, err := fs.Glob(staticFS, "static/css/*.css")
	if err != nil {
		t.Fatalf("glob embedded stylesheets: %v", err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "/light.css") || strings.HasSuffix(file, "/dracula.css") || strings.HasSuffix(file, "/email-templates.css") {
			continue
		}
		data, err := staticFS.ReadFile(file)
		if err != nil {
			t.Fatalf("read stylesheet: %v", err)
		}
		assertLogicalCSSDeclarations(t, file, data)
	}
}

func TestProjectStylesheetsUseFontSizeTokens(t *testing.T) {
	files, err := fs.Glob(staticFS, "static/css/*.css")
	if err != nil {
		t.Fatalf("glob embedded stylesheets: %v", err)
	}
	for _, file := range files {
		if isGeneratedThemeStylesheet(file) {
			continue
		}
		data, err := staticFS.ReadFile(file)
		if err != nil {
			t.Fatalf("read stylesheet %s: %v", file, err)
		}
		for _, violation := range cssFontSizeTokenViolations(file, data) {
			t.Error(violation)
		}
	}
}

func TestCSSFontSizeTokenViolations(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
		want  bool
	}{
		{name: "scale token", value: "var(--font-size-sm)"},
		{name: "hero clamp", value: "clamp(var(--font-size-2xl), 6vw, var(--font-size-4xl))"},
		{name: "keyword", value: "smaller", want: true},
		{name: "calculation", value: "calc(var(--font-size-sm) + 1px)", want: true},
		{name: "other token", value: "var(--space-2)", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			violations := cssFontSizeTokenViolations("fixture.css", []byte("@layer components { .sample { font-size: "+test.value+"; } }"))
			if got := len(violations) != 0; got != test.want {
				t.Fatalf("violations = %v, want violation %t", violations, test.want)
			}
		})
	}
}

func cssFontSizeTokenViolations(file string, data []byte) []string {
	parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
	var violations []string
	for {
		grammar, _, property := parser.Next()
		if grammar == css.ErrorGrammar {
			if err := parser.Err(); err != nil && err != io.EOF {
				return append(violations, file+": parse CSS while checking font-size tokens: "+err.Error())
			}
			return violations
		}
		if grammar != css.DeclarationGrammar {
			continue
		}
		if strings.ToLower(strings.TrimSpace(string(property))) != "font-size" {
			continue
		}
		value := strings.TrimSpace(tokensText(parser.Values()))
		if !isAIHeroFontSizeClamp("font-size", value) && !isFontSizeScaleToken(value) {
			violations = append(violations, fmt.Sprintf("%s uses a font-size value outside the AI.md scale: %s", file, value))
		}
	}
}

func isFontSizeScaleToken(value string) bool {
	const prefix = "var(--font-size-"
	if !strings.HasPrefix(value, prefix) || !strings.HasSuffix(value, ")") {
		return false
	}
	switch strings.TrimSuffix(strings.TrimPrefix(value, prefix), ")") {
	case "xs", "sm", "base", "lg", "xl", "2xl", "3xl", "4xl":
		return true
	default:
		return false
	}
}

func assertLogicalCSSDeclarations(t *testing.T, file string, data []byte) {
	t.Helper()
	parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
	for {
		grammar, _, property := parser.Next()
		if grammar == css.ErrorGrammar {
			if err := parser.Err(); err != nil && err != io.EOF {
				t.Fatalf("parse stylesheet: %v", err)
			}
			return
		}
		if grammar != css.DeclarationGrammar && grammar != css.CustomPropertyGrammar {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(string(property)))
		value := strings.TrimSpace(tokensText(parser.Values()))
		if isPhysicalDirectionProperty(name) {
			t.Errorf("%s uses forbidden physical direction property %q", file, name)
		}
		if isDirectionSensitiveShorthand(name, value) {
			t.Errorf("%s uses direction-dependent values in shorthand %s: %s", file, name, value)
		}
		if isForbiddenLogicalSizingProperty(name) {
			t.Errorf("%s uses forbidden logical sizing property %q", file, name)
		}
		if (name == "text-align" && (value == "left" || value == "right")) ||
			((name == "float" || name == "clear") && (value == "left" || value == "right")) {
			t.Errorf("%s uses physical direction value %q for %s", file, value, name)
		}
	}
}

func isForbiddenLogicalSizingProperty(name string) bool {
	switch name {
	case "inline-size", "block-size", "min-inline-size", "max-inline-size", "min-block-size", "max-block-size":
		return true
	default:
		return false
	}
}

func isDirectionSensitiveShorthand(name, value string) bool {
	if name == "inset" {
		return true
	}
	switch name {
	case "margin", "padding", "border-radius", "border-color", "border-style", "border-width":
	default:
		return false
	}
	groups := splitCSSValueGroups(strings.TrimSuffix(strings.TrimSpace(value), "!important"))
	if name == "border-radius" {
		for _, group := range groups {
			for _, part := range group[1:] {
				if part != group[0] {
					return true
				}
			}
		}
		return false
	}
	for _, group := range groups {
		if len(group) == 4 && group[1] != group[3] {
			return true
		}
	}
	return false
}

func splitCSSValueGroups(value string) [][]string {
	groups := [][]string{{}}
	var part strings.Builder
	depth := 0
	var quote rune
	escaped := false
	flush := func() {
		if part.Len() != 0 {
			groups[len(groups)-1] = append(groups[len(groups)-1], part.String())
			part.Reset()
		}
	}
	for _, char := range value {
		if escaped {
			part.WriteRune(char)
			escaped = false
			continue
		}
		if char == '\\' {
			part.WriteRune(char)
			escaped = true
			continue
		}
		if quote != 0 {
			part.WriteRune(char)
			if char == quote {
				quote = 0
			}
			continue
		}
		if char == '\'' || char == '"' {
			quote = char
			part.WriteRune(char)
			continue
		}
		switch char {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '/':
			if depth == 0 {
				flush()
				groups = append(groups, []string{})
				continue
			}
		case ' ', '\t', '\n', '\r', '\f':
			if depth == 0 {
				flush()
				continue
			}
		}
		part.WriteRune(char)
	}
	flush()
	return groups
}

func isPhysicalDirectionProperty(name string) bool {
	if name == "left" || name == "right" {
		return true
	}
	for _, family := range []string{"margin", "padding", "inset"} {
		if strings.HasPrefix(name, family+"-") {
			suffix := strings.TrimPrefix(name, family+"-")
			if suffix != "inline" && suffix != "block" && !strings.HasPrefix(suffix, "inline-") && !strings.HasPrefix(suffix, "block-") {
				return true
			}
		}
	}
	for _, side := range []string{"top", "right", "bottom", "left"} {
		if strings.HasPrefix(name, "border-") {
			rest := strings.TrimPrefix(name, "border-")
			if rest == side || strings.HasPrefix(rest, side+"-") {
				return true
			}
		}
		if strings.HasPrefix(name, "border-") && strings.HasSuffix(name, "-radius") && strings.Contains(name, side+"-") {
			return true
		}
	}
	return false
}

func TestPhysicalDirectionPropertyClassification(t *testing.T) {
	for _, property := range []string{"margin-left", "padding-top", "inset-right", "border-top-color", "border-bottom-left-radius", "left"} {
		if !isPhysicalDirectionProperty(property) {
			t.Errorf("%q was not classified as physical", property)
		}
	}
	for _, property := range []string{"margin-inline-start", "padding-block-end", "inset-inline-start", "border-start-start-radius", "border-color", "width", "overflow-x"} {
		if isPhysicalDirectionProperty(property) {
			t.Errorf("%q was incorrectly classified as physical", property)
		}
	}
}

func TestDirectionDependentShorthandClassification(t *testing.T) {
	for _, declaration := range []struct{ name, value string }{
		{"margin", "0 1rem 0 2rem"},
		{"padding", "var(--space-1) 0 var(--space-2) var(--space-3)"},
		{"border-radius", "var(--radius-sm) var(--radius-lg)"},
		{"border-color", "var(--color-border) var(--color-primary) 0 var(--color-error)"},
		{"inset", "0 1rem 0 2rem"},
	} {
		if !isDirectionSensitiveShorthand(declaration.name, declaration.value) {
			t.Errorf("%s: %q was not classified as direction-dependent", declaration.name, declaration.value)
		}
	}
	for _, declaration := range []struct{ name, value string }{
		{"margin", "0"},
		{"margin", "0 auto"},
		{"padding", "var(--space-1) var(--space-2)"},
		{"padding", "var(--space-4)"},
		{"border-radius", "var(--radius-sm)"},
		{"border-radius", "var(--radius-sm) / var(--radius-lg)"},
		{"border-radius", "var(--radius-sm) var(--radius-sm) / var(--radius-lg) var(--radius-lg)"},
		{"border-color", "var(--color-border) var(--color-primary)"},
		{"border-width", "1px 2px 3px 2px"},
		{"margin-inline", "0 1rem"},
	} {
		if isDirectionSensitiveShorthand(declaration.name, declaration.value) {
			t.Errorf("%s: %q was incorrectly classified as direction-dependent", declaration.name, declaration.value)
		}
	}
	for _, value := range []string{"0", "0 1rem", "0 1rem 0 2rem"} {
		if !isDirectionSensitiveShorthand("inset", value) {
			t.Errorf("inset: %q was incorrectly allowed", value)
		}
	}
	for _, property := range []string{"inline-size", "block-size", "min-inline-size", "max-block-size"} {
		if !isForbiddenLogicalSizingProperty(property) {
			t.Errorf("%q was not classified as forbidden logical sizing", property)
		}
	}
}

func tokensText(tokens []css.Token) string {
	var value strings.Builder
	for _, token := range tokens {
		value.Write(token.Data)
	}
	return value.String()
}

func TestComponentAndPageStylesUseTokensForTypeAndSpacing(t *testing.T) {
	files := []string{
		"static/css/components.css",
		"static/css/public.css",
		"static/css/admin.css",
	}
	literalDimension := regexp.MustCompile(`(?i)(?:^|\s)(?:#[0-9a-f]{3,8}\b|(?:\d*\.)?\d+(?:px|rem|em|vh|vw|%))`)
	declaration := regexp.MustCompile(`(?m)(font-size|margin(?:-[a-z-]+)?|padding(?:-[a-z-]+)?|gap|border-radius)\s*:\s*([^;{}]+)`)
	literalColor := regexp.MustCompile(`(?i)#[0-9a-f]{3,8}\b|\brgba?\s*\(|\b(?:white|black|red|blue|green)\b`)
	for _, file := range files {
		data, err := staticFS.ReadFile(file)
		if err != nil {
			t.Fatalf("read stylesheet: %v", err)
		}
		for _, match := range declaration.FindAllStringSubmatch(string(data), -1) {
			if literalDimension.MatchString(match[2]) && !isAIHeroFontSizeClamp(match[1], strings.TrimSpace(match[2])) {
				t.Errorf("%s uses a raw value for %s: %s", file, match[1], strings.TrimSpace(match[2]))
			}
			if match[1] == "font-size" && !strings.Contains(match[2], "var(--font-size-") {
				t.Errorf("%s does not use a font-size token: %s", file, strings.TrimSpace(match[2]))
			}
			if match[1] == "border-radius" && strings.TrimSpace(match[2]) != "0" && !strings.Contains(match[2], "var(--radius-") {
				t.Errorf("%s does not use a radius token: %s", file, strings.TrimSpace(match[2]))
			}
		}
		colorDeclaration := regexp.MustCompile(`(?mi)(?:^|[;{}])\s*(?:color|background|background-color|border-color|border)\s*:\s*([^;{}]+)`)
		for _, match := range colorDeclaration.FindAllStringSubmatch(string(data), -1) {
			if literalColor.MatchString(match[1]) {
				t.Errorf("%s uses a literal color: %s", file, strings.TrimSpace(match[1]))
			}
		}
	}
}

func TestProjectCSSDeclarationsUseTokensOutsideTokenLayer(t *testing.T) {
	files, err := fs.Glob(staticFS, "static/css/*.css")
	if err != nil {
		t.Fatalf("glob embedded stylesheets: %v", err)
	}
	literalDimension := regexp.MustCompile(`(?i)(?:^|\s)(?:#[0-9a-f]{3,8}\b|(?:\d*\.)?\d+(?:px|rem|em|vh|vw|%))`)
	literalColor := regexp.MustCompile(`(?i)#[0-9a-f]{3,8}\b|\b(?:rgba?|hsla?)\s*\(|\b(?:white|black|red|blue|green)\b`)
	for _, file := range files {
		if strings.HasSuffix(file, "/light.css") || strings.HasSuffix(file, "/dracula.css") || strings.HasSuffix(file, "/email-templates.css") {
			continue
		}
		data, err := staticFS.ReadFile(file)
		if err != nil {
			t.Fatalf("read stylesheet: %v", err)
		}
		t.Run(file, func(t *testing.T) {
			parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
			var layerStack []bool
			var printStack []bool
			for {
				grammar, _, value := parser.Next()
				if grammar == css.ErrorGrammar {
					if err := parser.Err(); err != nil && err != io.EOF {
						t.Fatalf("parse stylesheet: %v", err)
					}
					return
				}
				switch grammar {
				case css.BeginAtRuleGrammar:
					header := strings.Builder{}
					header.Write(value)
					for _, token := range parser.Values() {
						header.Write(token.Data)
					}
					headerText := strings.ToLower(header.String())
					layerStack = append(layerStack, strings.Contains(headerText, "tokens"))
					printStack = append(printStack, strings.Contains(headerText, "@media") && strings.Contains(headerText, "print"))
				case css.EndAtRuleGrammar:
					if len(layerStack) == 0 {
						t.Fatal("CSS parser reported an unmatched at-rule end")
					}
					layerStack = layerStack[:len(layerStack)-1]
					printStack = printStack[:len(printStack)-1]
				case css.DeclarationGrammar, css.CustomPropertyGrammar:
					inTokens := false
					for _, isTokensLayer := range layerStack {
						inTokens = inTokens || isTokensLayer
					}
					if inTokens {
						continue
					}
					inPrint := false
					for _, isPrint := range printStack {
						inPrint = inPrint || isPrint
					}
					name := strings.ToLower(strings.TrimSpace(string(value)))
					value := strings.TrimSpace(tokensText(parser.Values()))
					if strings.Contains(name, "font-size") && !strings.Contains(value, "var(--font-size-") {
						t.Errorf("%s does not use a font-size token: %s", file, value)
					}
					if strings.Contains(name, "border-radius") && strings.TrimSpace(value) != "0" && !strings.Contains(value, "var(--radius-") && !strings.Contains(value, "var(--component-") {
						t.Errorf("%s does not use a radius token: %s", file, value)
					}
					if name == "font-size" || strings.HasPrefix(name, "margin") || strings.HasPrefix(name, "padding") || name == "gap" || strings.HasSuffix(name, "-gap") || strings.Contains(name, "border-radius") {
						if literalDimension.MatchString(value) {
							t.Errorf("%s uses a raw value for %s: %s", file, name, value)
						}
					}
					if !inPrint && (name == "color" || strings.Contains(name, "background") || strings.Contains(name, "border-color") || name == "border") {
						if literalColor.MatchString(value) {
							t.Errorf("%s uses a literal color for %s: %s", file, name, value)
						}
					}
				}
			}
		})
	}
}

func TestCSSLiteralTokenGateCoversAllDimensionsAndColors(t *testing.T) {
	tests := []struct {
		name       string
		stylesheet string
		want       string
	}{
		{name: "width", stylesheet: ".panel { width: 18rem; }", want: "literal size"},
		{name: "border width", stylesheet: ".panel { border-width: 2px; }", want: "literal size"},
		{name: "duration", stylesheet: ".panel { transition-duration: 180ms; }", want: "literal size"},
		{name: "named color", stylesheet: ".panel { color: rebeccapurple; }", want: "literal color"},
		{name: "functional color", stylesheet: ".panel { box-shadow: 0 0 1rem rgb(1 2 3); }", want: "literal color"},
		{name: "background image color", stylesheet: ".panel { background-image: linear-gradient(red, blue); }", want: "literal color"},
		{name: "border shorthand color", stylesheet: ".panel { border-inline: 1px solid darkslategray; }", want: "literal color"},
		{name: "custom property color", stylesheet: ".panel { --panel-tone: rebeccapurple; }", want: "literal color"},
		{name: "AI hero font scale", stylesheet: ".page-header--hero .page-title { font-size: clamp(var(--font-size-2xl), 6vw, var(--font-size-4xl)); }"},
		{name: "tokens", stylesheet: "@layer tokens { :root { --component-panel-width: 18rem; --color-text: #fff; } } .panel { width: var(--component-panel-width); color: var(--color-text); }"},
		{name: "percent and unitless values", stylesheet: ".panel { width: 100%; opacity: 0.5; z-index: 2; }"},
		{name: "zero and keywords", stylesheet: ".panel { width: 0; height: auto; border-width: 0; }"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			violations := cssTokenViolations("test.css", []byte(test.stylesheet))
			if test.want == "" && len(violations) != 0 {
				t.Fatalf("unexpected violations: %v", violations)
			}
			if test.want != "" {
				for _, violation := range violations {
					if strings.Contains(violation, test.want) {
						return
					}
				}
				t.Fatalf("expected %q violation, got %v", test.want, violations)
			}
		})
	}
}

var (
	cssDimensionLiteral = regexp.MustCompile(`(?i)(?:^|[^\w.])(?:\d+(?:\.\d+)?|\.\d+)(?:px|rem|em|ex|ch|cap|ic|lh|rlh|vw|vh|vmin|vmax|vi|vb|svw|svh|lvw|lvh|dvw|dvh|cqw|cqh|cqi|cqb|cqmin|cqmax|cm|mm|q|in|pc|pt|fr|ms|s)\b`)
	cssColorLiteral     = regexp.MustCompile(`(?i)#[0-9a-f]{3,4}\b|#[0-9a-f]{6}(?:[0-9a-f]{2})?\b|\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\s*\(|\b(?:aliceblue|antiquewhite|aqua|aquamarine|azure|beige|bisque|black|blanchedalmond|blue|blueviolet|brown|burlywood|cadetblue|chartreuse|chocolate|coral|cornflowerblue|cornsilk|crimson|cyan|darkblue|darkcyan|darkgoldenrod|darkgray|darkgreen|darkgrey|darkkhaki|darkmagenta|darkolivegreen|darkorange|darkorchid|darkred|darksalmon|darkseagreen|darkslateblue|darkslategray|darkslategrey|darkturquoise|darkviolet|deeppink|deepskyblue|dimgray|dimgrey|dodgerblue|firebrick|floralwhite|forestgreen|fuchsia|gainsboro|ghostwhite|gold|goldenrod|gray|green|greenyellow|grey|honeydew|hotpink|indianred|indigo|ivory|khaki|lavender|lavenderblush|lawngreen|lemonchiffon|lightblue|lightcoral|lightcyan|lightgoldenrodyellow|lightgray|lightgreen|lightgrey|lightpink|lightsalmon|lightseagreen|lightskyblue|lightslategray|lightslategrey|lightsteelblue|lightyellow|lime|limegreen|linen|magenta|maroon|mediumaquamarine|mediumblue|mediumorchid|mediumpurple|mediumseagreen|mediumslateblue|mediumspringgreen|mediumturquoise|mediumvioletred|midnightblue|mintcream|mistyrose|moccasin|navajowhite|navy|oldlace|olive|olivedrab|orange|orangered|orchid|palegoldenrod|palegreen|paleturquoise|palevioletred|papayawhip|peachpuff|peru|pink|plum|powderblue|purple|rebeccapurple|red|rosybrown|royalblue|saddlebrown|salmon|sandybrown|seagreen|seashell|sienna|silver|skyblue|slateblue|slategray|slategrey|snow|springgreen|steelblue|tan|teal|thistle|tomato|turquoise|violet|wheat|white|whitesmoke|yellow|yellowgreen)\b`)
)

func cssTokenViolations(file string, data []byte) []string {
	parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
	var layerStack []bool
	var printStack []bool
	var violations []string
	for {
		grammar, _, value := parser.Next()
		if grammar == css.ErrorGrammar {
			if err := parser.Err(); err != nil && err != io.EOF {
				return append(violations, file+": parse CSS while checking design tokens: "+err.Error())
			}
			return violations
		}
		switch grammar {
		case css.BeginAtRuleGrammar:
			header := strings.Builder{}
			header.Write(value)
			for _, token := range parser.Values() {
				header.Write(token.Data)
			}
			headerText := strings.ToLower(header.String())
			layerStack = append(layerStack, strings.Contains(headerText, "@layer tokens"))
			printStack = append(printStack, strings.Contains(headerText, "@media") && strings.Contains(headerText, "print"))
		case css.EndAtRuleGrammar:
			if len(layerStack) == 0 || len(printStack) == 0 {
				return append(violations, file+": CSS parser reported an unmatched at-rule end")
			}
			layerStack = layerStack[:len(layerStack)-1]
			printStack = printStack[:len(printStack)-1]
		case css.DeclarationGrammar, css.CustomPropertyGrammar:
			inTokens := false
			for _, inLayer := range layerStack {
				inTokens = inTokens || inLayer
			}
			if inTokens {
				continue
			}
			inPrint := false
			for _, inMedia := range printStack {
				inPrint = inPrint || inMedia
			}
			name := strings.ToLower(strings.TrimSpace(string(value)))
			declarationValue := strings.TrimSpace(tokensText(parser.Values()))
			if cssDimensionLiteral.MatchString(declarationValue) && !isAIHeroFontSizeClamp(name, declarationValue) {
				violations = append(violations, file+" uses a literal size outside the tokens layer for "+name+": "+declarationValue)
			}
			if !inPrint && cssColorProperty(name) && cssColorLiteral.MatchString(declarationValue) {
				violations = append(violations, file+" uses a literal color outside the tokens layer for "+name+": "+declarationValue)
			}
		}
	}
}

func isAIHeroFontSizeClamp(name, value string) bool {
	compact := strings.Join(strings.Fields(value), "")
	return name == "font-size" && compact == "clamp(var(--font-size-2xl),6vw,var(--font-size-4xl))"
}

func cssColorProperty(name string) bool {
	if strings.HasPrefix(name, "--") || strings.Contains(name, "color") ||
		strings.HasPrefix(name, "background-") || strings.HasPrefix(name, "border-") ||
		strings.HasPrefix(name, "outline-") || strings.HasPrefix(name, "column-rule") ||
		strings.HasPrefix(name, "text-emphasis") {
		return true
	}
	switch name {
	case "background", "border", "outline", "box-shadow", "text-shadow", "text-decoration", "fill", "stroke", "filter":
		return true
	default:
		return false
	}
}

type cssTokenLocation struct {
	file     string
	line     int
	selector string
}

type cssThemeToken struct {
	value    string
	location cssTokenLocation
}

func TestProjectCSSCustomPropertiesMatchAIReference(t *testing.T) {
	ai, err := os.ReadFile("../../AI.md")
	if err != nil {
		t.Fatalf("read AI.md CSS token reference: %v", err)
	}
	allowed := cssAIReferenceTokens(string(ai))
	files, err := fs.Glob(staticFS, "static/css/*.css")
	if err != nil {
		t.Fatalf("glob embedded stylesheets: %v", err)
	}
	definitions := make(map[string][]cssTokenLocation)
	uses := make(map[string]bool)
	var violations []string
	for _, file := range files {
		if isGeneratedThemeStylesheet(file) {
			continue
		}
		data, err := staticFS.ReadFile(file)
		if err != nil {
			t.Fatalf("read stylesheet %s: %v", file, err)
		}
		fileDefinitions, fileUses, fileViolations := cssCustomPropertyViolations(file, data, allowed)
		for name, locations := range fileDefinitions {
			definitions[name] = append(definitions[name], locations...)
		}
		for name := range fileUses {
			uses[name] = true
		}
		violations = append(violations, fileViolations...)
	}
	for name, locations := range definitions {
		if !isCustomComponentOrProjectToken(name) || uses[name] {
			continue
		}
		for _, location := range locations {
			violations = append(violations, cssTokenDiagnostic(location, "defines unused component/project token "+name))
		}
	}
	for _, violation := range violations {
		t.Error(violation)
	}
}

func TestCSSCustomPropertyViolationsReportNamesAndReferences(t *testing.T) {
	allowed := map[string]bool{"--space-10": true}
	stylesheet := []byte(":root {\n  --made-up-token: 1rem;\n  --component-card-unused-gap: 1rem;\n}\n.card {\n  color: var(--missing-token);\n  padding: var(--space-10);\n}\n")
	definitions, _, violations := cssCustomPropertyViolations("fixture.css", stylesheet, allowed)
	for _, expected := range []string{
		`fixture.css:2: selector ":root" defines unregistered custom property --made-up-token`,
		`fixture.css:6: selector ".card" references undefined custom property --missing-token`,
	} {
		if !containsString(violations, expected) {
			t.Errorf("missing actionable custom-property violation %q in %v", expected, violations)
		}
	}
	if !isCustomComponentOrProjectToken("--component-card-unused-gap") || definitions["--component-card-unused-gap"][0].line != 3 {
		t.Fatal("custom component token definition was not classified with its source location")
	}
	if isCustomComponentOrProjectToken("--space-10") {
		t.Fatal("scale token was classified as an unused component/project token")
	}
}

func cssAIReferenceTokens(ai string) map[string]bool {
	sections := []struct{ start, end string }{
		{"## CSS — Font Family Variables", "## CSS Variable Reference"},
		{"## CSS Variable Reference", "## CSS Architecture (Cascade Layers)"},
		{"### Additional tokens", "### Naming"},
	}
	fence := regexp.MustCompile("(?s)```[^\\n]*\\n(.*?)```")
	property := regexp.MustCompile(`(--[a-z][a-z0-9-]*)\s*:`)
	allowed := make(map[string]bool)
	for _, section := range sections {
		start := strings.Index(ai, section.start)
		if start < 0 {
			continue
		}
		start += len(section.start)
		end := strings.Index(ai[start:], section.end)
		if end < 0 {
			end = len(ai) - start
		}
		for _, block := range fence.FindAllStringSubmatch(ai[start:start+end], -1) {
			for _, match := range property.FindAllStringSubmatch(block[1], -1) {
				allowed[match[1]] = true
			}
		}
	}
	return allowed
}

func isGeneratedThemeStylesheet(file string) bool {
	return strings.HasSuffix(file, "/light.css") || strings.HasSuffix(file, "/dracula.css") ||
		strings.HasSuffix(file, "/email-templates.css") || strings.HasSuffix(file, "/runtime.css") ||
		strings.HasSuffix(file, "/swagger-theme.css") || strings.HasSuffix(file, "/graphql-theme.css")
}

func isCustomComponentOrProjectToken(name string) bool {
	if strings.HasPrefix(name, "--component-") || strings.HasPrefix(name, "--tachyonci-") {
		return true
	}
	for _, prefix := range []string{"--btn-", "--check-", "--cluster-", "--control-", "--grid-", "--stack-", "--tile-", "--toggle-"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func cssTokenDiagnostic(location cssTokenLocation, message string) string {
	return fmt.Sprintf("%s:%d: selector %q %s", location.file, location.line, location.selector, message)
}

func cssCustomPropertyViolations(file string, data []byte, allowed map[string]bool) (map[string][]cssTokenLocation, map[string]bool, []string) {
	componentProperties := map[string]bool{
		"--btn-hold-width": true, "--check-size": true, "--cluster-gap": true,
		"--control-height": true, "--grid-min": true, "--stack-gap": true,
		"--tile-min-height": true, "--toggle-size": true,
	}
	componentProperty := regexp.MustCompile(`^--(?:component-[a-z][a-z0-9-]+|tachyonci-[a-z][a-z0-9-]+|(?:btn|check|cluster|control|grid|stack|tile|toggle)-[a-z][a-z0-9-]*)$`)
	variable := regexp.MustCompile(`var\(\s*(--[a-z][a-z0-9-]*)`)
	parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
	definitions := make(map[string][]cssTokenLocation)
	uses := make(map[string]bool)
	var violations []string
	selector := ""
	for {
		grammar, _, value := parser.Next()
		if grammar == css.ErrorGrammar {
			if err := parser.Err(); err != nil && err != io.EOF {
				return definitions, uses, append(violations, file+": parse CSS while checking custom properties: "+err.Error())
			}
			return definitions, uses, violations
		}
		switch grammar {
		case css.BeginRulesetGrammar:
			var builder strings.Builder
			for _, token := range parser.Values() {
				builder.Write(token.Data)
			}
			selector = strings.TrimSpace(builder.String())
		case css.EndRulesetGrammar:
			selector = ""
		case css.DeclarationGrammar, css.CustomPropertyGrammar:
			name := strings.ToLower(strings.TrimSpace(string(value)))
			declarationValue := strings.TrimSpace(tokensText(parser.Values()))
			line := strings.Count(string(data[:min(parser.Offset(), len(data))]), "\n") + 1
			location := cssTokenLocation{file: file, line: line, selector: selector}
			if strings.HasPrefix(name, "--") {
				definitions[name] = append(definitions[name], location)
				if !allowed[name] && !componentProperties[name] && !componentProperty.MatchString(name) {
					violations = append(violations, cssTokenDiagnostic(location, "defines unregistered custom property "+name))
				}
			}
			for _, match := range variable.FindAllStringSubmatch(declarationValue, -1) {
				token := strings.ToLower(match[1])
				uses[token] = true
				if !allowed[token] && !componentProperties[token] && !componentProperty.MatchString(token) {
					violations = append(violations, cssTokenDiagnostic(location, "references undefined custom property "+token))
				}
			}
		}
	}
}

func TestStaticThemeColorPairsMeetAIMDContrast(t *testing.T) {
	data, err := staticFS.ReadFile("static/css/common.css")
	if err != nil {
		t.Fatalf("read common stylesheet: %v", err)
	}
	palettes := staticCSSThemeTokens("static/css/common.css", data)
	for _, violation := range cssThemeContrastViolations("static/css/common.css", palettes) {
		t.Error(violation)
	}
}

func TestCSSThemeContrastViolationsReportThemeTokenAndRatio(t *testing.T) {
	location := cssTokenLocation{file: "fixture.css", line: 4, selector: ":root"}
	palettes := map[string]map[string]cssThemeToken{
		"dark": {
			"--color-primary": {value: "#777777", location: location}, "--color-on-primary": {value: "#ffffff", location: location},
			"--color-error": {value: "#777777", location: location}, "--color-on-error": {value: "#ffffff", location: location},
			"--color-text": {value: "#000000", location: location}, "--color-muted": {value: "#777777", location: location},
			"--color-border-strong": {value: "#777777", location: location}, "--color-bg": {value: "#ffffff", location: location},
			"--color-bg-card": {value: "#ffffff", location: location},
		},
		"light": {},
	}
	violations := cssThemeContrastViolations("fixture.css", palettes)
	if !containsString(violations, `fixture.css:4: selector ":root" theme dark color pair --color-primary / --color-on-primary has contrast`) {
		t.Fatalf("missing actionable contrast failure: %v", violations)
	}
}

func staticCSSThemeTokens(file string, data []byte) map[string]map[string]cssThemeToken {
	required := map[string]bool{
		"--color-primary": true, "--color-on-primary": true, "--color-error": true,
		"--color-on-error": true, "--color-text": true, "--color-muted": true,
		"--color-border-strong": true, "--color-bg": true, "--color-bg-card": true,
	}
	parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
	palettes := map[string]map[string]cssThemeToken{"dark": {}, "light": {}}
	selector := ""
	theme := ""
	for {
		grammar, _, value := parser.Next()
		if grammar == css.ErrorGrammar {
			return palettes
		}
		switch grammar {
		case css.BeginRulesetGrammar:
			var builder strings.Builder
			for _, token := range parser.Values() {
				builder.Write(token.Data)
			}
			selector = strings.TrimSpace(builder.String())
			theme = ""
			if strings.Contains(selector, "theme-light") {
				theme = "light"
			} else if selector == ":root" || strings.Contains(selector, "theme-dark") {
				theme = "dark"
			}
		case css.EndRulesetGrammar:
			selector, theme = "", ""
		case css.DeclarationGrammar, css.CustomPropertyGrammar:
			name := strings.ToLower(strings.TrimSpace(string(value)))
			if theme == "" || !required[name] {
				continue
			}
			line := strings.Count(string(data[:min(parser.Offset(), len(data))]), "\n") + 1
			palettes[theme][name] = cssThemeToken{
				value:    strings.TrimSpace(tokensText(parser.Values())),
				location: cssTokenLocation{file: file, line: line, selector: selector},
			}
		}
	}
}

func cssThemeContrastViolations(file string, palettes map[string]map[string]cssThemeToken) []string {
	type pair struct {
		foreground, background string
		minimum                float64
	}
	pairs := []pair{
		{"--color-primary", "--color-on-primary", 4.5},
		{"--color-error", "--color-on-error", 4.5},
		{"--color-text", "--color-bg", 4.5},
		{"--color-text", "--color-bg-card", 4.5},
		{"--color-muted", "--color-bg", 4.5},
		{"--color-muted", "--color-bg-card", 4.5},
		{"--color-border-strong", "--color-bg", 3},
		{"--color-border-strong", "--color-bg-card", 3},
	}
	var violations []string
	for _, theme := range []string{"dark", "light"} {
		palette := palettes[theme]
		for _, pair := range pairs {
			foreground, hasForeground := palette[pair.foreground]
			background, hasBackground := palette[pair.background]
			if !hasForeground || !hasBackground {
				violations = append(violations, fmt.Sprintf("%s: missing %s theme color token pair %s / %s", file, theme, pair.foreground, pair.background))
				continue
			}
			line := foreground.location.line
			if line == 0 {
				line = background.location.line
			}
			ratio := contrastRatio(foreground.value, background.value)
			if ratio < pair.minimum {
				violations = append(violations, fmt.Sprintf("%s:%d: selector %q theme %s color pair %s / %s has contrast %.2f:1, want at least %.1f:1", file, line, foreground.location.selector, theme, pair.foreground, pair.background, ratio, pair.minimum))
			}
		}
	}
	for _, token := range []string{"--color-on-primary", "--color-on-error"} {
		dark, hasDark := palettes["dark"][token]
		light, hasLight := palettes["light"][token]
		if hasDark && hasLight && strings.EqualFold(dark.value, light.value) {
			violations = append(violations, cssTokenDiagnostic(light.location, token+" must be defined distinctly for the light theme"))
		}
	}
	return violations
}

func containsString(values []string, expected string) bool {
	for _, value := range values {
		if strings.Contains(value, expected) {
			return true
		}
	}
	return false
}

func TestProjectStylesheetsAvoidForbiddenVisualEffects(t *testing.T) {
	files, err := fs.Glob(staticFS, "static/css/*.css")
	if err != nil {
		t.Fatalf("glob embedded stylesheets: %v", err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "/light.css") || strings.HasSuffix(file, "/dracula.css") || strings.HasSuffix(file, "/email-templates.css") {
			continue
		}
		data, err := staticFS.ReadFile(file)
		if err != nil {
			t.Fatalf("read stylesheet: %v", err)
		}
		for _, violation := range cssVisualEffectViolations(file, data) {
			t.Error(violation)
		}
	}
}

func TestCSSVisualEffectViolationsIdentifySelectorAndLine(t *testing.T) {
	stylesheet := []byte(".card {\n  background: linear-gradient(red, blue);\n}\n.btn:hover {\n  transition: all 0.2s;\n  transform: translateY(-2px);\n}\n")
	violations := cssVisualEffectViolations("fixture.css", stylesheet)
	for _, expected := range []string{
		"fixture.css:2: selector .card uses a forbidden gradient",
		"fixture.css:5: selector .btn:hover uses transition: all",
		"fixture.css:6: selector .btn:hover transforms on hover or focus",
	} {
		found := false
		for _, violation := range violations {
			if violation == expected {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing actionable CSS violation %q in %v", expected, violations)
		}
	}
}

func cssVisualEffectViolations(file string, data []byte) []string {
	parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
	var selector string
	var violations []string
	for {
		grammar, _, value := parser.Next()
		if grammar == css.ErrorGrammar {
			if err := parser.Err(); err != nil && err != io.EOF {
				return append(violations, file+": parse CSS while checking visual effects: "+err.Error())
			}
			return violations
		}
		switch grammar {
		case css.BeginRulesetGrammar:
			var current strings.Builder
			for _, token := range parser.Values() {
				current.Write(token.Data)
			}
			selector = strings.TrimSpace(current.String())
		case css.EndRulesetGrammar:
			selector = ""
		case css.DeclarationGrammar, css.CustomPropertyGrammar:
			name := strings.ToLower(strings.TrimSpace(string(value)))
			declarationValue := strings.ToLower(tokensText(parser.Values()))
			line := strings.Count(string(data[:min(parser.Offset(), len(data))]), "\n") + 1
			location := fmt.Sprintf("%s:%d: selector %s", file, line, selector)
			if strings.Contains(declarationValue, "linear-gradient(") || strings.Contains(declarationValue, "radial-gradient(") || strings.Contains(declarationValue, "conic-gradient(") {
				violations = append(violations, location+" uses a forbidden gradient")
			}
			if name == "transition" && regexp.MustCompile(`(?:^|[,\s])all(?:$|[,\s])`).MatchString(declarationValue) {
				violations = append(violations, location+" uses transition: all")
			}
			if name == "transform" && (strings.Contains(selector, ":hover") || strings.Contains(selector, ":focus")) {
				violations = append(violations, location+" transforms on hover or focus")
			}
		}
	}
}

func TestProjectComponentSelectorsStayWithinTheirOwner(t *testing.T) {
	files, err := fs.Glob(staticFS, "static/css/*.css")
	if err != nil {
		t.Fatalf("glob embedded stylesheets: %v", err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "/light.css") || strings.HasSuffix(file, "/dracula.css") || strings.HasSuffix(file, "/email-templates.css") {
			continue
		}
		data, err := staticFS.ReadFile(file)
		if err != nil {
			t.Fatalf("read stylesheet %s: %v", file, err)
		}
		for _, violation := range componentSelectorOwnershipViolations(file, data) {
			t.Error(violation)
		}
	}
}

func TestComponentSelectorOwnershipAllowsOwnedElements(t *testing.T) {
	stylesheet := []byte(`.info-list dt { margin: 0; }
.data-table td { padding: 0; }
.toggle input:checked + .toggle-track { color: currentColor; }
.site-footer p { margin: 0; }
.form-group--error input { border-color: red; }
.form-group--success input { border-color: green; }
`)
	if violations := componentSelectorOwnershipViolations("fixture.css", stylesheet); len(violations) != 0 {
		t.Fatalf("owned block elements were rejected: %v", violations)
	}
}

func TestComponentSelectorOwnershipRejectsForeignComponentsAndElements(t *testing.T) {
	stylesheet := []byte(`.search-form-row > .input { flex: 1; }
.form-group label { display: block; }
.section-card h2 { margin: 0; }
`)
	violations := componentSelectorOwnershipViolations("fixture.css", stylesheet)
	for _, expected := range []string{
		`fixture.css:1: selector ".search-form-row>.input" styles foreign component ".input" under ".search-form-row"`,
		`fixture.css:2: selector ".form-group label" styles unowned element "label" under ".form-group"`,
		`fixture.css:3: selector ".section-card h2" styles unowned element "h2" under ".section-card"`,
	} {
		found := false
		for _, violation := range violations {
			if violation == expected {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing actionable CSS violation %q in %v", expected, violations)
		}
	}
}

func componentSelectorOwnershipViolations(file string, data []byte) []string {
	componentBlocks := map[string]bool{
		"code-block": true, "data-table": true, "filter-bar": true, "filter-bar-field": true,
		"filter-bar-toggle": true, "form-group": true, "info-list": true, "input-group": true,
		"panel": true, "search-form": true, "search-form-row": true, "section-card": true,
		"site-footer": true, "tag": true, "toggle": true,
	}
	componentSubjects := map[string]bool{
		"badge": true, "btn": true, "data-table": true, "filter-bar": true, "form-group": true,
		"info-list": true, "input": true, "input-group": true, "panel": true, "search-form": true,
		"search-form-row": true, "section-card": true, "table-wrapper": true, "toggle": true,
	}
	allowedElements := map[string]map[string]bool{
		"code-block":          {"code": true, "pre": true},
		"data-table":          {"th": true, "td": true},
		"filter-bar-toggle":   {"summary": true},
		"info-list":           {"dt": true, "dd": true},
		"form-group--error":   {"input": true, "select": true, "textarea": true},
		"form-group--success": {"input": true},
		"site-footer":         {"p": true},
		"tag":                 {"a": true, "form": true},
		"toggle":              {"input": true, "label": true},
	}
	classSelector := regexp.MustCompile(`\.([A-Za-z_-][A-Za-z0-9_-]*)`)
	typeSelector := regexp.MustCompile(`(?:^|[\s>+~])([A-Za-z][A-Za-z0-9-]*)`)
	compoundSeparator := regexp.MustCompile(`\s+|[>+~]`)
	parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
	var violations []string
	for {
		grammar, _, _ := parser.Next()
		if grammar == css.ErrorGrammar {
			if err := parser.Err(); err != nil && err != io.EOF {
				return append(violations, file+": parse CSS while checking selector ownership: "+err.Error())
			}
			return violations
		}
		if grammar != css.BeginRulesetGrammar {
			continue
		}
		var selectorBuilder strings.Builder
		for _, token := range parser.Values() {
			selectorBuilder.Write(token.Data)
		}
		selector := strings.TrimSpace(selectorBuilder.String())
		line := strings.Count(string(data[:min(parser.Offset(), len(data))]), "\n") + 1
		location := func() string { return fmt.Sprintf("%s:%d: selector %q", file, line, selector) }
		for _, branch := range strings.Split(selector, ",") {
			compounds := compoundSeparator.Split(strings.TrimSpace(branch), -1)
			var parentBlocks []string
			for index, compound := range compounds {
				if compound == "" {
					continue
				}
				classes := classSelector.FindAllStringSubmatch(compound, -1)
				if index == len(compounds)-1 {
					for _, class := range classes {
						name := class[1]
						if !componentSubjects[name] {
							continue
						}
						for _, owner := range parentBlocks {
							if owner != name {
								violations = append(violations, fmt.Sprintf("%s styles foreign component %q under %q", location(), "."+name, "."+owner))
								break
							}
						}
					}
					types := typeSelector.FindAllStringSubmatch(compound, -1)
					for _, match := range types {
						element := strings.ToLower(match[1])
						for _, owner := range parentBlocks {
							if !allowedElements[owner][element] {
								violations = append(violations, fmt.Sprintf("%s styles unowned element %q under %q", location(), element, "."+owner))
								break
							}
						}
					}
					continue
				}
				for _, class := range classes {
					name := class[1]
					if componentBlocks[name] || strings.HasPrefix(name, "form-group--") {
						parentBlocks = append(parentBlocks, name)
					}
				}
			}
		}
	}
}

func TestStylesheetArchitectureMarkers(t *testing.T) {
	files, err := fs.Glob(staticFS, "static/css/*.css")
	if err != nil {
		t.Fatalf("glob embedded stylesheets: %v", err)
	}
	idSelector := regexp.MustCompile(`(?m)(?:^|[,{])\s*#[A-Za-z_]`)
	for _, file := range files {
		if strings.HasSuffix(file, "/light.css") || strings.HasSuffix(file, "/dracula.css") || strings.HasSuffix(file, "/email-templates.css") {
			continue
		}
		data, err := staticFS.ReadFile(file)
		if err != nil {
			t.Fatalf("read stylesheet: %v", err)
		}
		stylesheet := string(data)
		trimmed := strings.TrimSpace(stylesheet)
		if !strings.HasPrefix(trimmed, "@layer ") {
			t.Errorf("%s does not begin with its cascade-layer declaration", file)
		}
		if idSelector.MatchString(stylesheet) {
			t.Errorf("%s contains an ID selector", file)
		}
		for _, violation := range importantRuleViolations(file, data) {
			t.Error(violation)
		}
	}
}

func importantRuleViolations(file string, data []byte) []string {
	parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
	var atRules []string
	var violations []string
	for {
		grammar, _, value := parser.Next()
		if grammar == css.ErrorGrammar {
			if err := parser.Err(); err != nil && err != io.EOF {
				return append(violations, file+": parse CSS while checking !important: "+err.Error())
			}
			return violations
		}
		switch grammar {
		case css.BeginAtRuleGrammar:
			header := strings.Builder{}
			header.Write(value)
			for _, token := range parser.Values() {
				header.Write(token.Data)
			}
			atRules = append(atRules, strings.ToLower(strings.TrimSpace(header.String())))
		case css.EndAtRuleGrammar:
			if len(atRules) > 0 {
				atRules = atRules[:len(atRules)-1]
			}
		case css.DeclarationGrammar, css.CustomPropertyGrammar:
			if !strings.Contains(strings.ToLower(tokensText(parser.Values())), "!important") {
				continue
			}
			allowed := false
			for _, atRule := range atRules {
				compact := strings.Join(strings.Fields(atRule), "")
				if compact == "@mediaprint" || compact == "@media(prefers-reduced-motion:reduce)" {
					allowed = true
					break
				}
			}
			if !allowed {
				violations = append(violations, file+" uses !important outside the print and reduced-motion media blocks")
			}
		}
	}
}

func TestPrintStylesheetContract(t *testing.T) {
	data, err := staticFS.ReadFile("static/css/common.css")
	if err != nil {
		t.Fatalf("read common stylesheet: %v", err)
	}
	stylesheet := string(data)
	for _, required := range []string{
		"@media print",
		".no-print",
		".toast-container",
		".banner-dock",
		"button:not(.print-include)",
		"button.print-include",
		"background: white !important",
		"color: black !important",
		"content: \" (\" attr(href) \")\"",
	} {
		if !strings.Contains(stylesheet, required) {
			t.Errorf("common stylesheet is missing print contract %q", required)
		}
	}
}

func TestNavigationUsesTheServerRenderedCheckboxWithoutOverflowState(t *testing.T) {
	script, err := staticFS.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatalf("read application script: %v", err)
	}
	components, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatalf("read component stylesheet: %v", err)
	}
	public, err := staticFS.ReadFile("static/css/public.css")
	if err != nil {
		t.Fatalf("read public stylesheet: %v", err)
	}
	if strings.Contains(string(script), "data-nav-collapsed") {
		t.Fatal("navigation layout uses a JavaScript-only overflow state")
	}
	if strings.Contains(string(components), "data-nav-collapsed") || strings.Contains(string(public), "data-nav-collapsed") {
		t.Fatal("navigation styles depend on a non-spec checkbox attribute")
	}
	for _, selector := range []string{
		".nav-checkbox:checked ~ .nav-panel",
		".nav-checkbox:checked ~ .nav-overlay",
	} {
		if !strings.Contains(string(public), selector) {
			t.Errorf("public stylesheet is missing no-JavaScript navigation selector %q", selector)
		}
	}
	if !strings.Contains(string(public), ".site-header .nav-links {\n      display: flex;") {
		t.Fatal("desktop navigation does not remain inline")
	}
}

func TestComponentSelectorsStayWithinSpecificityAndOwnedDescendantRules(t *testing.T) {
	data, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatalf("read component stylesheet: %v", err)
	}
	parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
	classSelector := regexp.MustCompile(`\.[A-Za-z_-][A-Za-z0-9_-]*`)
	attributeSelector := regexp.MustCompile(`\[[^]]+\]`)
	pseudoClass := regexp.MustCompile(`:[A-Za-z_-][A-Za-z0-9_-]*`)
	pseudoElement := regexp.MustCompile(`::[A-Za-z_-][A-Za-z0-9_-]*`)
	typeSelector := regexp.MustCompile(`(?:^|[\s>+~])([A-Za-z][A-Za-z0-9-]*)`)
	allowedElements := map[string]map[string]bool{
		"code-block":          {"code": true, "pre": true},
		"data-table":          {"th": true, "td": true},
		"info-list":           {"dt": true, "dd": true},
		"filter-bar-toggle":   {"summary": true},
		"form-group--error":   {"input": true, "select": true, "textarea": true},
		"form-group--success": {"input": true},
		"tag":                 {"a": true, "form": true},
		"toggle":              {"input": true, "label": true},
	}
	for {
		grammar, _, _ := parser.Next()
		if grammar == css.ErrorGrammar {
			if err := parser.Err(); err != nil && err != io.EOF {
				t.Fatalf("parse component stylesheet: %v", err)
			}
			break
		}
		if grammar != css.BeginRulesetGrammar {
			continue
		}
		var selector strings.Builder
		for _, token := range parser.Values() {
			selector.Write(token.Data)
		}
		for _, part := range strings.Split(selector.String(), ",") {
			part = strings.TrimSpace(part)
			if part == "from" || part == "to" {
				continue
			}
			if part == "body[data-modal-open]" {
				continue
			}
			withoutWhere := regexp.MustCompile(`:where\([^)]*\)`).ReplaceAllString(part, "")
			ids := strings.Count(withoutWhere, "#")
			classes := len(classSelector.FindAllString(withoutWhere, -1)) + len(attributeSelector.FindAllString(withoutWhere, -1))
			pseudoElements := len(pseudoElement.FindAllString(withoutWhere, -1))
			classOnly := pseudoElement.ReplaceAllString(withoutWhere, "")
			classes += len(pseudoClass.FindAllString(classOnly, -1))
			types := typeSelector.FindAllStringSubmatch(withoutWhere, -1)
			if ids > 0 {
				t.Errorf("component selector %q contains an ID", part)
			}
			if ids > 0 || classes > 4 || pseudoElements+len(types) > 1 {
				t.Errorf("component selector %q exceeds specificity (0,4,1)", part)
			}
			for _, match := range types {
				element := strings.ToLower(match[1])
				root := ""
				if classes := classSelector.FindAllString(withoutWhere, -1); len(classes) > 0 {
					root = strings.TrimPrefix(classes[0], ".")
				}
				if len(types) != 1 || !allowedElements[root][element] {
					t.Errorf("component selector %q targets generic element %q outside its owning block", part, element)
				}
			}
		}
	}
}

func TestRenderedTemplateClassesHaveStylesOrDocumentedDynamicVariants(t *testing.T) {
	if _, err := NewTemplateRenderer(false); err != nil {
		t.Fatalf("parse embedded HTML templates: %v", err)
	}
	classSelector := regexp.MustCompile(`\.([A-Za-z_-][A-Za-z0-9_-]*)`)
	classAttribute := regexp.MustCompile(`(?is)\bclass\s*=\s*"([^"]*)"`)
	templateAction := regexp.MustCompile(`\{\{.*?\}\}`)
	styled := make(map[string]bool)
	cssFiles, err := fs.Glob(staticFS, "static/css/*.css")
	if err != nil {
		t.Fatalf("glob embedded stylesheets: %v", err)
	}
	for _, file := range cssFiles {
		if strings.HasSuffix(file, "/light.css") || strings.HasSuffix(file, "/dracula.css") || strings.HasSuffix(file, "/email-templates.css") {
			continue
		}
		data, err := staticFS.ReadFile(file)
		if err != nil {
			t.Fatalf("read stylesheet: %v", err)
		}
		parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
		for {
			grammar, _, _ := parser.Next()
			if grammar == css.ErrorGrammar {
				if err := parser.Err(); err != nil && err != io.EOF {
					t.Fatalf("parse stylesheet %s: %v", file, err)
				}
				break
			}
			if grammar != css.BeginRulesetGrammar {
				continue
			}
			var selector strings.Builder
			for _, token := range parser.Values() {
				selector.Write(token.Data)
			}
			for _, match := range classSelector.FindAllStringSubmatch(selector.String(), -1) {
				styled[match[1]] = true
			}
		}
	}
	classFiles := make(map[string]string)
	dynamicPrefixes := make(map[string]bool)
	err = fs.WalkDir(templatesFS, "template", func(file string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(file, ".tmpl") {
			return nil
		}
		data, err := templatesFS.ReadFile(file)
		if err != nil {
			return err
		}
		pageClassActionAvailable := file == "template/layout/public.tmpl" && strings.Contains(string(data), "<body{{with .PageClass}} class=\"{{.}}\"{{end}}>")
		classMarkup := templateAction.ReplaceAllStringFunc(string(data), func(action string) string {
			if strings.HasPrefix(action, "{{.") {
				return action
			}
			return " "
		})
		for _, match := range classAttribute.FindAllStringSubmatch(classMarkup, -1) {
			value := templateAction.ReplaceAllStringFunc(match[1], func(action string) string {
				if strings.HasPrefix(action, "{{.") {
					return action
				}
				return " "
			})
			for _, token := range strings.Fields(value) {
				if action := strings.Index(token, "{{."); action >= 0 {
					prefix := token[:action]
					if prefix == "" && value == `{{.}}` && pageClassActionAvailable {
						pageClassActionAvailable = false
						continue
					}
					if prefix == "" {
						t.Errorf("template %s uses an unsupported empty dynamic class value %q", file, value)
						continue
					}
					dynamicPrefixes[strings.TrimSuffix(prefix, "-")+"-"] = true
				}
			}
			value = templateAction.ReplaceAllString(value, " ")
			for _, class := range strings.Fields(value) {
				classFiles[class] = file
			}
		}
		if pageClassActionAvailable {
			t.Errorf("template %s does not expose its PageClass body hook as a class attribute", file)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk embedded templates: %v", err)
	}
	for class, file := range classFiles {
		if strings.HasPrefix(class, "page-") {
			continue
		}
		if strings.HasSuffix(class, "-") && dynamicPrefixes[class] {
			continue
		}
		if !styled[class] {
			t.Errorf("template %s uses class %q without a project stylesheet rule", file, class)
		}
	}
	dynamicVariants := map[string][]string{
		"theme-":       {"theme-dark", "theme-light", "theme-auto"},
		"site-banner-": {"site-banner-info", "site-banner-success", "site-banner-warning", "site-banner-error"},
	}
	for prefix := range dynamicPrefixes {
		variants, ok := dynamicVariants[prefix]
		if !ok {
			t.Errorf("template uses undocumented dynamic class prefix %q", prefix)
			continue
		}
		for _, variant := range variants {
			if !styled[variant] {
				t.Errorf("dynamic class %q has no project stylesheet rule", variant)
			}
		}
	}
}

func TestStylesheetsDoNotSelectBarePageChromeElements(t *testing.T) {
	files, err := fs.Glob(staticFS, "static/css/*.css")
	if err != nil {
		t.Fatalf("glob embedded stylesheets: %v", err)
	}
	chrome := regexp.MustCompile(`(?:^|[\s>+~,])(?:header|footer|nav|main)(?:$|[\s.#:[>+~])`)
	for _, file := range files {
		data, err := staticFS.ReadFile(file)
		if err != nil {
			t.Fatalf("read stylesheet: %v", err)
		}
		parser := css.NewParser(parse.NewInput(strings.NewReader(string(data))), false)
		for {
			grammar, _, _ := parser.Next()
			if grammar == css.ErrorGrammar {
				if err := parser.Err(); err != nil && err != io.EOF {
					t.Fatalf("parse stylesheet %s: %v", file, err)
				}
				break
			}
			if grammar != css.BeginRulesetGrammar {
				continue
			}
			var selector strings.Builder
			for _, token := range parser.Values() {
				selector.Write(token.Data)
			}
			for _, part := range strings.Split(selector.String(), ",") {
				if chrome.MatchString(strings.TrimSpace(part)) {
					t.Errorf("%s selects page chrome by bare element name: %q", file, strings.TrimSpace(part))
				}
			}
		}
	}
}
