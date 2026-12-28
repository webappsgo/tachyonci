package server

import (
	"strings"
	"testing"
)

func TestRenderMarkdownHTMLDisablesRawHTMLAndSanitizes(t *testing.T) {
	got, err := renderMarkdownHTML("A *formatted* description.\n\n<script>alert(1)</script>")
	if err != nil {
		t.Fatalf("render Markdown: %v", err)
	}
	if !strings.Contains(string(got), "<em>formatted</em>") {
		t.Fatalf("Markdown formatting was not rendered: %q", got)
	}
	if strings.Contains(string(got), "<script") {
		t.Fatalf("unsafe raw HTML reached the rendered output: %q", got)
	}
}

func TestRenderSecurityPolicyMarkdownKeepsHeadingsInsidePageCard(t *testing.T) {
	got, err := renderSecurityPolicyMarkdownHTML("# Coordinated Disclosure Policy\n\n## Scope\n\n### Testing")
	if err != nil {
		t.Fatalf("render security policy Markdown: %v", err)
	}
	content := string(got)
	for _, expected := range []string{"<h3>Coordinated Disclosure Policy</h3>", "<h3>Scope</h3>", "<h4>Testing</h4>"} {
		if !strings.Contains(content, expected) {
			t.Errorf("rendered policy is missing normalized heading %q: %s", expected, content)
		}
	}
	if strings.Contains(content, "<h1>") || strings.Contains(content, "<h2>") {
		t.Fatalf("policy headings escaped the page-card hierarchy: %s", content)
	}
}
