package server

import (
	"bytes"
	htmltemplate "html/template"
	"strings"

	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
)

func renderMarkdownHTML(markdown string) (htmltemplate.HTML, error) {
	var rendered bytes.Buffer
	if err := goldmark.New().Convert([]byte(markdown), &rendered); err != nil {
		return "", err
	}
	return htmltemplate.HTML(bluemonday.UGCPolicy().Sanitize(rendered.String())), nil
}

func renderSecurityPolicyMarkdownHTML(markdown string) (htmltemplate.HTML, error) {
	var rendered bytes.Buffer
	if err := goldmark.New().Convert([]byte(markdown), &rendered); err != nil {
		return "", err
	}
	content := strings.NewReplacer(
		"<h5>", "<h6>", "</h5>", "</h6>",
		"<h4>", "<h5>", "</h4>", "</h5>",
		"<h3>", "<h4>", "</h3>", "</h4>",
		"<h2>", "<h3>", "</h2>", "</h3>",
		"<h1>", "<h3>", "</h1>", "</h3>",
	).Replace(rendered.String())
	policy := bluemonday.NewPolicy()
	policy.AllowElements("p", "br", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "strong", "em", "b", "i", "code", "pre", "blockquote", "hr")
	return htmltemplate.HTML(policy.Sanitize(content)), nil
}
