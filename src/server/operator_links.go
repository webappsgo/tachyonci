package server

import (
	"bytes"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

func renderOperatorContentForRequest(r *http.Request, content template.HTML) template.HTML {
	info, ok := overlayRequest(r)
	if !ok || info.kind != overlayRequestTor && info.kind != overlayRequestI2P {
		return content
	}
	fragment, err := html.ParseFragment(strings.NewReader(string(content)), &html.Node{Type: html.ElementNode, DataAtom: atom.Div, Data: "div"})
	if err != nil {
		return content
	}
	for _, node := range fragment {
		removeClearnetLinks(node)
	}
	var rendered bytes.Buffer
	for _, node := range fragment {
		if err := html.Render(&rendered, node); err != nil {
			return content
		}
	}
	return template.HTML(rendered.String())
}

func removeClearnetLinks(node *html.Node) {
	for child := node.FirstChild; child != nil; {
		next := child.NextSibling
		if child.Type == html.ElementNode && child.Data == "a" && hasClearnetHref(child) {
			if parent := child.Parent; parent != nil {
				parent.InsertBefore(&html.Node{Type: html.TextNode, Data: nodeText(child)}, child)
				parent.RemoveChild(child)
			}
		} else {
			removeClearnetLinks(child)
		}
		child = next
	}
}

func hasClearnetHref(node *html.Node) bool {
	for _, attribute := range node.Attr {
		if attribute.Key != "href" {
			continue
		}
		parsed, err := url.Parse(strings.TrimSpace(attribute.Val))
		if err != nil || parsed.Host == "" {
			return false
		}
		host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
		return !strings.HasSuffix(host, ".onion") && !strings.HasSuffix(host, ".i2p")
	}
	return false
}

func nodeText(node *html.Node) string {
	if node.Type == html.TextNode {
		return node.Data
	}
	var text strings.Builder
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		text.WriteString(nodeText(child))
	}
	return text.String()
}
