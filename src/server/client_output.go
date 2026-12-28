package server

import (
	"bytes"
	"net/http"
	"strings"

	"golang.org/x/net/html"
)

func isOurCLIClient(r *http.Request) bool {
	return strings.HasPrefix(strings.ToLower(r.UserAgent()), "tachyonci-cli/")
}

func isTextBrowser(r *http.Request) bool {
	ua := strings.ToLower(r.UserAgent())
	for _, browser := range []string{"lynx/", "w3m/", "links ", "links/", "elinks/", "browsh/", "carbonyl/", "netsurf"} {
		if strings.Contains(ua, browser) {
			return true
		}
	}
	return false
}

func isHTTPTool(r *http.Request) bool {
	ua := strings.ToLower(r.UserAgent())
	if ua == "" {
		return true
	}
	for _, tool := range []string{"curl/", "wget/", "httpie/", "xh/", "hurl/", "libcurl/", "python-requests/", "python-urllib/", "python-httpx/", "aiohttp/", "urllib3/", "go-http-client/", "go-resty/", "fasthttp", "reqwest/", "ureq/", "hyper/", "axios/", "node-fetch/", "undici", "superagent/", "deno/", "bun/", "okhttp/", "apache-httpclient/", "java/", "guzzlehttp/", "libwww-perl/", "lwp-trivial/", "faraday", "dart/", "windowspowershell/", "postmanruntime/", "insomnia/", "bruno-runtime/", "k6/"} {
		if strings.Contains(ua, tool) {
			return true
		}
	}
	return false
}

type bufferedResponse struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (w *bufferedResponse) Header() http.Header { return w.header }
func (w *bufferedResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *bufferedResponse) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(p)
}

func frontendOutputMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/static/") || isOurCLIClient(r) {
			next.ServeHTTP(w, r)
			return
		}
		accept := strings.ToLower(r.Header.Get("Accept"))
		hasExplicitFormat := strings.Contains(accept, "text/html") || strings.Contains(accept, "application/json") || strings.Contains(accept, "text/plain")
		wantsText := strings.Contains(accept, "text/plain") || (!hasExplicitFormat && isHTTPTool(r))
		noJavaScript := isTextBrowser(r)
		if !wantsText && !noJavaScript {
			next.ServeHTTP(w, r)
			return
		}
		buffer := &bufferedResponse{header: make(http.Header)}
		next.ServeHTTP(buffer, r)
		for key, values := range buffer.header {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		body := buffer.body.Bytes()
		if strings.HasPrefix(strings.ToLower(buffer.header.Get("Content-Type")), "text/html") && buffer.status != http.StatusNoContent && buffer.status != http.StatusNotModified {
			if wantsText {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Del("Content-Length")
				body = []byte(HTML2TextConverter(buffer.body.String(), 80))
			} else if noJavaScript {
				w.Header().Del("Content-Length")
				body = removeScriptElements(buffer.body.Bytes())
			}
		}
		if buffer.status != 0 {
			w.WriteHeader(buffer.status)
		}
		_, _ = w.Write(body)
	})
}

func removeScriptElements(source []byte) []byte {
	document, err := html.Parse(bytes.NewReader(source))
	if err != nil {
		return source
	}
	var strip func(*html.Node)
	strip = func(parent *html.Node) {
		for child := parent.FirstChild; child != nil; {
			next := child.NextSibling
			if child.Type == html.ElementNode && child.Data == "script" {
				parent.RemoveChild(child)
			} else {
				strip(child)
			}
			child = next
		}
	}
	strip(document)
	var output bytes.Buffer
	if err := html.Render(&output, document); err != nil {
		return source
	}
	return output.Bytes()
}
