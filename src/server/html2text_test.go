package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTML2TextConverterFormatsContentAndSkipsInteractiveMarkup(t *testing.T) {
	html := `<main><h1>TachyonCI</h1><h2>Builds</h2><p>Build <strong>status</strong> is ready.</p><ul><li>First item</li><li>Second item</li></ul><a href="/builds">All builds</a><form><button>Submit</button></form><script>secret()</script><style>.hidden{}</style></main>`
	got := HTML2TextConverter(html, 40)
	for _, want := range []string{"TACHYONCI", "─── Builds ───", "Build status is ready.", "• First item", "All builds [/builds]"} {
		if !strings.Contains(got, want) {
			t.Errorf("HTML2TextConverter() missing %q in %q", want, got)
		}
	}
	for _, forbidden := range []string{"Submit", "secret()", ".hidden"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("HTML2TextConverter() included excluded content %q in %q", forbidden, got)
		}
	}
}

func TestHTML2TextConverterWrapsAndHandlesNarrowWidth(t *testing.T) {
	got := HTML2TextConverter(`<p>one two three four five six seven eight nine ten eleven twelve</p>`, 24)
	if strings.Count(got, "\n") < 3 || !strings.HasSuffix(got, "\n") {
		t.Fatalf("HTML2TextConverter() did not wrap text and terminate output: %q", got)
	}
	if got := HTML2TextConverter(`<p>safe &amp; readable</p>`, 0); !strings.Contains(got, "safe & readable") {
		t.Fatalf("HTML2TextConverter() did not handle fallback width or entities: %q", got)
	}
}

func TestFrontendOutputMiddlewareConvertsOnlyFrontendHTMLForTextClients(t *testing.T) {
	handler := frontendOutputMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<h1>Home</h1><p>Readable page</p><form method="post"><button>Save</button></form><script>enhance()</script>`))
	}))

	textRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	textRequest.Header.Set("User-Agent", "curl/8.0")
	textResponse := httptest.NewRecorder()
	handler.ServeHTTP(textResponse, textRequest)
	if got := textResponse.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" || !strings.Contains(textResponse.Body.String(), "HOME") {
		t.Fatalf("text frontend response = %q %q", got, textResponse.Body.String())
	}

	htmlRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	htmlRequest.Header.Set("User-Agent", "Go-http-client/1.1")
	htmlRequest.Header.Set("Accept", "text/html")
	htmlResponse := httptest.NewRecorder()
	handler.ServeHTTP(htmlResponse, htmlRequest)
	if got := htmlResponse.Header().Get("Content-Type"); got != "text/html; charset=utf-8" || !strings.Contains(htmlResponse.Body.String(), "<h1>Home</h1>") {
		t.Fatalf("explicit HTML response was changed by client detection: %q %q", got, htmlResponse.Body.String())
	}

	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/example", nil)
	apiRequest.Header.Set("User-Agent", "curl/8.0")
	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, apiRequest)
	if got := apiResponse.Header().Get("Content-Type"); got != "application/json" || apiResponse.Body.String() != `{"ok":true}` {
		t.Fatalf("text API response was modified: %q %q", got, apiResponse.Body.String())
	}

	textBrowserRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	textBrowserRequest.Header.Set("User-Agent", "Lynx/2.9")
	textBrowserResponse := httptest.NewRecorder()
	handler.ServeHTTP(textBrowserResponse, textBrowserRequest)
	if !strings.Contains(textBrowserResponse.Body.String(), `<form method="post">`) || strings.Contains(textBrowserResponse.Body.String(), "enhance()") {
		t.Fatalf("text browser response is not a no-JavaScript page: %s", textBrowserResponse.Body.String())
	}
}
