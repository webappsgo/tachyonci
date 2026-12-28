package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

func TestAdminFail2banAPIOnlyGeneratesText(t *testing.T) {
	t.Setenv("LOG_DIR", t.TempDir())
	srv := &Server{config: &config.Config{Server: config.ServerSettings{AdminPath: "administration", Logs: config.LoggingConfig{Security: config.LogKindConfig{Format: "fail2ban"}}}}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/security/fail2ban", nil)
	response := httptest.NewRecorder()
	srv.handleAdminLogsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("Fail2ban generation status = %d, body=%s", response.Code, response.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			Filter struct {
				File      string `json:"file"`
				InstallTo string `json:"install_to"`
				Content   string `json:"content"`
			} `json:"filter"`
			Jail struct {
				File    string `json:"file"`
				Content string `json:"content"`
			} `json:"jail"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode Fail2ban response: %v", err)
	}
	if !body.OK || body.Data.Filter.File != "tachyonci.conf" || body.Data.Filter.InstallTo != "/etc/fail2ban/filter.d/" || !strings.Contains(body.Data.Filter.Content, "<HOST>") || body.Data.Jail.File != "tachyonci.local" || !strings.Contains(body.Data.Jail.Content, "security.log") {
		t.Fatalf("unexpected Fail2ban response: %+v", body)
	}
	if _, err := os.Stat(filepath.Join(paths.LogDir(), "security.log")); !os.IsNotExist(err) {
		t.Fatalf("generation touched security.log: stat error = %v", err)
	}

	download := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/security/fail2ban?part=filter", nil)
	srv.handleAdminLogsAPI(download, request)
	if download.Code != http.StatusOK || download.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(download.Header().Get("Content-Disposition"), "tachyonci.conf") || !strings.Contains(download.Body.String(), "[Definition]") {
		t.Fatalf("Fail2ban filter download = %d headers=%v body=%q", download.Code, download.Header(), download.Body.String())
	}

	srv.config.Server.Logs.Security.Format = "json"
	conflict := httptest.NewRecorder()
	srv.handleAdminLogsAPI(conflict, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/security/fail2ban", nil))
	if conflict.Code != http.StatusConflict {
		t.Fatalf("Fail2ban generation for non-Fail2ban format = %d, want 409", conflict.Code)
	}
}

func TestAdminLogFormatTestRendersWithoutWriting(t *testing.T) {
	t.Setenv("LOG_DIR", t.TempDir())
	srv := &Server{config: &config.Config{Server: config.ServerSettings{AdminPath: "administration"}}}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/logs/test-format", strings.NewReader(`{"kind":"security","type":"cef"}`))
	response := httptest.NewRecorder()
	srv.handleAdminLogsAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "CEF:0|tachyonci") || !strings.Contains(response.Body.String(), "192.0.2.1") {
		t.Fatalf("format preview = %d body=%s", response.Code, response.Body.String())
	}
	if _, err := os.Stat(filepath.Join(paths.LogDir(), "security.log")); !os.IsNotExist(err) {
		t.Fatalf("format preview wrote security.log: stat error = %v", err)
	}
	invalid := httptest.NewRecorder()
	srv.handleAdminLogsAPI(invalid, httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/logs/test-format", strings.NewReader(`{"kind":"audit","type":"custom","custom":"{remote_ip}"}`)))
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid kind/format pair = %d, want 422", invalid.Code)
	}
}

func TestAdminLogFormatTestCoversEverySupportedFormat(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{AdminPath: "administration"}}}
	tests := []logFormatTestRequest{
		{Kind: "access", Type: "apache"}, {Kind: "access", Type: "nginx"},
		{Kind: "access", Type: "json"}, {Kind: "access", Type: "custom", Custom: "{method} {path} {status}"},
		{Kind: "server", Type: "text"}, {Kind: "server", Type: "json"},
		{Kind: "error", Type: "text"}, {Kind: "error", Type: "json"},
		{Kind: "audit", Type: "json"},
		{Kind: "security", Type: "fail2ban"}, {Kind: "security", Type: "syslog"},
		{Kind: "security", Type: "cef"}, {Kind: "security", Type: "json"}, {Kind: "security", Type: "text"},
		{Kind: "debug", Type: "text"}, {Kind: "debug", Type: "json"},
	}
	for _, test := range tests {
		body, err := json.Marshal(test)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/logs/test-format", strings.NewReader(string(body)))
		response := httptest.NewRecorder()
		srv.handleAdminLogsAPI(response, request)
		var result struct {
			OK   bool `json:"ok"`
			Data struct {
				Kind string `json:"kind"`
				Type string `json:"type"`
				Line string `json:"line"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatalf("decode %s/%s preview: %v; body=%s", test.Kind, test.Type, err, response.Body.String())
		}
		if response.Code != http.StatusOK || !result.OK || result.Data.Kind != test.Kind || result.Data.Type != test.Type || result.Data.Line == "" {
			t.Errorf("%s/%s preview = %d %+v body=%s", test.Kind, test.Type, response.Code, result.Data, response.Body.String())
		}
	}
	for _, body := range []string{
		`{"kind":"access","type":"custom","custom":"{unsupported}"}`,
		`{"kind":"access","type":"custom","custom":"{method}"} {"trailing":true}`,
		`{"kind":"access","type":"json","unknown":true}`,
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/logs/test-format", strings.NewReader(body))
		response := httptest.NewRecorder()
		srv.handleAdminLogsAPI(response, request)
		if response.Code != http.StatusBadRequest && response.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid preview request %s = %d %s", body, response.Code, response.Body.String())
		}
	}
}

func TestAdminLogDownloadRequiresGETAndStreamsOnlyKnownLogs(t *testing.T) {
	logDir := t.TempDir()
	t.Setenv("LOG_DIR", logDir)
	if err := os.WriteFile(filepath.Join(logDir, "access.log"), []byte("GET /healthz 200\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &Server{config: &config.Config{Server: config.ServerSettings{AdminPath: "administration"}}}
	request := func(method, path string) *http.Request {
		req := httptest.NewRequest(method, path, nil)
		return req.WithContext(admin.WithContext(req.Context(), &admin.Account{ID: 1, Username: "operator"}))
	}
	postResponse := httptest.NewRecorder()
	srv.handleAdminLogSubroutes(postResponse, request(http.MethodPost, "/server/administration/logs/access/download"))
	if postResponse.Code != http.StatusMethodNotAllowed || postResponse.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("POST log download = %d, Allow=%q", postResponse.Code, postResponse.Header().Get("Allow"))
	}

	unknownResponse := httptest.NewRecorder()
	srv.handleAdminLogSubroutes(unknownResponse, request(http.MethodGet, "/server/administration/logs/audit/download"))
	if unknownResponse.Code != http.StatusNotFound {
		t.Fatalf("audit file download = %d, body=%s", unknownResponse.Code, unknownResponse.Body.String())
	}

	response := httptest.NewRecorder()
	srv.handleAdminLogSubroutes(response, request(http.MethodGet, "/server/administration/logs/access/download"))
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(response.Header().Get("Content-Disposition"), "access.log") || response.Body.String() != "GET /healthz 200\n" {
		t.Fatalf("access log download = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}

	missingResponse := httptest.NewRecorder()
	srv.handleAdminLogSubroutes(missingResponse, request(http.MethodGet, "/server/administration/logs/error/download"))
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("missing log download = %d, body=%s", missingResponse.Code, missingResponse.Body.String())
	}
}

func TestAdminLogPaginationIsBoundedAndPreservesFilters(t *testing.T) {
	data := adminLogPageData{
		LogType: "security", Limit: 100, Page: 26, TotalPages: 50,
		Search: "invalid token", Since: "2026-12-18T10:00:00Z", Until: "2026-12-19T10:00:00Z", Refresh: true,
	}
	links := adminLogPageLinks("ops", data)
	pageCount := 0
	currentCount := 0
	for _, link := range links {
		if link.Gap {
			if link.URL != "" || link.Page != 0 || link.Current {
				t.Fatalf("gap item has page data: %+v", link)
			}
			continue
		}
		pageCount++
		currentCount += boolInt(link.Current)
		parsed, err := url.Parse(link.URL)
		if err != nil {
			t.Fatalf("parse page link %q: %v", link.URL, err)
		}
		query := parsed.Query()
		if parsed.Path != "/server/ops/logs" || query.Get("page") != strconv.Itoa(link.Page) {
			t.Fatalf("page link path or page parameter is invalid: %q", link.URL)
		}
		if query.Get("type") != data.LogType || query.Get("q") != data.Search || query.Get("since") != data.Since || query.Get("until") != data.Until || query.Get("refresh") != "1" {
			t.Fatalf("page link lost active filters: %q", link.URL)
		}
	}
	if pageCount > 7 || currentCount != 1 {
		t.Fatalf("pagination has %d page links and %d current links, want at most 7 and exactly 1", pageCount, currentCount)
	}
	if got := logSearchURL("ops", data); strings.Contains(got, "q=") || !strings.Contains(got, "type=security") || !strings.Contains(got, "refresh=1") {
		t.Fatalf("clear-search URL does not preserve filters or clear search: %q", got)
	}
}

func TestAdminLogsPageFiltersAndPaginatesEntries(t *testing.T) {
	logDir := t.TempDir()
	t.Setenv("LOG_DIR", logDir)
	var entries strings.Builder
	for index := 0; index < 120; index++ {
		fmt.Fprintf(&entries, "entry %03d\n", index)
	}
	if err := os.WriteFile(filepath.Join(logDir, "access.log"), []byte(entries.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{AdminPath: "administration"}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/logs?type=access&limit=100&page=2&refresh=1", nil)
	recorder := httptest.NewRecorder()
	srv.handleAdminLogs(recorder, request, &UserContext{ID: 1, Username: "operator"})
	if recorder.Code != http.StatusOK || recorder.Header().Get("Refresh") == "" {
		t.Fatalf("logs page = %d headers=%v body=%s", recorder.Code, recorder.Header(), recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `<meta http-equiv="refresh" content="30;url=/server/administration/logs?limit=100&amp;page=1`) {
		t.Fatal("auto-refresh does not return to the newest page with active filters")
	}
	if !strings.Contains(recorder.Body.String(), "entry 019") || strings.Contains(recorder.Body.String(), "entry 100") {
		t.Fatalf("logs page did not apply pagination: %s", recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "page=1") || !strings.Contains(recorder.Body.String(), "page=2") {
		t.Fatalf("logs page omitted previous/current page navigation: %s", recorder.Body.String())
	}
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func TestAdminLogsTemplateUsesSharedSearchResultsAndPagination(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	data := adminLogPageData{
		PageData: PageData{Title: "Logs", AdminPath: "ops", Lang: "en", Dir: "ltr", Theme: "dark"},
		LogType:  "access", Search: "build", Limit: 100, Page: 2, TotalPages: 3,
		TotalEntries: 21, Entries: []string{"build completed"},
		PrevURL: "/server/ops/logs?type=access&page=1", NextURL: "/server/ops/logs?type=access&page=3",
		PageLinks: []adminLogPageLink{
			{Page: 1, URL: "/server/ops/logs?page=1"},
			{Page: 2, URL: "/server/ops/logs?page=2", Current: true},
			{Page: 3, URL: "/server/ops/logs?page=3"},
		},
	}
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/admin.tmpl", "admin/logs.tmpl", data); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	for _, required := range []string{
		`class="search-form" role="search" method="get"`,
		`class="filter-bar"`,
		`21 log results`,
		`>Since (UTC)</label>`,
		`>Until (UTC)</label>`,
		`class="result-list"`,
		`class="result-item"><code class="result-desc">build completed</code>`,
		`class="pagination-link" href="/server/ops/logs?page=2" aria-current="page"`,
	} {
		if !strings.Contains(body, required) {
			t.Errorf("admin logs page is missing %q", required)
		}
	}
	data.Lang = "fr"
	frenchResponse := httptest.NewRecorder()
	if err := renderer.Render(frenchResponse, "layout/admin.tmpl", "admin/logs.tmpl", data); err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"Journaux", "Filtrer les journaux", "Rechercher dans les journaux", "Depuis (UTC)", "Jusqu’à (UTC)", "Entrées du journal d’accès", "Appliquer les filtres"} {
		if !strings.Contains(frenchResponse.Body.String(), required) {
			t.Errorf("French admin logs page is missing %q", required)
		}
	}
}

func TestAdminLogsEmptySearchRepeatsQueryAndOffersClearAction(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	data := adminLogPageData{
		PageData: PageData{Title: "Logs", AdminPath: "ops", Lang: "en", Dir: "ltr", Theme: "dark"},
		LogType:  "access", Search: "two factor", Limit: 100, Available: true,
		ResetSearchURL: "/server/ops/logs?limit=100&type=access",
	}
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/admin.tmpl", "admin/logs.tmpl", data); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	for _, required := range []string{"No entries match “two factor”.", `href="/server/ops/logs?limit=100&amp;type=access">Clear search</a>`, `class="empty-state"`} {
		if !strings.Contains(body, required) {
			t.Errorf("empty admin log search is missing %q", required)
		}
	}
}

func TestAdminLogGETSearchRendersResultsAndEmptyStateWithoutJavaScript(t *testing.T) {
	server := newRouterIntegrationServer(t)
	if err := os.MkdirAll(paths.LogDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	var entries strings.Builder
	for i := range 105 {
		if _, err := fmt.Fprintf(&entries, "build run %03d completed\n", i); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(paths.LogDir(), "access.log"), []byte(entries.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	account := &UserContext{ID: 1, Username: "operator", IsAdmin: true}
	request := httptest.NewRequest("GET", "/server/administration/logs?type=access&q=build&limit=100&page=2", nil)
	response := httptest.NewRecorder()
	server.handleAdminLogs(response, request, account)
	if response.Code != 200 {
		t.Fatalf("searched logs page status = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, required := range []string{
		`<form class="search-form" role="search" method="get"`,
		"105 log results",
		`class="result-list"`,
		`class="result-item"><code class="result-desc">build run`,
		`aria-current="page">2</a>`,
		`Page 2 of 2`,
	} {
		if !strings.Contains(body, required) {
			t.Errorf("searched logs response is missing %q", required)
		}
	}
	if strings.Contains(body, `class="result-item"><code class="result-desc">not present`) {
		t.Fatal("searched logs response contains a non-matching result")
	}
	emptyRequest := httptest.NewRequest("GET", "/server/administration/logs?type=access&q=not-present", nil)
	emptyResponse := httptest.NewRecorder()
	server.handleAdminLogs(emptyResponse, emptyRequest, account)
	if !strings.Contains(emptyResponse.Body.String(), "No entries match “not-present”.") || !strings.Contains(emptyResponse.Body.String(), `>Clear search</a>`) {
		t.Fatalf("empty search does not repeat its query and offer a clear action: %s", emptyResponse.Body.String())
	}
}

func TestAdminLogsAPICursorAndFilters(t *testing.T) {
	logDir := t.TempDir()
	t.Setenv("LOG_DIR", logDir)
	contents := "{\"time\":\"2026-12-18T10:00:00Z\",\"msg\":\"build older\"}\n" +
		"{\"time\":\"2026-12-18T10:01:00Z\",\"msg\":\"BUILD middle\"}\n" +
		"{\"time\":\"2026-12-18T10:02:00Z\",\"msg\":\"build newest\"}\n" +
		"{\"time\":\"2026-12-18T10:03:00Z\",\"msg\":\"skip newest\"}\n"
	if err := os.WriteFile(filepath.Join(logDir, "access.log"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &Server{config: &config.Config{Server: config.ServerSettings{AdminPath: "administration", APIVersion: "v1"}}}
	request := func(query string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/access?"+query, nil)
		srv.handleAdminLogsAPI(response, req)
		return response
	}
	first := request("limit=1&q=build&since=2026-12-18T10%3A00%3A00Z&until=2026-12-18T10%3A03%3A00Z")
	var page struct {
		OK   bool `json:"ok"`
		Data struct {
			Entries    []string `json:"entries"`
			NextCursor string   `json:"next_cursor"`
		} `json:"data"`
	}
	if first.Code != http.StatusOK || json.Unmarshal(first.Body.Bytes(), &page) != nil || !page.OK {
		t.Fatalf("first log page = %d: %s", first.Code, first.Body.String())
	}
	if len(page.Data.Entries) != 1 || !strings.Contains(page.Data.Entries[0], "build newest") || page.Data.NextCursor == "" {
		t.Fatalf("first log page entries/cursor = %+v", page.Data)
	}
	second := request("limit=1&cursor=" + url.QueryEscape(page.Data.NextCursor) + "&q=build&since=2026-12-18T10%3A00%3A00Z&until=2026-12-18T10%3A03%3A00Z")
	var next struct {
		OK   bool `json:"ok"`
		Data struct {
			Entries    []string `json:"entries"`
			NextCursor string   `json:"next_cursor"`
		} `json:"data"`
	}
	if second.Code != http.StatusOK || json.Unmarshal(second.Body.Bytes(), &next) != nil || !next.OK || len(next.Data.Entries) != 1 || !strings.Contains(next.Data.Entries[0], "BUILD middle") {
		t.Fatalf("second log page = %d: %s", second.Code, second.Body.String())
	}
	if got := request("limit=501"); got.Code != http.StatusBadRequest {
		t.Fatalf("limit 501 status = %d, want 400", got.Code)
	}
	if got := request("cursor=invalid"); got.Code != http.StatusBadRequest {
		t.Fatalf("invalid cursor status = %d, want 400", got.Code)
	}
}

func TestAdminLogExportFiltersTimestampsAndSerializesLines(t *testing.T) {
	logDir := t.TempDir()
	t.Setenv("LOG_DIR", logDir)
	contents := "{\"time\":\"2026-12-18T10:00:00Z\",\"level\":\"INFO\",\"msg\":\"matched json\"}\n" +
		"127.0.0.1 - - [18/Dec/2026:10:01:00 +0000] \"GET /matched HTTP/1.1\" 200 2\n" +
		"2026-12-18T10:02:00Z [INFO] matched text\n" +
		"unparseable matched line\n"
	if err := os.WriteFile(filepath.Join(logDir, "access.log"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &Server{config: &config.Config{Server: config.ServerSettings{Logs: config.LoggingConfig{}}}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/access/export?format=json&since=2026-12-18T10%3A00%3A00Z&until=2026-12-18T10%3A02%3A00Z&q=matched", nil)
	response := httptest.NewRecorder()
	srv.handleAdminLogExportAPI(response, request, "access")
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/x-ndjson" || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Header().Get("Content-Disposition"), ".ndjson") {
		t.Fatalf("JSON log export = %d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	lines := strings.Split(strings.TrimSpace(response.Body.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("JSON log export lines = %d, want 2: %q", len(lines), response.Body.String())
	}
	var first, second map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatal(err)
	}
	if first["time"] != "2026-12-18T10:00:00Z" || first["entry"] == nil || second["time"] != "2026-12-18T10:01:00Z" || second["line"] == nil {
		t.Fatalf("JSON log export lines = %#v, %#v", first, second)
	}

	badUTC := httptest.NewRecorder()
	srv.handleAdminLogExportAPI(badUTC, httptest.NewRequest(http.MethodGet, "/logs/access/export?since=2026-12-18T10%3A00%3A00-05%3A00", nil), "access")
	if badUTC.Code != http.StatusUnprocessableEntity {
		t.Fatalf("non-UTC export filter = %d %s", badUTC.Code, badUTC.Body.String())
	}
	badRange := httptest.NewRecorder()
	srv.handleAdminLogExportAPI(badRange, httptest.NewRequest(http.MethodGet, "/logs/access/export?since=2026-12-18T10%3A02%3A00Z&until=2026-12-18T10%3A00%3A00Z", nil), "access")
	if badRange.Code != http.StatusUnprocessableEntity {
		t.Fatalf("reversed export range = %d %s", badRange.Code, badRange.Body.String())
	}
	unknown := httptest.NewRecorder()
	srv.handleAdminLogExportAPI(unknown, httptest.NewRequest(http.MethodGet, "/logs/unknown/export", nil), "unknown")
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown log export = %d %s", unknown.Code, unknown.Body.String())
	}

	utc, err := parseOptionalRFC3339("since", "2026-12-18T10:00:00Z")
	if err != nil || !utc.Equal(time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("parse UTC filter = %v, %v", utc, err)
	}
	if _, err := parseOptionalRFC3339("since", "yesterday"); err == nil {
		t.Fatal("parseOptionalRFC3339 accepted malformed input")
	}
	if exportLineMatches("2026-12-18T10:00:00Z [INFO] other", "missing", time.Time{}, time.Time{}) {
		t.Fatal("exportLineMatches ignored its case-sensitive query")
	}
	if exportLineMatches("unparseable", "", utc, time.Time{}) {
		t.Fatal("exportLineMatches accepted an unparseable timestamp with a time filter")
	}
}
