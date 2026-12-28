package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/blocklist"
	"github.com/webappsgo/tachyonci/src/config"
)

func newBlocklistManagerWithSource(t *testing.T, source blocklist.Source, content string) *blocklist.Manager {
	t.Helper()
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, source.ID+".txt"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, source.ID+".last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager, err := blocklist.New(directory, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.AddSource(source); err != nil {
		t.Fatal(err)
	}
	return manager
}

func TestBlocklistMiddlewareBlocksIPAndAllowlistBypasses(t *testing.T) {
	source := blocklist.Source{ID: "blocked_clients", Type: "ip", URL: "https://feeds.example.test/list.txt", Enabled: true}
	server := &Server{config: &config.Config{Server: config.ServerSettings{Blocklists: config.BlocklistsConfig{Enabled: true, Action: "reject", LogBlocked: true}}}, blocklistManager: newBlocklistManagerWithSource(t, source, "203.0.113.7\n")}
	server.requestLogger = &requestLogger{dir: t.TempDir()}
	nextCalled := false
	handler := server.AllowlistMiddleware(server.BlocklistMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	})))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "203.0.113.7:3456"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || nextCalled {
		t.Fatalf("blocked IP response = %d, next handler called = %t", response.Code, nextCalled)
	}
	securityLog, err := os.ReadFile(filepath.Join(server.requestLogger.dir, "security.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"matched_list=blocked_clients", "matched_range=203.0.113.7/32"} {
		if !strings.Contains(string(securityLog), field) {
			t.Errorf("security event does not contain %q: %s", field, securityLog)
		}
	}

	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request = request.WithContext(contextWithAllowlist(request))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || !nextCalled {
		t.Fatalf("allowlisted response = %d, next handler called = %t", response.Code, nextCalled)
	}
}

func TestBlocklistMiddlewareChecksSubmittedEmailAndRestoresBody(t *testing.T) {
	source := blocklist.Source{ID: "blocked_domains", Type: "domain", URL: "https://feeds.example.test/domains.txt", Enabled: true}
	server := &Server{config: &config.Config{Server: config.ServerSettings{Blocklists: config.BlocklistsConfig{Enabled: true, Action: "reject"}}}, blocklistManager: newBlocklistManagerWithSource(t, source, "blocked.example\n")}
	var gotBody string
	handler := server.BlocklistMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		gotBody = string(body)
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "/contact", strings.NewReader("email=person%40blocked.example&message=hello"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("blocked email response = %d", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/contact", strings.NewReader("email=person%40allowed.example&message=hello"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || gotBody != "email=person%40allowed.example&message=hello" {
		t.Fatalf("allowed email response = %d, forwarded body = %q", response.Code, gotBody)
	}
}

func contextWithAllowlist(request *http.Request) context.Context {
	return context.WithValue(request.Context(), allowlistContextKey{}, true)
}
