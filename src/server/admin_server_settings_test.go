package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestAdminServerSettingsAPIReadsValidatesAndPersists(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 64000\n  address: '[::]'\n  mode: production\n  fqdn: example.test\n  pid: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &Server{config: &config.Config{Server: config.ServerSettings{Port: 64000, Host: "[::]", Mode: "production", Domain: "example.test", PIDFileEnabled: true}}}
	call := func(method, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/server/administration/settings", strings.NewReader(body))
		req = req.WithContext(admin.WithContext(req.Context(), &admin.Account{ID: 7, Username: "operator"}))
		rec := httptest.NewRecorder()
		srv.handleAdminServerSettingsAPI(rec, req)
		return rec
	}

	read := call(http.MethodGet, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"port":"64000"`) || !strings.Contains(read.Body.String(), `"pid":true`) {
		t.Fatalf("GET status/body = %d %s", read.Code, read.Body.String())
	}
	updated := call(http.MethodPatch, `{"server":{"port":"64001","mode":"debug","fqdn":"ci.example.test","address":"127.0.0.1","daemonize":true,"pid":false}}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"restart_required":true`) || !strings.Contains(updated.Body.String(), `"port":"64001"`) {
		t.Fatalf("PATCH status/body = %d %s", updated.Code, updated.Body.String())
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"port: \"64001\"", "mode: debug", "fqdn: ci.example.test", "address: 127.0.0.1", "daemonize: true", "pid: false"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("saved config does not contain %q: %s", expected, data)
		}
	}
	if got := call(http.MethodPatch, `{"server":{"port":"0"}}`).Code; got != http.StatusUnprocessableEntity {
		t.Fatalf("invalid port status = %d, want 422", got)
	}
	if got := call(http.MethodPatch, `{"server":{"unknown":true}}`).Code; got != http.StatusBadRequest {
		t.Fatalf("unknown setting status = %d, want 400", got)
	}
}
