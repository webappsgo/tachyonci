package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	servercli "github.com/webappsgo/tachyonci/src/cli"
	"github.com/webappsgo/tachyonci/src/common/display"
	"github.com/webappsgo/tachyonci/src/paths"
)

func TestClientColorOverridePreservesOnlyExplicitFlag(t *testing.T) {
	for _, test := range []struct {
		name      string
		color     string
		specified bool
		want      string
	}{
		{name: "explicit on", color: "on", specified: true, want: "on"},
		{name: "explicit off", color: "off", specified: true, want: "off"},
		{name: "config preference", color: "on", want: "auto"},
		{name: "automatic", color: "auto", specified: true, want: "auto"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := clientColorOverride(test.color, test.specified); got != test.want {
				t.Fatalf("clientColorOverride(%q, %t) = %q, want %q", test.color, test.specified, got, test.want)
			}
		})
	}
}

func TestClientThemeModeDefaultsAndNormalizes(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{input: "", want: "dark"},
		{input: "dark", want: "dark"},
		{input: " LIGHT ", want: "light"},
		{input: "System", want: "system"},
		{input: "auto", want: "dark"},
		{input: "invalid", want: "dark"},
	} {
		if got := clientThemeMode(test.input); got != test.want {
			t.Errorf("clientThemeMode(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestWriteClientResponseFormats(t *testing.T) {
	for _, test := range []struct {
		name        string
		data        string
		contentType string
		format      string
		want        string
	}{
		{name: "pretty json", data: `{"ok":true}`, format: "json", want: "{\n  \"ok\": true\n}\n"},
		{name: "plain scalar", data: `"ready"`, format: "plain", want: "ready\n"},
		{name: "plain text response", data: "ready\n", contentType: "text/plain", format: "json", want: "ready\n"},
		{name: "object table", data: `{"ok":true}`, format: "table", want: "ok\ttrue\n"},
		{name: "list table", data: `[{"id":"a","status":"queued"}]`, format: "table", want: "id\tstatus\na\tqueued\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			if err := writeClientResponse(&output, []byte(test.data), test.contentType, test.format); err != nil {
				t.Fatalf("writeClientResponse() error = %v", err)
			}
			if got := output.String(); got != test.want {
				t.Fatalf("writeClientResponse() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestWriteTableResponseSized(t *testing.T) {
	value := []any{
		map[string]any{
			"status": "complete",
			"name":   "Long project name",
			"id":     "p-1",
			"owner":  "alice",
		},
	}
	var output bytes.Buffer
	if err := writeTableResponseSized(&output, value, 3, 8); err != nil {
		t.Fatal(err)
	}
	want := "id\tname\tstatus\np-1\tLong pr…\tcomplete\n"
	if got := output.String(); got != want {
		t.Fatalf("writeTableResponseSized() = %q, want %q", got, want)
	}
}

func TestSelectTableColumnsKeepsPrimaryIdentifiers(t *testing.T) {
	got := selectTableColumns([]string{"created_at", "description", "id", "name", "status"}, 3)
	want := []string{"id", "name", "status"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("selectTableColumns() = %#v, want %#v", got, want)
	}
}

func TestSplitClientCommand(t *testing.T) {
	args, err := splitClientCommand(`api POST /projects {"name":"Demo Project"}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 4 || args[3] != `{"name":"Demo Project"}` {
		t.Fatalf("splitClientCommand() = %#v", args)
	}
	if _, err := splitClientCommand(`projects show "unfinished`); err == nil {
		t.Fatal("unfinished quoted argument was accepted")
	}
}

func TestResolveClientDisplayMode(t *testing.T) {
	for _, test := range []struct {
		name       string
		configured string
		env        display.DisplayEnv
		guiBuilt   bool
		want       display.DisplayMode
		wantCode   int
	}{
		{name: "terminal", configured: "auto", env: display.DisplayEnv{Mode: display.DisplayModeTUI, IsTerminal: true}, want: display.DisplayModeTUI},
		{name: "desktop build", configured: "auto", env: display.DisplayEnv{Mode: display.DisplayModeGUI, HasDisplay: true}, guiBuilt: true, want: display.DisplayModeGUI},
		{name: "static desktop falls back to terminal", configured: "auto", env: display.DisplayEnv{Mode: display.DisplayModeGUI, HasDisplay: true, IsTerminal: true}, want: display.DisplayModeTUI},
		{name: "static desktop without terminal is headless", configured: "auto", env: display.DisplayEnv{Mode: display.DisplayModeGUI, HasDisplay: true}, want: display.DisplayModeHeadless},
		{name: "forced GUI rejects static build", configured: "gui", env: display.DisplayEnv{HasDisplay: true}, want: display.DisplayModeHeadless, wantCode: 69},
		{name: "forced TUI rejects dumb terminal", configured: "tui", env: display.DisplayEnv{IsTerminal: true, TerminalType: "dumb"}, want: display.DisplayModeHeadless, wantCode: 69},
		{name: "unknown mode is configuration error", configured: "desktop", want: display.DisplayModeHeadless, wantCode: 78},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := resolveClientDisplayMode(test.configured, test.env, test.guiBuilt)
			if got != test.want {
				t.Fatalf("resolveClientDisplayMode() = %v, want %v", got, test.want)
			}
			if test.wantCode == 0 && err != nil {
				t.Fatalf("resolveClientDisplayMode() error = %v", err)
			}
			if test.wantCode != 0 && (err == nil || servercli.ExitCode(err) != test.wantCode) {
				t.Fatalf("resolveClientDisplayMode() error = %v, exit code = %d; want %d", err, servercli.ExitCode(err), test.wantCode)
			}
		})
	}
}

func TestResolveClientConfigPathKeepsExternalProfilesReadOnly(t *testing.T) {
	root := filepath.Join(clientTempDir(t), "config")
	t.Setenv("XDG_CONFIG_HOME", root)
	external := filepath.Join(clientTempDir(t), "system", "cli.yml")
	if _, err := resolveClientConfigPath(external); err == nil {
		t.Fatal("missing external config path was accepted")
	}
	if err := os.MkdirAll(filepath.Dir(external), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(external, []byte("server:\n  primary: https://example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	resolved, err := resolveClientConfigPath(external)
	if err != nil || resolved != external {
		t.Fatalf("resolve existing external config = %q, %v", resolved, err)
	}
	if err := saveCLIConnection(external, "https://other.example.test", ""); err == nil {
		t.Fatal("external config was writable")
	}
}

func TestSaveCLIConnectionAllowsNewDefaultConfig(t *testing.T) {
	root := filepath.Join(clientTempDir(t), "config")
	t.Setenv("XDG_CONFIG_HOME", root)
	path, err := cliConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := saveCLIConnection(path, "https://example.test", ""); err != nil {
		t.Fatalf("save default config: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("default config was not created: %v", err)
	}
}

func clientTempDir(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.TempDir(), paths.ProjectOrg)
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, paths.InternalName+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func captureClientOutput(t *testing.T, write func()) string {
	t.Helper()
	previous := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	write()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = previous
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	return string(output)
}

func TestClientBuildDateFromEpoch(t *testing.T) {
	if got := clientBuildDateFromEpoch("1700000000"); got != "2023-11-14T22:13:20Z" {
		t.Fatalf("clientBuildDateFromEpoch(valid) = %q", got)
	}
	for _, value := range []string{"0", "invalid"} {
		if got := clientBuildDateFromEpoch(value); got != "N/A" {
			t.Errorf("clientBuildDateFromEpoch(%q) = %q, want N/A", value, got)
		}
	}
}

func TestValidAPIVersion(t *testing.T) {
	for _, value := range []string{"v1", "v12"} {
		if !validAPIVersion(value) {
			t.Errorf("validAPIVersion(%q) = false", value)
		}
	}
	for _, value := range []string{"", "1", "v", "v1beta", "v-1"} {
		if validAPIVersion(value) {
			t.Errorf("validAPIVersion(%q) = true", value)
		}
	}
}

func TestClientOutputPreferencesUseEnvironmentAndConfigDefaults(t *testing.T) {
	config := cliConfig{}
	config.Output.Color = "yes"
	t.Setenv("TACHYONCI_OUTPUT_COLOR", "")
	t.Setenv("TACHYONCI_OUTPUT_EMOJI", "")
	applyClientOutputEnvironment(&config)
	if config.Output.Color != "on" || config.Output.Emoji.Set {
		t.Fatalf("file output preferences = %+v", config.Output)
	}
	t.Setenv("TACHYONCI_OUTPUT_COLOR", "0")
	t.Setenv("TACHYONCI_OUTPUT_EMOJI", "true")
	applyClientOutputEnvironment(&config)
	if config.Output.Color != "off" || !config.Output.Emoji.Set || !config.Output.Emoji.Value {
		t.Fatalf("environment output preferences = %+v", config.Output)
	}
	t.Setenv("TACHYONCI_OUTPUT_COLOR", "bad")
	t.Setenv("TACHYONCI_OUTPUT_EMOJI", "bad")
	applyClientOutputEnvironment(&config)
	if config.Output.Color != "auto" || config.Output.Emoji.Set {
		t.Fatalf("invalid environment output preferences = %+v", config.Output)
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for _, host := range []string{"localhost", "LOCALHOST", "127.0.0.1", "::1"} {
		if !isLoopbackHost(host) {
			t.Errorf("isLoopbackHost(%q) = false", host)
		}
	}
	for _, host := range []string{"tachyonci.example", "192.0.2.1", ""} {
		if isLoopbackHost(host) {
			t.Errorf("isLoopbackHost(%q) = true", host)
		}
	}
}

func TestRunUsesOfficialSiteWhenItIsTachyonCIServer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = io.WriteString(w, `{"ok":true,"data":{"name":"tachyonci"}}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"healthy"}`)
	}))
	defer server.Close()
	oldSite := OfficialSite
	OfficialSite = server.URL
	t.Cleanup(func() { OfficialSite = oldSite })
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(clientTempDir(t), "config"))
	t.Setenv("TACHYONCI_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	if err := run([]string{"status"}); err != nil {
		t.Fatalf("run with verified OfficialSite error = %v", err)
	}
}

func TestRunUsesCliServerConfigAndLanguageFlag(t *testing.T) {
	dir := clientTempDir(t)
	configRoot := filepath.Join(dir, "config")
	t.Setenv("XDG_CONFIG_HOME", configRoot)
	t.Setenv("TACHYONCI_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = io.WriteString(w, `{"ok":true,"data":{"name":"tachyonci"}}`)
			return
		}
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		if got := r.Header.Get("Accept-Language"); got != "fr" {
			t.Errorf("Accept-Language = %q, want fr", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"healthy"}`)
	}))
	defer server.Close()
	configDir := filepath.Join(configRoot, paths.InternalOrg, paths.InternalName)
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "cli.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  primary: "+server.URL+"\ndefaults:\n  lang: es\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--lang", "fr", "status"}); err != nil {
		t.Fatalf("run with CLI config and language flag: %v", err)
	}
}

func TestVerifyPrivateFile(t *testing.T) {
	path := filepath.Join(clientTempDir(t), "token")
	if err := os.WriteFile(path, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyPrivateFile(path); err != nil {
		t.Fatalf("private file rejected: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := verifyPrivateFile(path); err == nil {
		t.Fatal("world-readable credential file was accepted")
	} else if got := servercli.ExitCode(err); got != 77 {
		t.Fatalf("loose credential file exit code = %d, want 77", got)
	}
}

func TestReadPrivateTokenEmptyFileUsesInvalidDataExitCode(t *testing.T) {
	path := filepath.Join(clientTempDir(t), "empty-token")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateToken(path); err == nil || servercli.ExitCode(err) != 65 {
		t.Fatalf("readPrivateToken(empty file) error = %v, exit code = %d; want 65", err, servercli.ExitCode(err))
	}
}

func TestUnreadableCLIConfigUsesConfigurationExitCode(t *testing.T) {
	root := filepath.Join(clientTempDir(t), "config")
	t.Setenv("XDG_CONFIG_HOME", root)
	path := filepath.Join(root, paths.InternalOrg, paths.InternalName, "cli.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := readCLIConfig(); err == nil || servercli.ExitCode(err) != 78 {
		t.Fatalf("readCLIConfig(directory) error = %v, exit code = %d; want 78", err, servercli.ExitCode(err))
	}
}

func TestLoadTokenPriorityAndCredentialPermissions(t *testing.T) {
	dir := clientTempDir(t)
	configDir := filepath.Join(dir, "config", paths.InternalOrg, paths.InternalName)
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("TACHYONCI_TOKEN", "environment-token")
	if token, err := loadToken("flag-token", ""); err != nil || token != "flag-token" {
		t.Fatalf("explicit token = %q, %v", token, err)
	}
	t.Setenv("TACHYONCI_TOKEN", "")
	configPath := filepath.Join(configDir, "cli.yml")
	if err := os.WriteFile(configPath, []byte("auth:\n  token: config-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if token, err := loadToken("", ""); err != nil || token != "config-token" {
		t.Fatalf("config token = %q, %v", token, err)
	}
	if err := os.Chmod(configPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadToken("", ""); err == nil || !strings.Contains(err.Error(), "loose permissions") || servercli.ExitCode(err) != 78 {
		t.Fatalf("loose config permissions error = %v", err)
	}
}

func TestLoadTokenReadsPrivateTokenFileAndHonorsEnvironment(t *testing.T) {
	dir := clientTempDir(t)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("TACHYONCI_TOKEN", "environment-token")
	if token, err := loadToken("", ""); err != nil || token != "environment-token" {
		t.Fatalf("environment token = %q, %v", token, err)
	}
	t.Setenv("TACHYONCI_TOKEN", "")
	path, err := tokenPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("stored-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if token, err := loadToken("", ""); err != nil || token != "stored-token" {
		t.Fatalf("stored token = %q, %v", token, err)
	}
}

func TestLoadTokenSupportsGenericEnvironmentAndConfiguredTokenFile(t *testing.T) {
	dir := clientTempDir(t)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("TACHYONCI_TOKEN", "")
	t.Setenv("TOKEN", "generic-token")
	if token, err := loadToken("", ""); err != nil || token != "generic-token" {
		t.Fatalf("generic environment token = %q, %v", token, err)
	}
	t.Setenv("TOKEN", "")
	path, err := tokenPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	configuredPath := filepath.Join(filepath.Dir(path), "private-token")
	if err := os.WriteFile(configuredPath, []byte("configured-file-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if token, err := loadTokenWithConfig("", "", cliConfig{Auth: struct {
		Token     string `yaml:"token"`
		TokenFile string `yaml:"token_file"`
	}{TokenFile: "private-token"}}); err != nil || token != "configured-file-token" {
		t.Fatalf("configured token file = %q, %v", token, err)
	}
}

func TestProjectListUsesAuthenticatedAPI(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/projects" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("Accept-Language") != "es" {
			t.Errorf("Accept-Language = %q, want es", r.Header.Get("Accept-Language"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[]"))
	}))
	defer server.Close()

	c := &client{baseURL: server.URL, api: "/api/v1", token: "test-token", http: server.Client(), lang: "es"}
	if err := c.command([]string{"projects", "list"}); err != nil {
		t.Fatalf("command failed: %v", err)
	}
	if !called {
		t.Fatal("server did not receive the project request")
	}
}

func TestProjectCreateUsesOwnerAPI(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/projects" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		var request map[string]string
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if request["name"] != "demo" || request["repository_url"] != "https://example.test/demo.git" || request["branch"] != "stable" {
			t.Errorf("request body = %#v", request)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":1}`))
	}))
	defer server.Close()
	c := &client{baseURL: server.URL, api: "/api/v1", token: "test-token", http: server.Client()}
	if err := c.command([]string{"projects", "create", "demo", "https://example.test/demo.git", "stable"}); err != nil {
		t.Fatalf("command failed: %v", err)
	}
}

func TestGenericAPICommandValidatesMethodPathAndJSON(t *testing.T) {
	c := &client{baseURL: "http://127.0.0.1", api: "/api/v1", token: "token", http: http.DefaultClient}
	for _, args := range [][]string{
		{"api", "TRACE", "/projects"},
		{"api", "GET", "projects"},
		{"api", "GET", "/projects?token=secret"},
		{"api", "POST", "/projects", "{"},
	} {
		if err := c.command(args); err == nil {
			t.Errorf("command(%q) unexpectedly succeeded", args)
		}
	}
	if err := c.command([]string{"projects", "create", "demo"}); err == nil {
		t.Fatal("incomplete project create unexpectedly succeeded")
	}
	unauthenticated := &client{baseURL: "http://127.0.0.1", api: "/api/v1", http: http.DefaultClient}
	if err := unauthenticated.command([]string{"api", "GET", "/projects"}); err == nil || !strings.Contains(err.Error(), "token is required") {
		t.Fatalf("unauthenticated API error = %v", err)
	}
}

func TestLoginStoresReturnedTokenWithPrivateMode(t *testing.T) {
	dir := clientTempDir(t)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/server/auth/login" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("User-Agent"); got != projectName+"-cli/"+Version {
			t.Errorf("User-Agent = %q", got)
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode login body: %v", err)
		}
		if body["username"] != "alice" || body["password"] != "secret" {
			t.Errorf("login body = %#v", body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"token":"user-token"}}`)
	}))
	defer server.Close()

	oldStdin := os.Stdin
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := write.Write([]byte("secret\n")); err != nil {
		t.Fatal(err)
	}
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdin = read
	t.Cleanup(func() { os.Stdin = oldStdin; _ = read.Close() })

	c := &client{baseURL: server.URL, api: "/api/v1", http: server.Client()}
	var loginErr error
	output := captureClientOutput(t, func() { loginErr = c.login([]string{"alice"}) })
	if loginErr != nil {
		t.Fatalf("login failed: %v", loginErr)
	}
	if !strings.Contains(output, "[OK] API token saved") || strings.Contains(output, "\033[") {
		t.Fatalf("login success output is not plain for a pipe: %q", output)
	}
	tokenFile, err := tokenPath()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(bytes.TrimSpace(data)); got != "user-token" {
		t.Fatalf("saved token = %q", got)
	}
	info, err := os.Stat(tokenFile)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("saved token mode = %v, error = %v; want 0600", info, err)
	}
}
