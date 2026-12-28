package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/i2p"
	"github.com/webappsgo/tachyonci/src/tor"
)

func TestAdminOverlayRoutesAreRegisteredWithExpectedMethods(t *testing.T) {
	srv := &Server{
		config: &config.Config{Server: config.ServerSettings{APIVersion: "v1", AdminPath: "administration"}},
		router: newRouteMux(),
	}
	srv.registerAdminOverlayRoutes("/api/v1")
	patterns := registeredPatterns(srv.router)
	want := []string{
		"GET /api/v1/server/administration/network/tor",
		"PATCH /api/v1/server/administration/network/tor",
		"POST /api/v1/server/administration/network/tor/validate",
		"POST /api/v1/server/administration/network/tor/restart",
		"POST /api/v1/server/administration/network/tor/regenerate",
		"POST /api/v1/server/administration/network/tor/import",
		"GET /api/v1/server/administration/network/tor/vanity",
		"POST /api/v1/server/administration/network/tor/vanity",
		"DELETE /api/v1/server/administration/network/tor/vanity",
		"POST /api/v1/server/administration/network/tor/vanity/apply",
		"GET /api/v1/server/administration/network/i2p",
		"PATCH /api/v1/server/administration/network/i2p",
		"POST /api/v1/server/administration/network/i2p/validate",
		"POST /api/v1/server/administration/network/i2p/restart",
		"POST /api/v1/server/administration/network/i2p/regenerate",
	}
	for _, pattern := range want {
		found := false
		for _, actual := range patterns {
			if actual == pattern {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("registered routes do not include %q", pattern)
		}
	}
	if got := len(srv.routeRegistry.Routes()); got != len(want) {
		t.Fatalf("RouteRegistry contains %d routes, want %d", got, len(want))
	}
	for _, route := range srv.routeRegistry.Routes() {
		if route.Kind != string(RouteClassAPI) || route.Auth != "operator" || route.Internal || route.Listed || route.OperationID == "" || route.Summary == "" {
			t.Errorf("administrator overlay route metadata is incomplete or misclassified: %+v", route)
		}
	}
}

func TestAdminTorAPIGetUsesDocumentedStatusAndConfigFields(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{
		APIVersion: "v1", AdminPath: "administration", Tor: config.DefaultTorConfig(),
	}}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network/tor", nil)
	response := httptest.NewRecorder()
	srv.handleAdminTorAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	var payload struct {
		OK   bool `json:"ok"`
		Data struct {
			Status map[string]any `json:"status"`
			Config map[string]any `json:"config"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.OK {
		t.Fatalf("API envelope not successful: %s", response.Body.String())
	}
	for _, field := range []string{"state", "binary_path", "binary_version", "onion_address", "uptime_seconds", "circuits_active"} {
		if _, exists := payload.Data.Status[field]; !exists {
			t.Errorf("status is missing %q", field)
		}
	}
	for _, field := range []string{"enabled", "use_network", "allow_user_preference"} {
		if _, exists := payload.Data.Config[field]; !exists {
			t.Errorf("config is missing %q", field)
		}
	}
	if len(payload.Data.Config) != 3 {
		t.Fatalf("Tor config exposes fields outside the editable contract: %#v", payload.Data.Config)
	}
}

func TestAdminTorAPIPatchMergesOnlyDocumentedFields(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	settings := config.DefaultTorConfig()
	settings.Binary = "/custom/tor"
	settings.MaxCircuits = 24
	srv := &Server{
		config:     &config.Config{Server: config.ServerSettings{APIVersion: "v1", AdminPath: "administration", Tor: settings}},
		torManager: tor.NewManager(context.Background(), toTorConfig(settings), tor.Paths{Data: t.TempDir()}),
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network/tor", strings.NewReader(`{"use_network":true}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	srv.handleAdminTorAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d body=%s", response.Code, response.Body.String())
	}
	if !srv.config.Server.Tor.UseNetwork || !srv.config.Server.Tor.Enabled || srv.config.Server.Tor.Binary != "/custom/tor" || srv.config.Server.Tor.MaxCircuits != 24 {
		t.Fatalf("partial PATCH changed fields outside request: %+v", srv.config.Server.Tor)
	}
}

func TestAdminOverlayValidateAPIsDecodeSnakeCaseSettings(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{APIVersion: "v1", AdminPath: "administration", Tor: config.DefaultTorConfig(), I2P: config.DefaultI2PConfig()}}}
	for _, tc := range []struct {
		name    string
		path    string
		body    string
		handler func(http.ResponseWriter, *http.Request)
	}{
		{
			name:    "Tor",
			path:    "/api/v1/server/administration/network/tor/validate",
			body:    `{"enabled":true,"use_network":false,"allow_user_preference":true}`,
			handler: srv.handleAdminTorAPI,
		},
		{
			name:    "I2P",
			path:    "/api/v1/server/administration/network/i2p/validate",
			body:    `{"enabled":true,"expose":false,"binary":"","sam_address":"127.0.0.1:7656","virtual_port":80,"inbound_length":3,"outbound_length":3,"inbound_quantity":5,"outbound_quantity":5,"signature_type":7,"bootstrap_timeout":300}`,
			handler: srv.handleAdminI2PAPI,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			tc.handler(response, request)
			var payload struct {
				OK   bool `json:"ok"`
				Data struct {
					Valid bool `json:"valid"`
				} `json:"data"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusOK || !payload.OK || !payload.Data.Valid {
				t.Fatalf("validation status/envelope = %d/%+v: %s", response.Code, payload, response.Body.String())
			}
		})
	}
}

func TestAdminOverlayPagesRenderNoScriptCSRFForms(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config: &config.Config{Server: config.ServerSettings{
			ApplicationName: "TachyonCI", AdminPath: "administration", APIVersion: "v1",
			Tor: config.DefaultTorConfig(), I2P: config.DefaultI2PConfig(),
		}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	for _, tc := range []struct {
		name    string
		handler func(http.ResponseWriter, *http.Request, *UserContext)
		path    string
		want    []string
	}{
		{"Tor", srv.handleAdminTorPage, "/server/administration/network/tor", []string{"name=\"csrf_token\"", "name=\"action\" value=\"restart\"", "name=\"enabled\"", "name=\"use_network\"", "name=\"allow_user_preference\"", "name=\"action\" value=\"import\""}},
		{"I2P", srv.handleI2PPage, "/server/administration/network/i2p", []string{"name=\"csrf_token\"", "name=\"enabled\"", "name=\"action\" value=\"restart\"", "name=\"action\" value=\"regenerate\"", "name=\"signature_type\" type=\"number\" min=\"0\" max=\"7\" step=\"7\""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, tc.path, nil)
			request.Header.Set("Accept-Language", "es")
			tc.handler(response, request, &UserContext{ID: 1, Username: "operator", IsAdmin: true})
			if response.Code != http.StatusOK {
				t.Fatalf("page status = %d: %s", response.Code, response.Body.String())
			}
			for _, text := range tc.want {
				if !strings.Contains(response.Body.String(), text) {
					t.Errorf("page does not include %q", text)
				}
			}
			localized := []string{"Revisar la configuración del servidor"}
			if tc.name == "Tor" {
				localized = append(localized, "Estado de Tor", "Reiniciar Tor")
			} else {
				localized = append(localized, "Estado de I2P", "Reiniciar proveedor I2P")
			}
			for _, text := range localized {
				if !strings.Contains(response.Body.String(), text) {
					t.Errorf("Spanish page does not include %q", text)
				}
			}
		})
	}
}

func TestAdminOverlayTemplateFunctionsUseLocalizedStatesAndPluralDurations(t *testing.T) {
	functions := templateFuncs()
	state := functions["overlayState"].(func(string, string, string) string)
	if got := state("es", "tor", "connected"); got != "Conectado" {
		t.Fatalf("Spanish Tor connected state = %q", got)
	}
	if got := state("es", "i2p", "unknown-runtime-state"); got != "Estado desconocido" {
		t.Fatalf("unknown I2P state = %q", got)
	}
	plural := functions["plural"].(func(string, string, int64) string)
	if got := plural("en", "plurals.duration.seconds", 1); got != "1 second" {
		t.Fatalf("English singular duration = %q", got)
	}
	if got := plural("es", "plurals.duration.seconds", 2); got != "2 segundos" {
		t.Fatalf("Spanish plural duration = %q", got)
	}
}

func TestOverlayFormErrorsUseLocalizedFieldNamesAndFallbacks(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/server/administration/network/tor", nil)
	if got := overlayFieldText("en", "startup timeout"); got != "startup timeout" {
		t.Fatalf("localized field = %q", got)
	}
	if got := overlayFormError(request, errors.New("startup timeout must be a whole number")); got != "Enter a whole number for startup timeout." {
		t.Fatalf("localized integer error = %q", got)
	}
	if got := overlayFormError(request, errors.New("unexpected form error")); got != "The action could not be completed. Check the submitted values and try again." {
		t.Fatalf("fallback form error = %q", got)
	}
	if got := overlayValidationError(request, "tor", errors.New("max_circuits: value is too large")); got != "The Tor setting maximum circuits is invalid." {
		t.Fatalf("localized validation error = %q", got)
	}
	if got := overlayValidationError(request, "i2p", errors.New("validation failed")); got != "The action could not be completed. Check the submitted values and try again." {
		t.Fatalf("fallback validation error = %q", got)
	}
}

func TestAdminOverlayPagesRejectMissingCSRFAndUnknownActions(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	manager := NewCSRFManager()
	serverConfig := &config.Config{Server: config.ServerSettings{
		ApplicationName: "TachyonCI", AdminPath: "administration", APIVersion: "v1",
		Tor: config.DefaultTorConfig(), I2P: config.DefaultI2PConfig(),
	}}
	srv := &Server{
		config: serverConfig, templateRenderer: renderer, csrfManager: manager,
		torManager: &tor.Manager{}, i2pManager: &i2p.Manager{},
	}
	account := &UserContext{ID: 1, Username: "operator", IsAdmin: true}
	for _, tc := range []struct {
		name    string
		path    string
		handler func(http.ResponseWriter, *http.Request, *UserContext)
		message string
	}{
		{"Tor", "/server/administration/network/tor", srv.handleAdminTorPage, "Choose a supported Tor action."},
		{"I2P", "/server/administration/network/i2p", srv.handleI2PPage, "Choose a supported I2P action."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			missingToken := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader("action=restart"))
			missingToken.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			missingResponse := httptest.NewRecorder()
			tc.handler(missingResponse, missingToken, account)
			if missingResponse.Code != http.StatusOK || !strings.Contains(missingResponse.Body.String(), "The form expired.") {
				t.Fatalf("missing-CSRF response = %d %s", missingResponse.Code, missingResponse.Body.String())
			}

			adminSession := "overlay-test-session"
			token, err := manager.GenerateToken("admin:" + adminSession)
			if err != nil {
				t.Fatal(err)
			}
			form := url.Values{"action": {"unknown"}, "csrf_token": {token}}
			request := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: adminSession})
			response := httptest.NewRecorder()
			tc.handler(response, request, account)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), tc.message) {
				t.Fatalf("unknown-action response = %d %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestAdminTorPageRejectsInvalidSettingsAfterCSRFValidation(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	manager := NewCSRFManager()
	srv := &Server{
		config: &config.Config{Server: config.ServerSettings{
			ApplicationName: "TachyonCI", AdminPath: "administration", APIVersion: "v1",
			Tor: config.DefaultTorConfig(),
		}},
		templateRenderer: renderer,
		csrfManager:      manager,
		torManager:       &tor.Manager{},
	}
	session := "tor-invalid-settings-session"
	token, err := manager.GenerateToken("admin:" + session)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"action": {"save"}, "csrf_token": {token}, "enabled": {"maybe"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/network/tor", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	response := httptest.NewRecorder()
	srv.handleAdminTorPage(response, request, &UserContext{ID: 1, Username: "operator", IsAdmin: true})
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "The Tor setting") {
		t.Fatalf("invalid Tor settings response = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminI2PPageRejectsInvalidSettingsAfterCSRFValidation(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	manager := NewCSRFManager()
	srv := &Server{
		config: &config.Config{Server: config.ServerSettings{
			ApplicationName: "TachyonCI", AdminPath: "administration", APIVersion: "v1",
			I2P: config.DefaultI2PConfig(),
		}},
		templateRenderer: renderer,
		csrfManager:      manager,
		i2pManager:       &i2p.Manager{},
	}
	session := "i2p-invalid-settings-session"
	token, err := manager.GenerateToken("admin:" + session)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"action": {"save"}, "csrf_token": {token}, "virtual_port": {"not-a-number"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/network/i2p", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	response := httptest.NewRecorder()
	srv.handleI2PPage(response, request, &UserContext{ID: 1, Username: "operator", IsAdmin: true})
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Enter a whole number for virtual port.") {
		t.Fatalf("invalid I2P settings response = %d %s", response.Code, response.Body.String())
	}
}

func TestOverlayFormParsingAndValidation(t *testing.T) {
	torRequest := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("enabled=on&use_network=true&allow_user_preference=1"))
	torRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := torRequest.ParseForm(); err != nil {
		t.Fatal(err)
	}
	torSettings, err := parseTorForm(torRequest, config.DefaultTorConfig())
	if err != nil {
		t.Fatalf("parseTorForm() error = %v", err)
	}
	if err := validateTor(torSettings); err != nil {
		t.Fatalf("validateTor() error = %v", err)
	}
	if !torSettings.Enabled || !torSettings.UseNetwork || !torSettings.AllowUserPreference {
		t.Fatalf("parsed Tor settings = %+v", torSettings)
	}
	if torSettings.Binary != config.DefaultTorConfig().Binary || torSettings.MaxCircuits != config.DefaultTorConfig().MaxCircuits {
		t.Fatalf("Tor form changed server-owned settings: %+v", torSettings)
	}

	i2pRequest := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(
		"enabled=on&expose=on&binary=%2Fusr%2Fbin%2Fi2pd&sam_address=127.0.0.1%3A7656&virtual_port=80&inbound_length=3&outbound_length=3&inbound_quantity=5&outbound_quantity=5&signature_type=7&bootstrap_timeout=300"))
	i2pRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := i2pRequest.ParseForm(); err != nil {
		t.Fatal(err)
	}
	i2pSettings, err := parseI2PForm(i2pRequest, config.DefaultI2PConfig())
	if err != nil {
		t.Fatalf("parseI2PForm() error = %v", err)
	}
	if err := validateI2P(i2pSettings); err != nil {
		t.Fatalf("validateI2P() error = %v", err)
	}
	if !i2pSettings.Enabled || !i2pSettings.Expose || i2pSettings.Binary != "/usr/bin/i2pd" || i2pSettings.VirtualPort != 80 {
		t.Fatalf("parsed I2P settings = %+v", i2pSettings)
	}
	if got, err := parseOptionalInt("  ", 9); err != nil || got != 9 {
		t.Fatalf("parseOptionalInt(blank) = %d, %v; want 9, nil", got, err)
	}
	if _, err := parseOptionalInt("many", 9); err == nil {
		t.Fatal("parseOptionalInt(invalid) succeeded")
	}
	checkboxRequest := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("flag=off&flag=yes"))
	checkboxRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := checkboxRequest.ParseForm(); err != nil {
		t.Fatal(err)
	}
	if formCheckbox(checkboxRequest, "flag") {
		t.Fatal("formCheckbox accepted an unsupported truthy value")
	}
}

func TestOverlayFormParsingRejectsInvalidIntegersAndOnionAddresses(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("enabled=invalid&use_network=invalid&allow_user_preference=invalid"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	if _, err := parseTorForm(request, config.DefaultTorConfig()); err == nil {
		t.Fatal("parseTorForm accepted invalid booleans")
	}
	request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("virtual_port=invalid"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	if _, err := parseI2PForm(request, config.DefaultI2PConfig()); err == nil {
		t.Fatal("parseI2PForm accepted an invalid integer")
	}
	for _, address := range []string{strings.Repeat("a", 56) + ".onion", strings.Repeat("2", 56) + ".onion"} {
		if !isTorOnionAddress(address) {
			t.Errorf("isTorOnionAddress(%q) = false, want true", address)
		}
	}
	for _, address := range []string{"", strings.Repeat("a", 55) + ".onion", strings.Repeat("0", 56) + ".onion", strings.Repeat("A", 56) + ".onion"} {
		if isTorOnionAddress(address) {
			t.Errorf("isTorOnionAddress(%q) = true, want false", address)
		}
	}
}

func TestTorKeyImportAcceptsFilesAndArchivesSafely(t *testing.T) {
	var archive bytes.Buffer
	zipWriter := zip.NewWriter(&archive)
	for name, content := range map[string]string{
		"nested/hs_ed25519_secret_key": "secret-key",
		"hostname":                     "example.onion",
		"unexpected.txt":               "ignored",
	} {
		entry, err := zipWriter.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	files := make(map[string][]byte)
	if err := readTorKeyZip(archive.Bytes(), files); err != nil {
		t.Fatalf("read valid Tor key archive: %v", err)
	}
	if string(files["hs_ed25519_secret_key"]) != "secret-key" || string(files["hostname"]) != "example.onion" {
		t.Fatalf("archive files = %v", files)
	}
	if _, exists := files["unexpected.txt"]; exists {
		t.Fatal("unsupported archive member was imported")
	}
	if err := readTorKeyZip([]byte("not a zip"), make(map[string][]byte)); err == nil {
		t.Fatal("invalid archive was accepted")
	}
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		if !allowedTorKeyName(name) {
			t.Errorf("allowedTorKeyName(%q) = false", name)
		}
	}
	for _, name := range []string{"", "secret.key", "../hostname/.."} {
		if allowedTorKeyName(name) {
			t.Errorf("allowedTorKeyName(%q) = true", name)
		}
	}
}

func TestReadTorImportFilesParsesMultipartAndRejectsUnsupportedFiles(t *testing.T) {
	buildRequest := func(t *testing.T, filename, content string) *http.Request {
		t.Helper()
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		part, err := writer.CreateFormFile("keys", filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/", &body)
		request.Header.Set("Content-Type", writer.FormDataContentType())
		return request
	}

	files, err := readTorImportFiles(buildRequest(t, "hs_ed25519_public_key", "public-key"))
	if err != nil || string(files["hs_ed25519_public_key"]) != "public-key" {
		t.Fatalf("read multipart Tor key = %v, %v", files, err)
	}
	if _, err := readTorImportFiles(buildRequest(t, "unsupported.txt", "data")); err == nil {
		t.Fatal("unsupported multipart file was accepted")
	}
}

func TestOverlayPageActionsHandleInvalidAndConfirmedForms(t *testing.T) {
	server := &Server{
		config: &config.Config{Server: config.ServerSettings{
			AdminPath: "administration", Tor: config.DefaultTorConfig(), I2P: config.DefaultI2PConfig(),
		}},
		torManager: tor.NewManager(context.Background(), tor.Config{}, tor.Paths{Data: t.TempDir()}),
		i2pManager: i2p.NewManager(context.Background(), i2p.Config{}, i2p.Paths{}),
	}
	for _, test := range []struct {
		action string
		values url.Values
		want   string
	}{
		{action: "regenerate", values: url.Values{}, want: "confirm"},
		{action: "vanity_start", values: url.Values{"prefix": {"a"}, "workers": {"999999"}}, want: "vanity"},
		{action: "vanity_apply", values: url.Values{}, want: "confirm"},
		{action: "import", values: url.Values{}, want: "confirm"},
		{action: "unknown", values: url.Values{}, want: "action"},
	} {
		t.Run("tor_"+test.action, func(t *testing.T) {
			values := test.values
			values.Set("action", test.action)
			request := httptest.NewRequest(http.MethodPost, "/server/administration/network/tor", strings.NewReader(values.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			data := &overlayPageData{}
			server.handleTorPageAction(httptest.NewRecorder(), request, data)
			if !strings.Contains(strings.ToLower(data.Error), test.want) {
				t.Fatalf("Tor action %q error = %q; want text containing %q", test.action, data.Error, test.want)
			}
		})
	}
	for _, test := range []struct {
		action string
		values url.Values
		want   string
	}{
		{action: "save", values: url.Values{"virtual_port": {"invalid"}}, want: "whole number"},
		{action: "regenerate", values: url.Values{}, want: "confirm"},
		{action: "unknown", values: url.Values{}, want: "action"},
	} {
		t.Run("i2p_"+test.action, func(t *testing.T) {
			values := test.values
			values.Set("action", test.action)
			request := httptest.NewRequest(http.MethodPost, "/server/administration/network/i2p", strings.NewReader(values.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			data := &overlayPageData{}
			server.handleI2PPageAction(httptest.NewRecorder(), request, data)
			if !strings.Contains(strings.ToLower(data.Error), test.want) {
				t.Fatalf("I2P action %q error = %q; want text containing %q", test.action, data.Error, test.want)
			}
		})
	}
	if torCandidateExists(nil, strings.Repeat("a", 56)+".onion") {
		t.Fatal("Tor candidate lookup accepted an address without vanity state")
	}
}
