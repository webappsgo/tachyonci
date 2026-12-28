package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
)

func TestDatabaseSettingsRequestPreservesOmittedAndEmptySecrets(t *testing.T) {
	for _, test := range []struct {
		name        string
		body        string
		wantSecret  bool
		wantCleared bool
	}{
		{name: "omitted", body: `{"driver":"postgres"}`},
		{name: "empty", body: `{"driver":"postgres","password":""}`},
		{name: "clear with null", body: `{"driver":"postgres","password":null}`, wantSecret: true, wantCleared: true},
		{name: "replace", body: `{"driver":"postgres","password":"replacement"}`, wantSecret: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(test.body))
			response := httptest.NewRecorder()
			_, password, _, _, err := parseDatabaseSettingsRequest(response, request)
			if err != nil {
				t.Fatalf("parseDatabaseSettingsRequest() error = %v", err)
			}
			if (password != nil) != test.wantSecret {
				t.Fatalf("password patch = %v, want present %t", password, test.wantSecret)
			}
			if test.wantCleared && *password != "" {
				t.Fatalf("null password patch = %q, want empty clear value", *password)
			}
			if test.name == "replace" && *password != "replacement" {
				t.Fatalf("replacement password = %q", *password)
			}
		})
	}
}

func TestDatabaseSettingsRequestRejectsMalformedAndUnsupportedValues(t *testing.T) {
	for _, body := range []string{
		``, `[]`, `null`, `{"driver":"sqlite"} {}`,
		`{"driver":"sqlite","unknown":"value"}`,
		`{"driver":1}`, `{"driver":"sqlite","port":0}`,
		`{"driver":"sqlite","port":65536}`,
		`{"driver":"sqlite","password":false}`,
		`{"driver":"sqlite","token":[]}`,
	} {
		t.Run(body, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body))
			response := httptest.NewRecorder()
			if _, _, _, _, err := parseDatabaseSettingsRequest(response, request); err == nil {
				t.Fatalf("parseDatabaseSettingsRequest(%q) succeeded, want validation error", body)
			}
		})
	}

	request := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"driver":"sqlite"}`+strings.Repeat(" ", 16*1024)))
	response := httptest.NewRecorder()
	if _, _, _, _, err := parseDatabaseSettingsRequest(response, request); err == nil {
		t.Fatal("oversized database settings body was accepted")
	}
}

func TestAdminDatabaseSettingsPageTestsConnectionAndRejectsExpiredCSRF(t *testing.T) {
	server := newRouterIntegrationServer(t)
	server.config.Database = config.DatabaseConfig{Type: "sqlite", Driver: "sqlite", DSN: ":memory:"}
	account := &UserContext{ID: 1, Username: "operator", IsAdmin: true}

	invalid := url.Values{"action": {"test"}, "driver": {"sqlite"}, "csrf_token": {"invalid"}}
	invalidRequest := httptest.NewRequest(http.MethodPost, "/server/administration/database", strings.NewReader(invalid.Encode()))
	invalidRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidResponse := httptest.NewRecorder()
	server.handleAdminDatabaseSettingsPage(invalidResponse, invalidRequest, account)
	if invalidResponse.Code != http.StatusOK || !strings.Contains(invalidResponse.Body.String(), "The form expired.") {
		t.Fatalf("expired database settings form = %d %s", invalidResponse.Code, invalidResponse.Body.String())
	}

	token, err := server.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	valid := url.Values{"action": {"test"}, "driver": {"sqlite"}, "csrf_token": {token}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/database", strings.NewReader(valid.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	server.handleAdminDatabaseSettingsPage(response, request, account)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Database connection succeeded. No settings were saved.") {
		t.Fatalf("SQLite connection test = %d %s", response.Code, response.Body.String())
	}
}

func TestDatabasePageSecretAndSafeValidationHelpers(t *testing.T) {
	for _, test := range []struct {
		name      string
		values    url.Values
		wantValue string
		wantNil   bool
	}{
		{name: "omitted", values: url.Values{}, wantNil: true},
		{name: "empty", values: url.Values{"password": {""}}, wantNil: true},
		{name: "provided", values: url.Values{"password": {"secret"}}, wantValue: "secret"},
		{name: "cleared", values: url.Values{"clear_password": {"1"}}, wantValue: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(test.values.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if err := request.ParseForm(); err != nil {
				t.Fatal(err)
			}
			got := databasePageSecret(request, "password", "clear_password")
			if (got == nil) != test.wantNil || got != nil && *got != test.wantValue {
				t.Fatalf("databasePageSecret() = %v, want %q (nil=%t)", got, test.wantValue, test.wantNil)
			}
		})
	}
	if got := databaseSafeValidationError(errors.New("driver: unsupported value")); got != "driver: unsupported value" {
		t.Fatalf("safe validation error = %q", got)
	}
	if got := databaseSafeValidationError(errors.New("unsupported settings")); got != "Database settings are invalid." {
		t.Fatalf("safe fallback validation error = %q", got)
	}
	// trufflehog:ignore
	if got := safeDatabaseURL("postgres://db-user:secret@db.example.test/app"); strings.Contains(got, "secret") || !strings.Contains(got, "db.example.test") { // trufflehog:ignore
		t.Fatalf("safe database URL = %q", got)
	}
	// trufflehog:ignore
	if !hasDatabaseURLCredentials("postgres://db-user:secret@db.example.test/app") || hasDatabaseURLCredentials("not a URL") { // trufflehog:ignore
		t.Fatal("database URL credential detection did not distinguish credentials from invalid URLs")
	}
}

func TestAdminDatabaseSettingsAPIValidatesSavesAndTestsConnection(t *testing.T) {
	server := newRouterIntegrationServer(t)
	server.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(server.db), &audit.Config{Enabled: true})
	server.config.EncryptionKey = "01234567890123456789012345678901"
	server.config.Database = config.DatabaseConfig{Type: "sqlite", Driver: "sqlite", DSN: ":memory:"}
	actor := &admin.Account{ID: 1, Username: "database-operator"}

	invalid := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"driver":"sqlite","unknown":"value"}`))
	invalidResponse := httptest.NewRecorder()
	server.handleAdminDatabaseSettingsAPI(invalidResponse, invalid.WithContext(admin.WithContext(invalid.Context(), actor)))
	if invalidResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid database settings status = %d body=%s", invalidResponse.Code, invalidResponse.Body.String())
	}
	failedConnection := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"driver":"postgres"}`))
	failedConnectionResponse := httptest.NewRecorder()
	server.handleAdminDatabaseSettingsAPI(failedConnectionResponse, failedConnection)
	if failedConnectionResponse.Code != http.StatusUnprocessableEntity || strings.Contains(failedConnectionResponse.Body.String(), "password") {
		t.Fatalf("invalid connection test = %d body=%s", failedConnectionResponse.Code, failedConnectionResponse.Body.String())
	}

	valid := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"driver":"sqlite","password":"Database-Password-123!"}`))
	valid = valid.WithContext(admin.WithContext(valid.Context(), actor))
	validResponse := httptest.NewRecorder()
	server.handleAdminDatabaseSettingsAPI(validResponse, valid)
	if validResponse.Code != http.StatusOK || strings.Contains(validResponse.Body.String(), "Database-Password-123!") {
		t.Fatalf("database settings save = %d body=%s", validResponse.Code, validResponse.Body.String())
	}
	secretFile, err := os.ReadFile(filepath.Join(paths.ConfigDir(), "secrets.yml"))
	if err != nil || strings.Contains(string(secretFile), "Database-Password-123!") {
		t.Fatalf("saved database secret file contains plaintext: err=%v", err)
	}
	var savedAudit int
	if err := server.db.QueryRow(context.Background(), "SELECT COUNT(*) FROM audit_log WHERE action = ? AND username = ? AND details LIKE ?", "config.updated", actor.Username, "%db.password%").Scan(&savedAudit); err != nil || savedAudit != 1 {
		t.Fatalf("database settings audit count = %d err=%v; want 1", savedAudit, err)
	}

	databasePath := filepath.Join(paths.DatabaseDir(), "server.db")
	if err := os.MkdirAll(filepath.Dir(databasePath), 0o700); err != nil {
		t.Fatal(err)
	}
	sqlDB, err := (&database.SQLiteDriver{}).Connect(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	testRequest := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"driver":"sqlite"}`))
	testResponse := httptest.NewRecorder()
	server.handleAdminDatabaseSettingsAPI(testResponse, testRequest)
	if testResponse.Code != http.StatusOK {
		t.Fatalf("SQLite connection test = %d body=%s", testResponse.Code, testResponse.Body.String())
	}
	var testResult struct {
		Data map[string]bool `json:"data"`
	}
	if err := json.Unmarshal(testResponse.Body.Bytes(), &testResult); err != nil || !testResult.Data["ok"] {
		t.Fatalf("SQLite test response = %+v err=%v", testResult, err)
	}

	methodRequest := httptest.NewRequest(http.MethodDelete, "/", nil)
	methodResponse := httptest.NewRecorder()
	server.handleAdminDatabaseSettingsAPI(methodResponse, methodRequest)
	if methodResponse.Code != http.StatusMethodNotAllowed || methodResponse.Header().Get("Allow") != "PUT, POST" {
		t.Fatalf("unsupported database API method = %d Allow=%q", methodResponse.Code, methodResponse.Header().Get("Allow"))
	}
}

func TestAdminDatabaseSettingsPageHidesCredentialValues(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		config: &config.Config{
			EncryptionKey: "unused-test-key",
			Database: config.DatabaseConfig{
				// trufflehog:ignore
				Type: "postgres", URL: "postgres://db-user:db-url-secret@db.example.test/app", // trufflehog:ignore
				Username: "db-user", Password: "db-password-secret", Token: "libsql-token-secret",
			},
			Server: config.ServerSettings{AdminPath: "administration"},
		},
		csrfManager: NewCSRFManager(), templateRenderer: renderer,
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/database", nil)
	response := httptest.NewRecorder()
	server.handleAdminDatabaseSettingsPage(response, request, &UserContext{ID: 1, Username: "operator", IsAdmin: true})
	if response.Code != http.StatusOK {
		t.Fatalf("database settings page status = %d, body=%s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, secret := range []string{"db-url-secret", "db-password-secret", "libsql-token-secret"} {
		if strings.Contains(body, secret) {
			t.Errorf("database settings page exposed secret %q", secret)
		}
	}
	for _, expected := range []string{"name=\"csrf_token\"", "Test Connection", "restart"} {
		if !strings.Contains(body, expected) {
			t.Errorf("database settings page missing %q", expected)
		}
	}
}
