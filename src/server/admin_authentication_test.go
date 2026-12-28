package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestAdminAuthenticationSettingsAPIGetOmitsProviderSecrets(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "operator", Role: "admin"}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/auth", nil)
	request = request.WithContext(admin.WithContext(context.Background(), account))
	response := httptest.NewRecorder()
	srv.handleAdminAuthenticationSettingsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET status = %d: %s", response.Code, response.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	encoded := response.Body.String()
	for _, forbidden := range []string{"client_secret", "private_key", "password_hash", "secret"} {
		if strings.Contains(encoded, forbidden) {
			t.Errorf("authentication settings response contains provider secret field %q", forbidden)
		}
	}
	settings, ok := body["data"].(map[string]any)["settings"].(map[string]any)
	if !ok || settings["providers"] == nil || settings["security"] == nil || settings["session"] == nil {
		t.Fatalf("GET omitted required settings groups: %#v", body)
	}
}

func TestDecodeAuthenticationSettingsPatchRequiresKnownNonNullFields(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{name: "partial update", body: `{"security":{"password":{"min_length":12}}}`, want: true},
		{name: "unknown key", body: `{"security":{"password":{"unknown":true}}}`},
		{name: "null value", body: `{"security":{"mfa":null}}`},
		{name: "empty patch", body: `{}`},
		{name: "multiple values", body: `{"session":{}} {}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest("PATCH", "/", strings.NewReader(test.body))
			_, err := decodeAuthenticationSettingsPatch(httptest.NewRecorder(), request)
			if (err == nil) != test.want {
				t.Fatalf("decode error = %v, want success %t", err, test.want)
			}
		})
	}
}

func TestAdminMFARequirementCountsOnlyAllowedFactors(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{
		MFA: config.MFAConfig{Enabled: true, Methods: []string{"passkey"}},
	}}}
	status := admin.SecurityStatus{TOTPEnabled: true}
	if srv.adminHasAllowedMFAFactor(status) {
		t.Fatal("TOTP counted although policy allows only passkeys")
	}
	status.Passkeys = []admin.PasskeySummary{{ID: "registered", Enabled: true}}
	if !srv.adminHasAllowedMFAFactor(status) {
		t.Fatal("registered allowed passkey did not satisfy the requirement")
	}
	srv.config.Server.MFA.Methods = []string{"totp"}
	status.Passkeys = nil
	if !srv.adminHasAllowedMFAFactor(status) {
		t.Fatal("verified allowed TOTP did not satisfy the requirement")
	}
}

func TestAdminMFAAllowedMethodsRejectUnlistedEnrollment(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{
		MFA: config.MFAConfig{Enabled: false, Methods: []string{"totp"}},
	}}}
	if !srv.adminMFAAllows("totp") {
		t.Fatal("listed TOTP method was rejected")
	}
	if srv.adminMFAAllows("passkey") {
		t.Fatal("unlisted passkey method was allowed")
	}
}
