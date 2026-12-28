package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPasskeySetupPageUsesRequestedLocale(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatalf("NewTemplateRenderer() error = %v", err)
	}
	data := passkeySetupPageData{
		PageData: PageData{
			Title: "Configurer une clé d’accès", Lang: "fr", Dir: "ltr", SiteName: "TachyonCI", Theme: "dark",
			AdminPath: "admin", APIVersion: "v1", User: &UserContext{Username: "admin", IsAdmin: true},
		},
		Stage: "start",
	}
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "auth/passkey_setup.tmpl", data); err != nil {
		t.Fatalf("render passkey setup page: %v", err)
	}
	body := response.Body.String()
	for _, want := range []string{"Configurer une clé d’accès", "Confirmez votre mot de passe actuel", "Mot de passe actuel", "Nom de la clé d’accès"} {
		if !strings.Contains(body, want) {
			t.Errorf("localized passkey setup page missing %q", want)
		}
	}
}

func TestPasskeySetupAPIErrorUsesRequestedLocale(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/profile/security/passkey/setup?lang=fr", nil)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	(&Server{}).writePasskeyError(response, request, "admin", "setup_error_register", "")
	if response.Code != http.StatusBadRequest {
		t.Fatalf("passkey setup error status = %d, want %d", response.Code, http.StatusBadRequest)
	}
	if !strings.Contains(response.Body.String(), "Impossible d’enregistrer la clé d’accès.") {
		t.Fatalf("passkey setup error is not localized: %s", response.Body.String())
	}
}

func TestPasskeyAPIErrorUsesRequestedLocale(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/passkey/login?lang=fr", nil)
	response := httptest.NewRecorder()
	writePasskeyAPIError(response, request, http.StatusBadRequest, "response_invalid")
	if response.Code != http.StatusBadRequest {
		t.Fatalf("passkey API error status = %d, want %d", response.Code, http.StatusBadRequest)
	}
	if !strings.Contains(response.Body.String(), "La réponse de la clé d’accès est invalide.") {
		t.Fatalf("passkey API error is not localized: %s", response.Body.String())
	}
}
