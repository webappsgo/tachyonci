package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestPasswordForgotPageUsesRequestedLocale(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.Email.Enabled = true
	request := httptest.NewRequest("GET", "/server/auth/password/forgot?lang=fr", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	for _, expected := range []string{"Réinitialisez votre mot de passe", "Saisissez l’adresse e-mail de votre compte", "Adresse e-mail", "Envoyer les instructions de réinitialisation", "Se connecter"} {
		if response.Code != 200 || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("password recovery page missing %q (status %d)", expected, response.Code)
		}
	}
}

func TestPasswordResetPageUsesRequestedLocale(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	request := httptest.NewRequest("GET", "/server/auth/password/reset/invalid?lang=fr", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	for _, expected := range []string{"Ce lien de réinitialisation est invalide ou expiré."} {
		if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("password reset page missing %q (status %d)", expected, response.Code)
		}
	}
}

func TestActivationAndEmailVerificationPagesUseRequestedLocale(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	for _, page := range []struct {
		path     string
		expected []string
	}{
		{path: "/server/auth/activate/invalid?lang=fr", expected: []string{"Activez votre compte", "Ce lien d’activation est invalide ou expiré."}},
		{path: "/server/auth/verify/invalid?lang=fr", expected: []string{"Vérification de l’adresse e-mail", "Ce lien de vérification est invalide ou expiré."}},
	} {
		request := httptest.NewRequest("GET", page.path, nil)
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		for _, expected := range page.expected {
			if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), expected) {
				t.Fatalf("auth lifecycle page %s missing %q (status %d)", page.path, expected, response.Code)
			}
		}
	}
}

func TestUsernameForgotPageUsesRequestedLocale(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.Email.Enabled = true
	request := httptest.NewRequest(http.MethodGet, "/server/auth/username/forgot?lang=fr", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	for _, expected := range []string{"Récupérez votre nom d’utilisateur", "Saisissez l’adresse e-mail de votre compte", "Envoyer le rappel du nom d’utilisateur", "Retour à la connexion"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("username recovery page missing %q (status %d)", expected, response.Code)
		}
	}
}

func TestDecodeLifecycleJSONRejectsUnknownAndTrailingValues(t *testing.T) {
	for _, body := range []string{
		`{"email":"user@example.test","unexpected":true}`,
		`{"email":"user@example.test"}{"email":"other@example.test"}`,
	} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest("POST", "/api/v1/server/auth/password/forgot", strings.NewReader(body))
		var target struct {
			Email string `json:"email"`
		}
		if decodeLifecycleJSON(recorder, request, &target) {
			t.Fatalf("decodeLifecycleJSON accepted %q", body)
		}
		if recorder.Code != 400 {
			t.Fatalf("decodeLifecycleJSON status = %d, want 400", recorder.Code)
		}
	}
}

func TestAuthLifecycleBaseURLUsesAllowedDomainOrRequest(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{TLSEnabled: true, HTTPSPort: 443}}}
	expectedFallback, fallbackResolved := server.BuildStartupURL("/")
	if fallbackResolved {
		expectedFallback = strings.TrimSuffix(expectedFallback, "/")
	}
	if got := server.authLifecycleBaseURL(); got != expectedFallback {
		t.Fatalf("authLifecycleBaseURL() = %q, want configured startup fallback %q", got, expectedFallback)
	}
	server.config.Server.URLDomains = []string{"tachyonci.example.com", "request.example.com"}
	if got := server.authLifecycleBaseURL(); got != "https://tachyonci.example.com" {
		t.Fatalf("authLifecycleBaseURL() with allowed domain = %q", got)
	}
	server.config.Server.URLDomains = nil
	request := httptest.NewRequest("POST", "https://request.example.com/server/auth", nil)
	if got := server.authLifecycleBaseURL(request); got != "https://request.example.com" {
		t.Fatalf("authLifecycleBaseURL(request) = %q", got)
	}
	server.config.Server.BaseURL = "/edge"
	if got := server.authLifecycleBaseURL(request); got != "https://request.example.com/edge" {
		t.Fatalf("authLifecycleBaseURL(request) omitted the configured prefix: %q", got)
	}
}
