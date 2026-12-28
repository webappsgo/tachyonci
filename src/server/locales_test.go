package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocaleHandlerServesOnlyEmbeddedLocales(t *testing.T) {
	server := &Server{}
	request := httptest.NewRequest("GET", "/locales/fr.json", nil)
	recorder := httptest.NewRecorder()
	server.handleLocale(recorder, request)
	var response struct {
		Meta struct {
			Language string `json:"language"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != 200 || recorder.Header().Get("Content-Type") != "application/json; charset=utf-8" || response.Meta.Language != "fr" {
		t.Fatalf("French locale response = %d %q %s", recorder.Code, recorder.Header().Get("Content-Type"), recorder.Body.String())
	}

	request = httptest.NewRequest("GET", "/locales/unknown.json", nil)
	recorder = httptest.NewRecorder()
	server.handleLocale(recorder, request)
	if recorder.Code != 404 {
		t.Fatalf("unsupported locale response = %d, want 404", recorder.Code)
	}

	request = httptest.NewRequest("POST", "/locales/fr.json?lang=fr", nil)
	recorder = httptest.NewRecorder()
	server.handleLocale(recorder, request)
	if recorder.Code != 405 || recorder.Header().Get("Allow") != "GET" {
		t.Fatalf("unsupported method response = %d Allow %q", recorder.Code, recorder.Header().Get("Allow"))
	}
	if !strings.Contains(recorder.Body.String(), "Méthode non autorisée.") {
		t.Fatalf("unsupported method error is not localized: %s", recorder.Body.String())
	}
}

func TestLocalizedAPIErrorUsesRequestedLocale(t *testing.T) {
	request := httptest.NewRequest("POST", "/api/v1/test?lang=fr", nil)
	response := httptest.NewRecorder()
	localizedAPIError(response, request, 400, "errors.deletion_request_invalid")
	if response.Code != 400 {
		t.Fatalf("localized API error status = %d, want 400", response.Code)
	}
	if !strings.Contains(response.Body.String(), "La demande de suppression est invalide.") {
		t.Fatalf("API error is not localized: %s", response.Body.String())
	}
}

func TestCSRFErrorUsesRequestedLocale(t *testing.T) {
	server := &Server{csrfManager: NewCSRFManager()}
	request := httptest.NewRequest("POST", "/server/action", nil)
	request.Header.Set("Accept-Language", "fr")
	recorder := httptest.NewRecorder()
	server.CSRFMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(recorder, request)
	if recorder.Code != 403 || !strings.Contains(recorder.Body.String(), "La validation du jeton CSRF a échoué.") {
		t.Fatalf("localized CSRF error = %d %s", recorder.Code, recorder.Body.String())
	}
}
