package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestURLNormalizeCollapsesDuplicateSlashesAndPreservesMethodSemantics(t *testing.T) {
	handler := URLNormalizeMiddleware(PathSecurityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(r.URL.Path))
	})))
	for _, test := range []struct {
		name, method, target string
		status               int
		location, body       string
	}{
		{name: "duplicate slash path", method: http.MethodGet, target: "//api///v1//users", status: http.StatusOK, body: "/api/v1/users"},
		{name: "repeated root slashes", method: http.MethodGet, target: "///", status: http.StatusOK, body: "/"},
		{name: "get trailing slash", method: http.MethodGet, target: "/users/?q=term", status: http.StatusMovedPermanently, location: "/users?q=term"},
		{name: "post trailing slash", method: http.MethodPost, target: "/users/", status: http.StatusPermanentRedirect, location: "/users"},
		{name: "explicit file path", method: http.MethodGet, target: "/assets/app.js", status: http.StatusOK, body: "/assets/app.js"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.target, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
			if test.location != "" && response.Header().Get("Location") != test.location {
				t.Errorf("Location = %q, want %q", response.Header().Get("Location"), test.location)
			}
			if test.body != "" && response.Body.String() != test.body {
				t.Errorf("body = %q, want %q", response.Body.String(), test.body)
			}
		})
	}
}

func TestPathSecurityRejectsEncodedAndDecodedTraversal(t *testing.T) {
	handler := PathSecurityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for _, target := range []string{"/static/../server/admin", "/api/v1/files/..%2F..%2Fetc/passwd", "/server/admin/....//secret"} {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("path %q status = %d, want %d", target, response.Code, http.StatusBadRequest)
		}
	}
}

func TestRequestIDMiddlewareValidatesAndGeneratesUUIDv4(t *testing.T) {
	handler := RequestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := RequestIDFromRequest(r); got != r.Header.Get("X-Request-ID") {
			t.Errorf("context request ID = %q, header = %q", got, r.Header.Get("X-Request-ID"))
		}
	}))
	for _, provided := range []string{"", "malformed", "550e8400-e29b-41d4-a716-446655440000"} {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		if provided != "" {
			request.Header.Set("X-Request-ID", provided)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		got := response.Header().Get("X-Request-ID")
		if !requestIDPattern.MatchString(got) {
			t.Errorf("request ID %q is not a UUID v4", got)
		}
		if provided == "malformed" && strings.Contains(got, "malformed") {
			t.Errorf("invalid request ID was preserved: %q", got)
		}
		if provided == "550e8400-e29b-41d4-a716-446655440000" && got != provided {
			t.Errorf("valid request ID = %q, want %q", got, provided)
		}
	}
}
