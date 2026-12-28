package apiresponse

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWriteWrapsSuccessAndLegacyError(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		value      any
		wantStatus int
		wantOK     bool
		wantError  string
		wantData   any
		wantDetail bool
	}{
		{name: "success", status: http.StatusCreated, value: map[string]any{"id": 7}, wantStatus: http.StatusCreated, wantOK: true, wantData: map[string]any{"id": float64(7)}},
		{name: "existing data wrapper", status: http.StatusOK, value: map[string]any{"data": "item"}, wantStatus: http.StatusOK, wantOK: true, wantData: "item"},
		{name: "bad request", status: http.StatusBadRequest, value: map[string]any{"error": "bad input"}, wantStatus: http.StatusBadRequest, wantError: "BAD_REQUEST"},
		{name: "server error", status: http.StatusInternalServerError, value: map[string]any{"error": "failed"}, wantStatus: http.StatusInternalServerError, wantError: "SERVER_ERROR"},
		{name: "structured validation error", status: http.StatusBadRequest, value: map[string]any{"error": "invalid email", "code": "VALIDATION_FAILED", "details": map[string]string{"field": "email"}}, wantStatus: http.StatusBadRequest, wantError: "VALIDATION_FAILED", wantDetail: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			Write(recorder, tc.status, tc.value)
			if recorder.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, tc.wantStatus)
			}
			var got APIResponse
			if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if got.OK != tc.wantOK || got.Error != tc.wantError {
				t.Fatalf("response = %#v, want ok=%t error=%q", got, tc.wantOK, tc.wantError)
			}
			if (got.Details != nil) != tc.wantDetail {
				t.Fatalf("response details = %v, want present=%t", got.Details, tc.wantDetail)
			}
			if tc.wantData != nil && got.Data == nil {
				t.Fatalf("response data = nil, want %v", tc.wantData)
			}
		})
	}
}

func TestErrorMapsStandardCodes(t *testing.T) {
	for code, status := range map[string]int{"BAD_REQUEST": 400, "UNAUTHORIZED": 401, "FORBIDDEN": 403, "CSRF_FAILED": 403, "NOT_FOUND": 404, "METHOD_NOT_ALLOWED": 405, "CONFLICT": 409, "RATE_LIMITED": 429, "MAINTENANCE": 503, "UNKNOWN": 500} {
		recorder := httptest.NewRecorder()
		Error(recorder, code, "message")
		if recorder.Code != status {
			t.Errorf("Error(%q) status = %d, want %d", code, recorder.Code, status)
		}
	}
}

func TestErrorForStatusKeyUsesRequestLanguage(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/test?lang=fr", nil)
	recorder := httptest.NewRecorder()
	ErrorForStatusKey(recorder, request, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusMethodNotAllowed)
	}
	var got APIResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.Message != "Méthode non autorisée." {
		t.Fatalf("localized message = %q", got.Message)
	}
}

func TestErrorWithStatusKeyPreservesCodeAndUsesRequestLanguage(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/test?lang=fr", nil)
	recorder := httptest.NewRecorder()
	ErrorWithStatusKey(recorder, request, http.StatusNotFound, "NOT_FOUND", "errors.notification_config_not_found")
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNotFound)
	}
	var got APIResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.Error != "NOT_FOUND" || got.Message != "La configuration de notification est introuvable." {
		t.Fatalf("localized response = %#v", got)
	}
}

func TestErrorKeyUsesRequestLanguageAndCodeStatus(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/test?lang=fr", nil)
	recorder := httptest.NewRecorder()
	ErrorKey(recorder, request, "VALIDATION_FAILED", "errors.vanity_candidate_invalid")
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}
	var got APIResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.Error != "VALIDATION_FAILED" || got.Message != "L’adresse doit correspondre à une adresse candidate générée pour le service onion." {
		t.Fatalf("localized response = %#v", got)
	}
}
