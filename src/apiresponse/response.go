// Package apiresponse implements the API response envelope defined by AI.md.
package apiresponse

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/webappsgo/tachyonci/src/common/i18n"
)

// APIResponse is the common JSON envelope returned by API endpoints.
type APIResponse struct {
	OK      bool   `json:"ok"`
	Data    any    `json:"data,omitempty"`
	Error   string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
	Details any    `json:"details,omitempty"`
}

// Success writes a successful API response.
func Success(w http.ResponseWriter, data any) {
	write(w, http.StatusOK, APIResponse{OK: true, Data: data})
}

// Error writes a failed API response with the standard HTTP status mapping.
func Error(w http.ResponseWriter, code, message string) {
	write(w, statusFor(code), APIResponse{OK: false, Error: code, Message: message})
}

// ErrorKey translates an error message while preserving its standard code.
func ErrorKey(w http.ResponseWriter, r *http.Request, code, key string) {
	Error(w, code, i18n.T(i18n.LangFromRequest(r), key))
}

// Write wraps legacy handler data in the standard envelope while preserving
// the handler's status code during incremental migrations.
func Write(w http.ResponseWriter, status int, value any) {
	if status == http.StatusNoContent || status == http.StatusNotModified {
		w.WriteHeader(status)
		return
	}
	switch payload := value.(type) {
	case map[string]string:
		converted := make(map[string]any, len(payload))
		for key, item := range payload {
			converted[key] = item
		}
		value = converted
	}
	if payload, ok := value.(map[string]any); ok {
		if legacyError, hasError := payload["error"].(string); hasError {
			message, _ := payload["message"].(string)
			if message == "" {
				message = legacyError
			}
			code := codeForStatus(status)
			if isStandardCode(legacyError) {
				code = legacyError
			}
			if known, ok := payload["code"].(string); ok && known != "" {
				code = known
			}
			if details, ok := payload["details"]; ok {
				write(w, status, APIResponse{OK: false, Error: code, Message: message, Details: details})
				return
			}
			ErrorWithStatus(w, status, code, message)
			return
		}
		if data, exists := payload["data"]; exists {
			value = data
		}
	}
	write(w, status, APIResponse{OK: true, Data: value})
}

func isStandardCode(code string) bool {
	switch code {
	case "BAD_REQUEST", "VALIDATION_FAILED", "UNAUTHORIZED", "TOKEN_EXPIRED", "TOKEN_INVALID", "2FA_REQUIRED", "2FA_INVALID", "FORBIDDEN", "CSRF_FAILED", "ACCOUNT_LOCKED", "NOT_FOUND", "METHOD_NOT_ALLOWED", "CONFLICT", "RATE_LIMITED", "SERVER_ERROR", "MAINTENANCE":
		return true
	default:
		return false
	}
}

// ErrorWithStatus writes a standardized error using a caller-selected status.
func ErrorWithStatus(w http.ResponseWriter, status int, code, message string) {
	write(w, status, APIResponse{OK: false, Error: code, Message: message})
}

// ErrorForStatus writes an error using the standard code for the HTTP status.
func ErrorForStatus(w http.ResponseWriter, status int, message string) {
	ErrorWithStatus(w, status, codeForStatus(status), message)
}

// ErrorForStatusKey translates an error message key using the request language.
func ErrorForStatusKey(w http.ResponseWriter, r *http.Request, status int, key string) {
	ErrorForStatus(w, status, i18n.T(i18n.LangFromRequest(r), key))
}

// ErrorWithStatusKey translates an error message while preserving its code.
func ErrorWithStatusKey(w http.ResponseWriter, r *http.Request, status int, code, key string) {
	ErrorWithStatus(w, status, code, i18n.T(i18n.LangFromRequest(r), key))
}

// ErrorWithDetails writes a standardized error with structured context.
func ErrorWithDetails(w http.ResponseWriter, code, message string, details any) {
	write(w, statusFor(code), APIResponse{OK: false, Error: code, Message: message, Details: details})
}

// ErrorWithStatusDetails writes a standardized error with a caller-selected
// status and structured context.
func ErrorWithStatusDetails(w http.ResponseWriter, status int, code, message string, details any) {
	write(w, status, APIResponse{OK: false, Error: code, Message: message, Details: details})
}

func write(w http.ResponseWriter, status int, response APIResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("apiresponse: failed to encode JSON response: %v", err)
	}
}

func statusFor(code string) int {
	switch code {
	case "BAD_REQUEST", "VALIDATION_FAILED":
		return http.StatusBadRequest
	case "UNAUTHORIZED", "TOKEN_EXPIRED", "TOKEN_INVALID", "2FA_REQUIRED", "2FA_INVALID":
		return http.StatusUnauthorized
	case "FORBIDDEN", "CSRF_FAILED", "ACCOUNT_LOCKED":
		return http.StatusForbidden
	case "NOT_FOUND":
		return http.StatusNotFound
	case "METHOD_NOT_ALLOWED":
		return http.StatusMethodNotAllowed
	case "CONFLICT":
		return http.StatusConflict
	case "RATE_LIMITED":
		return http.StatusTooManyRequests
	case "MAINTENANCE":
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

func codeForStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "BAD_REQUEST"
	case http.StatusUnauthorized:
		return "UNAUTHORIZED"
	case http.StatusForbidden:
		return "FORBIDDEN"
	case http.StatusNotFound:
		return "NOT_FOUND"
	case http.StatusMethodNotAllowed:
		return "METHOD_NOT_ALLOWED"
	case http.StatusConflict:
		return "CONFLICT"
	case http.StatusTooManyRequests:
		return "RATE_LIMITED"
	case http.StatusServiceUnavailable:
		return "MAINTENANCE"
	default:
		return "SERVER_ERROR"
	}
}
