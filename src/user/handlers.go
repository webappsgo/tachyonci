package user

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/apiresponse"
)

// Handler handles HTTP requests for users
type Handler struct {
	service     *Service
	authManager *AuthManager
	notify      func(context.Context, int, string)
}

func (h *Handler) APITokens(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		tokens, err := h.service.ListAPITokens(r.Context(), user.ID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_operation_failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": tokens})
	case http.MethodPost:
		var req CreateAPITokenRequest
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
			return
		}
		token, err := h.service.CreateAPIToken(r.Context(), user.ID, req)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.token_request_invalid")
			return
		}
		if h.notify != nil {
			h.notify(r.Context(), user.ID, "api_token_created")
		}
		writeJSON(w, http.StatusCreated, map[string]any{"data": token})
	default:
		w.Header().Set("Allow", "GET, POST")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (h *Handler) APIToken(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	id, err := strconv.ParseInt(lastPathSegment(r.URL.Path), 10, 64)
	if err != nil || id < 1 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.token_id_invalid")
		return
	}
	switch r.Method {
	case http.MethodGet:
		token, err := h.service.GetAPIToken(r.Context(), user.ID, id)
		if errors.Is(err, ErrInvalidAPIToken) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.token_not_found")
			return
		}
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_operation_failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": token})
	case http.MethodDelete:
		err := h.service.RevokeAPIToken(r.Context(), user.ID, id)
		if errors.Is(err, ErrInvalidAPIToken) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.token_not_found")
			return
		}
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_operation_failed")
			return
		}
		if h.notify != nil {
			h.notify(r.Context(), user.ID, "api_token_revoked")
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, DELETE")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (h *Handler) SetNotificationHandler(notify func(context.Context, int, string)) {
	h.notify = notify
}

// NewHandler creates a new user handler
func NewHandler(service *Service, authManager *AuthManager) *Handler {
	if service != nil && service.repo != nil && authManager != nil {
		authManager.SetSessionDatabase(service.repo.db)
	}
	return &Handler{
		service:     service,
		authManager: authManager,
	}
}

// Register handles user registration
func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	var req CreateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}

	user, err := h.service.Register(r.Context(), &req)
	if err != nil {
		status := http.StatusInternalServerError
		switch err {
		case ErrUserExists, ErrEmailExists:
			status = http.StatusConflict
		case ErrInvalidUsername, ErrInvalidEmail, ErrPasswordTooShort:
			status = http.StatusBadRequest
		}
		key := "errors.user_operation_failed"
		switch status {
		case http.StatusConflict:
			key = "errors.user_already_exists"
		case http.StatusBadRequest:
			key = "errors.user_details_invalid"
		}
		apiresponse.ErrorForStatusKey(w, r, status, key)
		return
	}

	// Generate JWT token
	token, err := h.authManager.GenerateSessionTokenWithMetadata(r.Context(), user, r.RemoteAddr, r.UserAgent(), "local")
	if err != nil {
		log.Printf("create user registration session for account %d: %v", user.ID, err)
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.token_generation_failed")
		return
	}

	writeJSON(w, http.StatusCreated, LoginResponse{
		User:  user,
		Token: token,
	})
}

// Login handles user login
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}

	user, err := h.service.Login(r.Context(), &req)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrInvalidCredentials) {
			status = http.StatusUnauthorized
		} else if errors.Is(err, ErrLoginLocked) {
			status = http.StatusTooManyRequests
		}
		key := "errors.user_operation_failed"
		if errors.Is(err, ErrInvalidCredentials) {
			key = "errors.credentials_invalid"
		} else if errors.Is(err, ErrLoginLocked) {
			key = "errors.authentication_attempts_limited"
		}
		apiresponse.ErrorForStatusKey(w, r, status, key)
		return
	}

	// Generate JWT token
	token, err := h.authManager.GenerateLoginTokenWithMetadata(r.Context(), user, r.RemoteAddr, r.UserAgent(), "local")
	if err != nil {
		log.Printf("create user login session for account %d: %v", user.ID, err)
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.token_generation_failed")
		return
	}

	writeJSON(w, http.StatusOK, LoginResponse{
		User:  user,
		Token: token,
	})
}

// GetMe handles getting current user
func (h *Handler) GetMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	user := GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	writeJSON(w, http.StatusOK, user)
}

// UpdateMe updates the authenticated caller's profile without accepting a user ID.
func (h *Handler) UpdateMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", http.MethodPatch)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	currentUser := GetUserFromContext(r.Context())
	if currentUser == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	var req UpdateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}
	if req.Email != "" || req.Password != "" {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "errors.user_security_settings_required")
		return
	}
	user, err := h.service.Update(r.Context(), currentUser.ID, &req)
	if err != nil {
		status := http.StatusInternalServerError
		switch err {
		case ErrUserNotFound:
			status = http.StatusNotFound
		case ErrPasswordTooShort, ErrInvalidEmail:
			status = http.StatusBadRequest
		}
		key := "errors.user_operation_failed"
		switch status {
		case http.StatusNotFound:
			key = "errors.user_not_found"
		case http.StatusBadRequest:
			key = "errors.user_details_invalid"
		}
		apiresponse.ErrorForStatusKey(w, r, status, key)
		return
	}
	writeJSON(w, http.StatusOK, user)
}

// GetUser handles getting a user by ID
func (h *Handler) GetUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	// Extract the resource ID independently of the configured API version.
	idStr := lastPathSegment(r.URL.Path)
	id, err := strconv.Atoi(idStr)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.user_id_invalid")
		return
	}
	currentUser := GetUserFromContext(r.Context())
	if currentUser == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if currentUser.ID != id && !currentUser.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.forbidden")
		return
	}

	user, err := h.service.GetByID(r.Context(), id)
	if err != nil {
		if err == ErrUserNotFound {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.user_not_found")
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_operation_failed")
		return
	}

	if currentUser.ID != id {
		user.Email = MaskEmailAddress(user.Email)
	}
	writeJSON(w, http.StatusOK, user)
}

// ListUsers handles listing all users (admin only)
func (h *Handler) ListUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	users, err := h.service.List(r.Context())
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_operation_failed")
		return
	}

	for _, listedUser := range users {
		listedUser.Email = MaskEmailAddress(listedUser.Email)
	}
	writeJSON(w, http.StatusOK, users)
}

// UpdateUser handles updating a user
func (h *Handler) UpdateUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPatch {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	// Extract the resource ID independently of the configured API version.
	idStr := lastPathSegment(r.URL.Path)
	id, err := strconv.Atoi(idStr)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.user_id_invalid")
		return
	}

	// Check authorization
	currentUser := GetUserFromContext(r.Context())
	if currentUser == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Users can only update themselves unless they're admin
	if currentUser.ID != id && !currentUser.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.forbidden")
		return
	}

	var req UpdateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}
	if currentUser.IsAdmin && (req.Email != "" || req.Password != "") {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "errors.admin_user_security_change_forbidden")
		return
	}

	user, err := h.service.Update(r.Context(), id, &req)
	if err != nil {
		if err == ErrUserNotFound {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.user_not_found")
			return
		}
		if err == ErrInvalidEmail || err == ErrPasswordTooShort {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.user_details_invalid")
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_operation_failed")
		return
	}

	writeJSON(w, http.StatusOK, user)
}

// DeleteUser handles deleting a user (admin only)
func (h *Handler) DeleteUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	// Extract the resource ID independently of the configured API version.
	idStr := lastPathSegment(r.URL.Path)
	id, err := strconv.Atoi(idStr)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.user_id_invalid")
		return
	}

	if err := h.service.Delete(r.Context(), id); err != nil {
		if err == ErrUserNotFound {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.user_not_found")
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_operation_failed")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func lastPathSegment(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 {
		return ""
	}
	return parts[len(parts)-1]
}

// RegenerateAPIToken handles regenerating a user's API token
func (h *Handler) RegenerateAPIToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	user := GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	user, err := h.service.RegenerateAPIToken(r.Context(), user.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_operation_failed")
		return
	}

	writeJSON(w, http.StatusOK, user)
}

// writeJSON writes data as a JSON response with the given status code. The
// status line is already on the wire by the time encoding runs, so a failure
// can only be logged — the client sees a truncated body either way.
func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	apiresponse.Write(w, status, data)
}
