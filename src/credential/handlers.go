package credential

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	users "github.com/webappsgo/tachyonci/src/user"
)

// Handler handles HTTP requests for credential operations
type Handler struct {
	service *Service
}

// NewHandler creates a new credential handler
func NewHandler(service *Service) *Handler {
	return &Handler{
		service: service,
	}
}

// User Credentials

// ListUserCredentials lists all credentials for the authenticated user
func (h *Handler) ListUserCredentials(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "errors.api_unauthorized")
		return
	}

	creds, err := h.service.ListUserCredentials(r.Context(), userID)
	if err != nil {
		log.Printf("Failed to list user credentials: %v", err)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "SERVER_ERROR", "errors.credential_list_failed")
		return
	}

	apiresponse.Write(w, http.StatusOK, creds)
}

// GetUserCredential retrieves a specific user credential
func (h *Handler) GetUserCredential(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "errors.api_unauthorized")
		return
	}

	credID, err := extractIDFromPath(r.URL.Path, "/api/v1/credentials/user/")
	if err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.credential_id_invalid")
		return
	}

	cred, err := h.service.GetUserCredential(r.Context(), credID, userID)
	if err != nil {
		if err == ErrCredentialNotFound {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.credential_not_found")
			return
		}
		if err == ErrUnauthorizedAccess {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.credential_not_found")
			return
		}
		log.Printf("Failed to get user credential: %v", err)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "SERVER_ERROR", "errors.credential_get_failed")
		return
	}

	apiresponse.Write(w, http.StatusOK, cred)
}

// CreateUserCredential creates a new user credential
func (h *Handler) CreateUserCredential(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "errors.api_unauthorized")
		return
	}

	var req CreateUserCredentialRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.request_body_invalid")
		return
	}

	cred, err := h.service.CreateUserCredential(r.Context(), userID, &req)
	if err != nil {
		log.Printf("Failed to create user credential: %v", err)
		apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		return
	}

	apiresponse.Write(w, http.StatusCreated, cred)
}

// UpdateUserCredential updates a user credential
func (h *Handler) UpdateUserCredential(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "errors.api_unauthorized")
		return
	}

	credID, err := extractIDFromPath(r.URL.Path, "/api/v1/credentials/user/")
	if err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.credential_id_invalid")
		return
	}

	var req UpdateUserCredentialRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.request_body_invalid")
		return
	}

	cred, err := h.service.UpdateUserCredential(r.Context(), credID, userID, &req)
	if err != nil {
		if err == ErrCredentialNotFound {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.credential_not_found")
			return
		}
		if err == ErrUnauthorizedAccess {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.credential_not_found")
			return
		}
		log.Printf("Failed to update user credential: %v", err)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "SERVER_ERROR", "errors.credential_update_failed")
		return
	}

	apiresponse.Write(w, http.StatusOK, cred)
}

// DeleteUserCredential deletes a user credential
func (h *Handler) DeleteUserCredential(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "errors.api_unauthorized")
		return
	}

	credID, err := extractIDFromPath(r.URL.Path, "/api/v1/credentials/user/")
	if err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.credential_id_invalid")
		return
	}

	err = h.service.DeleteUserCredential(r.Context(), credID, userID)
	if err != nil {
		if err == ErrCredentialNotFound {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.credential_not_found")
			return
		}
		if err == ErrUnauthorizedAccess {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.credential_not_found")
			return
		}
		log.Printf("Failed to delete user credential: %v", err)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "SERVER_ERROR", "errors.credential_delete_failed")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// Project Credentials

// ListProjectCredentials lists all credentials for a project
func (h *Handler) ListProjectCredentials(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "errors.api_unauthorized")
		return
	}

	projectID, err := extractIDFromPath(r.URL.Path, "/api/v1/projects/")
	if err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.project_id_invalid")
		return
	}

	creds, err := h.service.ListProjectCredentials(r.Context(), projectID, userID)
	if err != nil {
		log.Printf("Failed to list project credentials: %v", err)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "SERVER_ERROR", "errors.credential_list_failed")
		return
	}

	apiresponse.Write(w, http.StatusOK, creds)
}

// GetProjectCredential retrieves a specific project credential
func (h *Handler) GetProjectCredential(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "errors.api_unauthorized")
		return
	}

	credID, err := extractIDFromPath(r.URL.Path, "/api/v1/credentials/project/")
	if err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.credential_id_invalid")
		return
	}

	cred, err := h.service.GetProjectCredential(r.Context(), credID, userID)
	if err != nil {
		if err == ErrCredentialNotFound {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.credential_not_found")
			return
		}
		if err == ErrUnauthorizedAccess {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.credential_not_found")
			return
		}
		log.Printf("Failed to get project credential: %v", err)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "SERVER_ERROR", "errors.credential_get_failed")
		return
	}

	apiresponse.Write(w, http.StatusOK, cred)
}

// CreateProjectCredential creates a new project credential
func (h *Handler) CreateProjectCredential(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "errors.api_unauthorized")
		return
	}

	projectID, err := extractIDFromPath(r.URL.Path, "/api/v1/projects/")
	if err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.project_id_invalid")
		return
	}

	var req CreateProjectCredentialRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.request_body_invalid")
		return
	}

	cred, err := h.service.CreateProjectCredential(r.Context(), projectID, userID, &req)
	if err != nil {
		log.Printf("Failed to create project credential: %v", err)
		apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		return
	}

	apiresponse.Write(w, http.StatusCreated, cred)
}

// UpdateProjectCredential updates a project credential
func (h *Handler) UpdateProjectCredential(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "errors.api_unauthorized")
		return
	}

	credID, err := extractIDFromPath(r.URL.Path, "/api/v1/credentials/project/")
	if err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.credential_id_invalid")
		return
	}

	var req UpdateProjectCredentialRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.request_body_invalid")
		return
	}

	cred, err := h.service.UpdateProjectCredential(r.Context(), credID, userID, &req)
	if err != nil {
		if err == ErrCredentialNotFound {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.credential_not_found")
			return
		}
		if err == ErrUnauthorizedAccess {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.credential_not_found")
			return
		}
		log.Printf("Failed to update project credential: %v", err)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "SERVER_ERROR", "errors.credential_update_failed")
		return
	}

	apiresponse.Write(w, http.StatusOK, cred)
}

// DeleteProjectCredential deletes a project credential
func (h *Handler) DeleteProjectCredential(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "errors.api_unauthorized")
		return
	}

	credID, err := extractIDFromPath(r.URL.Path, "/api/v1/credentials/project/")
	if err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.credential_id_invalid")
		return
	}

	err = h.service.DeleteProjectCredential(r.Context(), credID, userID)
	if err != nil {
		if err == ErrCredentialNotFound {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.credential_not_found")
			return
		}
		if err == ErrUnauthorizedAccess {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.credential_not_found")
			return
		}
		log.Printf("Failed to delete project credential: %v", err)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "SERVER_ERROR", "errors.credential_delete_failed")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// Helper functions

// extractIDFromPath extracts ID from URL path
func extractIDFromPath(path, prefix string) (int, error) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	prefixParts := strings.Split(strings.Trim(prefix, "/"), "/")
	if len(prefixParts) == 0 {
		return 0, strconv.ErrSyntax
	}
	resource := prefixParts[len(prefixParts)-1]
	for index := 2; index < len(parts)-1; index++ {
		if parts[index] == resource {
			return strconv.Atoi(parts[index+1])
		}
	}
	return 0, strconv.ErrSyntax
}

// getUserIDFromContext extracts user ID from request context
func getUserIDFromContext(r *http.Request) int {
	if user := users.GetUserFromContext(r.Context()); user != nil {
		return user.ID
	}
	return 0
}
