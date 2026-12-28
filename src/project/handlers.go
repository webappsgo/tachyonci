package project

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	users "github.com/webappsgo/tachyonci/src/user"
)

// Handler handles HTTP requests for projects
type Handler struct {
	service *Service
}

// NewHandler creates a new project handler
func NewHandler(service *Service) *Handler {
	return &Handler{
		service: service,
	}
}

// Create handles project creation
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	var req CreateProjectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}

	project, err := h.service.Create(r.Context(), user.ID, &req)
	if err != nil {
		status := http.StatusInternalServerError
		key := "errors.project_operation_failed"
		switch err {
		case ErrProjectNameExists:
			status = http.StatusConflict
			key = "errors.project_name_exists"
		case ErrInvalidProjectName, ErrProjectNameTooShort, ErrInvalidRepositoryURL:
			status = http.StatusBadRequest
			key = "errors.project_settings_invalid"
		}
		apiresponse.ErrorForStatusKey(w, r, status, key)
		return
	}

	writeJSON(w, http.StatusCreated, project)
}

// Get handles getting a project by ID
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract the resource ID independently of the configured API version.
	idStr := lastPathSegment(r.URL.Path)
	id, err := strconv.Atoi(idStr)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.project_id_invalid")
		return
	}

	project, err := h.service.GetByID(r.Context(), id)
	if err != nil {
		if err == ErrProjectNotFound {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.project_not_found")
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.project_operation_failed")
		return
	}

	// Check authorization
	if project.UserID != user.ID {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.project_not_found")
		return
	}

	writeJSON(w, http.StatusOK, project)
}

// List handles listing projects
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Project data is always scoped to its owner, including for administrators.
	projects, err := h.service.ListByUser(r.Context(), user.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.project_operation_failed")
		return
	}

	writeJSON(w, http.StatusOK, projects)
}

// Update handles updating a project
func (h *Handler) Update(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPatch {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract the resource ID independently of the configured API version.
	idStr := lastPathSegment(r.URL.Path)
	id, err := strconv.Atoi(idStr)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.project_id_invalid")
		return
	}

	var req UpdateProjectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}

	project, err := h.service.Update(r.Context(), id, user.ID, &req)
	if err != nil {
		status := http.StatusInternalServerError
		key := "errors.project_operation_failed"
		switch err {
		case ErrProjectNotFound, ErrNotProjectOwner, ErrUnauthorizedAccess:
			status = http.StatusNotFound
			key = "errors.project_not_found"
		case ErrProjectNameExists:
			status = http.StatusBadRequest
			key = "errors.project_name_exists"
		case ErrProjectNameTooShort, ErrInvalidStorageConnection, ErrInvalidRepositoryURL:
			status = http.StatusBadRequest
			key = "errors.project_settings_invalid"
		}
		apiresponse.ErrorForStatusKey(w, r, status, key)
		return
	}

	writeJSON(w, http.StatusOK, project)
}

// Delete handles deleting a project
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract the resource ID independently of the configured API version.
	idStr := lastPathSegment(r.URL.Path)
	id, err := strconv.Atoi(idStr)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.project_id_invalid")
		return
	}

	if err := h.service.Delete(r.Context(), id, user.ID); err != nil {
		status := http.StatusInternalServerError
		key := "errors.project_operation_failed"
		switch err {
		case ErrProjectNotFound, ErrNotProjectOwner, ErrUnauthorizedAccess:
			status = http.StatusNotFound
			key = "errors.project_not_found"
		case ErrInvalidStorageConnection:
			status = http.StatusBadRequest
			key = "errors.project_settings_invalid"
		}
		apiresponse.ErrorForStatusKey(w, r, status, key)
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

// writeJSON writes data as a JSON response with the given status code. The
// status line is already on the wire by the time encoding runs, so a failure
// can only be logged — the client sees a truncated body either way.
func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	apiresponse.Write(w, status, data)
}
