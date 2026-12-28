package build

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	projects "github.com/webappsgo/tachyonci/src/project"
	users "github.com/webappsgo/tachyonci/src/user"
)

// Handler handles HTTP requests for builds
type Handler struct {
	service        *Service
	projectService *projects.Service
	buildCanceller interface {
		CancelBuild(context.Context, int) error
	}
}

// SetBuildCanceller attaches queue cancellation so active execution receives
// the cancellation signal as well as the persisted status update.
func (h *Handler) SetBuildCanceller(canceller interface {
	CancelBuild(context.Context, int) error
}) {
	h.buildCanceller = canceller
}

// NewHandler creates a new build handler
func NewHandler(service *Service, projectService *projects.Service) *Handler {
	return &Handler{
		service:        service,
		projectService: projectService,
	}
}

// Trigger handles triggering a new build
func (h *Handler) Trigger(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract project ID from path: /api/v1/projects/{id}/builds
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return
	}

	projectID, err := strconv.Atoi(parts[3])
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.project_id_invalid")
		return
	}

	// Check project access
	if !h.requireProjectAccess(w, r, projectID, user.ID, "errors.project_not_found") {
		return
	}

	// Get project to populate build details
	project, err := h.projectService.GetByID(r.Context(), projectID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.project_load_failed")
		return
	}

	var req TriggerBuildRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		// Empty body is OK, use defaults
		req = TriggerBuildRequest{
			Trigger: TriggerManual,
		}
	}

	// Use project branch if not specified
	if req.Branch == "" {
		req.Branch = project.Branch
	}

	build, err := h.service.Trigger(r.Context(), projectID, &req)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_operation_failed")
		return
	}

	writeJSON(w, http.StatusCreated, build.PublicResponse())
}

// Get handles getting a build by ID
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
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.build_id_invalid")
		return
	}

	build, err := h.service.GetByID(r.Context(), id)
	if err != nil {
		if err == ErrBuildNotFound {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.build_not_found")
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_operation_failed")
		return
	}

	// Check project access
	if !h.requireProjectAccess(w, r, build.ProjectID, user.ID, "errors.build_not_found") {
		return
	}

	writeJSON(w, http.StatusOK, build.PublicResponse())
}

func lastPathSegment(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 {
		return ""
	}
	return parts[len(parts)-1]
}

// ListByProject handles listing builds for a project
func (h *Handler) ListByProject(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract project ID from path: /api/v1/projects/{id}/builds
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return
	}

	projectID, err := strconv.Atoi(parts[3])
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.project_id_invalid")
		return
	}

	// Check project access
	if !h.requireProjectAccess(w, r, projectID, user.ID, "errors.project_not_found") {
		return
	}

	// Get limit from query parameter
	limit := 100 // Default limit
	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		if parsedLimit, err := strconv.Atoi(limitStr); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
	}

	builds, err := h.service.ListByProject(r.Context(), projectID, limit)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_operation_failed")
		return
	}

	responses := make([]BuildResponse, 0, len(builds))
	for _, build := range builds {
		responses = append(responses, build.PublicResponse())
	}
	writeJSON(w, http.StatusOK, responses)
}

// GetLog handles getting build logs
func (h *Handler) GetLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract build ID from path: /api/v1/builds/{id}/log
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return
	}

	id, err := strconv.Atoi(parts[3])
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.build_id_invalid")
		return
	}

	build, err := h.service.GetByID(r.Context(), id)
	if err != nil {
		if err == ErrBuildNotFound {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.build_not_found")
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_operation_failed")
		return
	}

	// Check project access
	if !h.requireProjectAccess(w, r, build.ProjectID, user.ID, "errors.build_not_found") {
		return
	}

	// Read log file
	logPath, err := h.service.GetLogPath(r.Context(), id)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_operation_failed")
		return
	}

	info, err := os.Lstat(logPath)
	if err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.build_log_not_found")
		return
	}
	if err != nil && !os.IsNotExist(err) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_log_unavailable")
		return
	}
	file, err := os.Open(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprint(w, i18n.T(i18n.LangFromRequest(r), "errors.build_log_not_available"))
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_log_unavailable")
		return
	}
	defer func() { _ = file.Close() }()
	openedInfo, err := file.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || (info != nil && !os.SameFile(info, openedInfo)) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.build_log_not_found")
		return
	}
	const maxBuildLogResponse = 1 << 20
	if openedInfo.Size() > maxBuildLogResponse {
		if _, err := file.Seek(-maxBuildLogResponse, io.SeekEnd); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_log_unavailable")
			return
		}
	}
	logContent, err := io.ReadAll(io.LimitReader(file, maxBuildLogResponse))
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_log_unavailable")
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(logContent)
}

// Cancel handles canceling a build
func (h *Handler) Cancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract build ID from path: /api/v1/builds/{id}/cancel
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return
	}

	id, err := strconv.Atoi(parts[3])
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.build_id_invalid")
		return
	}

	build, err := h.service.GetByID(r.Context(), id)
	if err != nil {
		if err == ErrBuildNotFound {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.build_not_found")
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_operation_failed")
		return
	}

	// Check project access
	if !h.requireProjectAccess(w, r, build.ProjectID, user.ID, "errors.build_not_found") {
		return
	}

	cancel := h.service.Cancel
	if h.buildCanceller != nil {
		cancel = h.buildCanceller.CancelBuild
	}
	if err := cancel(r.Context(), id); err != nil {
		status := http.StatusInternalServerError
		if err == ErrCannotCancelBuild {
			status = http.StatusBadRequest
		}
		apiresponse.ErrorForStatusKey(w, r, status, "errors.build_operation_failed")
		return
	}

	apiresponse.Success(w, map[string]string{"message": i18n.T(i18n.LangFromRequest(r), "errors.build_canceled")})
}

// Restart handles restarting a build
func (h *Handler) Restart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract build ID from path: /api/v1/builds/{id}/restart
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return
	}

	id, err := strconv.Atoi(parts[3])
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.build_id_invalid")
		return
	}

	build, err := h.service.GetByID(r.Context(), id)
	if err != nil {
		if err == ErrBuildNotFound {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.build_not_found")
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_operation_failed")
		return
	}

	// Check project access
	if !h.requireProjectAccess(w, r, build.ProjectID, user.ID, "errors.build_not_found") {
		return
	}

	newBuild, err := h.service.Restart(r.Context(), id)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_operation_failed")
		return
	}

	writeJSON(w, http.StatusCreated, newBuild.PublicResponse())
}

// GetStats handles getting build statistics for a project
func (h *Handler) GetStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract project ID from path: /api/v1/projects/{id}/builds/stats
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return
	}

	projectID, err := strconv.Atoi(parts[3])
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.project_id_invalid")
		return
	}

	// Check project access
	if !h.requireProjectAccess(w, r, projectID, user.ID, "errors.project_not_found") {
		return
	}

	stats, err := h.service.GetStats(r.Context(), projectID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_operation_failed")
		return
	}

	writeJSON(w, http.StatusOK, stats)
}

func (h *Handler) requireProjectAccess(w http.ResponseWriter, r *http.Request, projectID, userID int, hiddenErrorKey string) bool {
	err := h.projectService.CheckAccess(r.Context(), projectID, userID)
	if err == nil {
		return true
	}
	if errors.Is(err, projects.ErrProjectNotFound) || errors.Is(err, projects.ErrUnauthorizedAccess) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, hiddenErrorKey)
		return false
	}
	log.Printf("failed to check project access: %v", err)
	apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.resource_access_check_failed")
	return false
}

// writeJSON writes data as a JSON response with the given status code. The
// status line is already on the wire by the time encoding runs, so a failure
// can only be logged — the client sees a truncated body either way.
func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	apiresponse.Write(w, status, data)
}
