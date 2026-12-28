package audit

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/config"
	users "github.com/webappsgo/tachyonci/src/user"
)

type Handlers struct {
	service *Service
}

func NewHandlers(service *Service) *Handlers {
	return &Handlers{service: service}
}

func (h *Handlers) ListEvents(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	current := users.GetUserFromContext(ctx)
	if current == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	filter := &AuditFilter{
		Limit: 100,
	}

	userID := int64(current.ID)
	filter.UserID = &userID

	if action := r.URL.Query().Get("action"); action != "" {
		filter.Action = action
	}

	if resource := r.URL.Query().Get("resource"); resource != "" {
		filter.Resource = resource
	}

	if startTimeStr := r.URL.Query().Get("start_time"); startTimeStr != "" {
		if startTime, err := time.Parse(time.RFC3339, startTimeStr); err == nil {
			filter.StartTime = &startTime
		}
	}

	if endTimeStr := r.URL.Query().Get("end_time"); endTimeStr != "" {
		if endTime, err := time.Parse(time.RFC3339, endTimeStr); err == nil {
			filter.EndTime = &endTime
		}
	}

	if successStr := r.URL.Query().Get("success"); successStr != "" {
		if success, err := config.ParseBool(successStr, false); err == nil {
			filter.Success = &success
		}
	}

	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		if limit, err := strconv.Atoi(limitStr); err == nil && limit > 0 {
			filter.Limit = limit
		}
	}

	if offsetStr := r.URL.Query().Get("offset"); offsetStr != "" {
		if offset, err := strconv.Atoi(offsetStr); err == nil && offset >= 0 {
			filter.Offset = offset
		}
	}

	events, err := h.service.Query(ctx, filter)
	if err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusInternalServerError, "SERVER_ERROR", "could not query audit events")
		return
	}

	count, _ := h.service.Count(ctx, filter)

	response := map[string]interface{}{
		"events": events,
		"total":  count,
		"limit":  filter.Limit,
		"offset": filter.Offset,
	}

	apiresponse.Write(w, http.StatusOK, response)
}

func (h *Handlers) GetStatus(w http.ResponseWriter, r *http.Request) {
	response := map[string]interface{}{
		"enabled":   h.service.IsEnabled(),
		"retention": h.service.GetRetention().String(),
	}

	apiresponse.Write(w, http.StatusOK, response)
}

func (h *Handlers) UpdateConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled   *bool   `json:"enabled"`
		Retention *string `json:"retention"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.request_body_invalid")
		return
	}

	if req.Enabled != nil {
		h.service.SetEnabled(*req.Enabled)
	}

	if req.Retention != nil {
		if duration, err := time.ParseDuration(*req.Retention); err == nil {
			h.service.SetRetention(duration)
		}
	}

	apiresponse.Success(w, map[string]string{"status": "updated"})
}

func (h *Handlers) TriggerCleanup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	count, err := h.service.Cleanup(ctx)
	if err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusInternalServerError, "SERVER_ERROR", "could not clean up audit events")
		return
	}

	response := map[string]interface{}{
		"deleted": count,
		"message": "Cleanup completed successfully",
	}

	apiresponse.Success(w, response)
}
