package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/config"
)

type announcementAPIMessage struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Title       string `json:"title"`
	Message     string `json:"message"`
	Start       string `json:"start"`
	End         string `json:"end"`
	Dismissible bool   `json:"dismissible"`
}

type announcementsPatchRequest struct {
	Web *struct {
		Announcements *struct {
			Enabled  *bool                     `json:"enabled"`
			Messages *[]announcementAPIMessage `json:"messages"`
		} `json:"announcements"`
	} `json:"web"`
}

func (s *Server) handleAdminAnnouncementsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		apiresponse.Success(w, map[string]any{"web": map[string]any{"announcements": announcementsAPIValue(s.config.Server.Announcements)}})
	case http.MethodPatch:
		request, err := decodeAnnouncementsPatch(w, r)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid announcements request")
			return
		}
		if request.Web == nil || request.Web.Announcements == nil || request.Web.Announcements.Enabled == nil || request.Web.Announcements.Messages == nil {
			apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "web.announcements requires enabled and messages")
			return
		}
		messages := make([]config.WebAnnouncement, 0, len(*request.Web.Announcements.Messages))
		seen := make(map[string]struct{}, len(*request.Web.Announcements.Messages))
		for _, input := range *request.Web.Announcements.Messages {
			id := strings.TrimSpace(input.ID)
			if !validAnnouncementID(id) {
				apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "announcement ID is missing or invalid")
				return
			}
			if _, exists := seen[id]; exists {
				apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "announcement IDs must be unique")
				return
			}
			seen[id] = struct{}{}
			start, startErr := time.Parse(time.RFC3339, input.Start)
			end, endErr := time.Parse(time.RFC3339, input.End)
			if startErr != nil || endErr != nil || !isUTC(start) || !isUTC(end) || !start.Before(end) {
				apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "announcement dates must be valid increasing UTC ISO 8601 timestamps")
				return
			}
			messages = append(messages, config.WebAnnouncement{
				ID: id, Type: strings.ToLower(strings.TrimSpace(input.Type)), Title: input.Title,
				Message: input.Message, Start: start, End: end, Dismissible: input.Dismissible,
			})
		}
		settings := config.WebAnnouncementsConfig{Enabled: *request.Web.Announcements.Enabled, Messages: messages}
		if err := config.SetWebAnnouncementsConfig(settings); err != nil {
			if strings.Contains(err.Error(), "at most 50") {
				apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, err.Error())
				return
			}
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "announcements could not be saved")
			return
		}
		s.config.Server.Announcements = settings
		_ = s.auditServiceLogConfigUpdated(r, account, "web.announcements")
		apiresponse.Success(w, map[string]any{"web": map[string]any{"announcements": announcementsAPIValue(settings)}})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func decodeAnnouncementsPatch(w http.ResponseWriter, r *http.Request) (announcementsPatchRequest, error) {
	var request announcementsPatchRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return request, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return request, io.ErrUnexpectedEOF
	}
	return request, nil
}

func announcementsAPIValue(settings config.WebAnnouncementsConfig) map[string]any {
	messages := make([]announcementAPIMessage, 0, len(settings.Messages))
	for _, message := range settings.Messages {
		messages = append(messages, announcementAPIMessage{
			ID: message.ID, Type: message.Type, Title: message.Title, Message: message.Message,
			Start: message.Start.UTC().Format(time.RFC3339), End: message.End.UTC().Format(time.RFC3339), Dismissible: message.Dismissible,
		})
	}
	return map[string]any{"enabled": settings.Enabled, "messages": messages}
}

func isUTC(value time.Time) bool {
	_, offset := value.Zone()
	return offset == 0
}

func (s *Server) auditServiceLogConfigUpdated(r *http.Request, account *admin.Account, resource string) error {
	if s.auditService == nil {
		return nil
	}
	return s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "config.updated", resource, 0, resource+" updated", true, nil)
}
