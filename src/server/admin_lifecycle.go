package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
)

type adminLifecycleRequest struct {
	Reason  string `json:"reason"`
	Confirm string `json:"confirm"`
}

func (s *Server) handleAdminLifecycleAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	actor := admin.FromContext(r.Context())
	if actor == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	username := strings.TrimSpace(r.PathValue("username"))
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/admins/"
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	if username == "" || (path != username+"/disable" && path != username+"/enable" && path != username) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
		return
	}
	if path == username && r.Method == http.MethodDelete {
		var request adminLifecycleRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil || request.Confirm != username {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "admin.lifecycle.invalid_request")
			return
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "admin.lifecycle.invalid_request")
			return
		}
		deletedName, changed, err := s.adminService.DeleteAccount(r.Context(), int(actor.ID), username)
		if err != nil {
			writeAdminLifecycleAPIError(w, r, err)
			return
		}
		s.logAdminLifecycle(r, int64(actor.ID), actor.Username, deletedName, "admin.deleted", "")
		apiresponse.Success(w, map[string]any{"username": deletedName, "deleted": true, "changed": changed})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
		return
	}
	status := ""
	switch path {
	case username + "/disable":
		status = "disabled"
	case username + "/enable":
		status = "active"
	default:
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
		return
	}
	var request adminLifecycleRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "admin.lifecycle.invalid_request")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "admin.lifecycle.invalid_request")
		return
	}
	request.Reason = strings.TrimSpace(request.Reason)
	if length := utf8.RuneCountInString(request.Reason); length < 10 || length > 500 {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "admin.lifecycle.reason_invalid")
		return
	}
	result, err := s.adminService.ChangeAccountStatus(r.Context(), int(actor.ID), username, status)
	if err != nil {
		writeAdminLifecycleAPIError(w, r, err)
		return
	}
	event := "admin.disabled"
	if status == "active" {
		event = "admin.enabled"
	}
	s.logAdminLifecycle(r, int64(actor.ID), actor.Username, result.Username, event, request.Reason)
	apiresponse.Success(w, map[string]any{
		"username": result.Username, "status": result.Status, "changed": result.Changed,
		"active_sessions_revoked": result.ActiveSessionsRevoked,
	})
}

func writeAdminLifecycleAPIError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, admin.ErrAdminNotFound):
		apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "admin.lifecycle.not_found")
	case errors.Is(err, admin.ErrAdminSelfManage), errors.Is(err, admin.ErrPrimaryAdmin), errors.Is(err, admin.ErrFinalActiveAdmin), errors.Is(err, admin.ErrAdminStateConflict), errors.Is(err, admin.ErrAdminActorInactive):
		apiresponse.ErrorWithStatusKey(w, r, http.StatusConflict, "CONFLICT", "admin.lifecycle.conflict")
	default:
		apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "SERVER_ERROR", "errors.settings_unavailable")
	}
}

func (s *Server) handleAdminManagePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	actor := s.requireAdmin(w, r)
	if actor == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.rejectCSRF(w, r)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	action := strings.TrimSpace(r.FormValue("action"))
	if username == "" {
		s.redirectAdminManageError(w, r, "admin.lifecycle.username_required")
		return
	}
	if action == "delete" {
		if r.FormValue("confirm") != username {
			s.redirectAdminManageError(w, r, "admin.lifecycle.confirmation_invalid")
			return
		}
		deletedName, _, err := s.adminService.DeleteAccount(r.Context(), int(actor.ID), username)
		if err != nil {
			if errors.Is(err, admin.ErrAdminNotFound) || errors.Is(err, admin.ErrAdminSelfManage) || errors.Is(err, admin.ErrPrimaryAdmin) || errors.Is(err, admin.ErrAdminActorInactive) {
				s.redirectAdminManageError(w, r, "admin.lifecycle.not_found_or_forbidden")
				return
			}
			if errors.Is(err, admin.ErrFinalActiveAdmin) {
				s.redirectAdminManageError(w, r, "admin.lifecycle.conflict")
				return
			}
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "admin.lifecycle.update_failed"), err)
			return
		}
		s.logAdminLifecycle(r, actor.ID, actor.Username, deletedName, "admin.deleted", "")
		s.redirectAdminManageNotice(w, r, "admin.lifecycle.deleted")
		return
	}
	if action != "disable" && action != "enable" {
		s.redirectAdminManageError(w, r, "admin.lifecycle.action_invalid")
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if length := utf8.RuneCountInString(reason); length < 10 || length > 500 {
		s.redirectAdminManageError(w, r, "admin.lifecycle.reason_invalid")
		return
	}
	status := "disabled"
	event := "admin.disabled"
	if action == "enable" {
		status = "active"
		event = "admin.enabled"
	}
	result, err := s.adminService.ChangeAccountStatus(r.Context(), int(actor.ID), username, status)
	if err != nil {
		if errors.Is(err, admin.ErrAdminNotFound) || errors.Is(err, admin.ErrAdminSelfManage) || errors.Is(err, admin.ErrPrimaryAdmin) || errors.Is(err, admin.ErrAdminActorInactive) {
			s.redirectAdminManageError(w, r, "admin.lifecycle.not_found_or_forbidden")
			return
		}
		if errors.Is(err, admin.ErrFinalActiveAdmin) || errors.Is(err, admin.ErrAdminStateConflict) {
			s.redirectAdminManageError(w, r, "admin.lifecycle.conflict")
			return
		}
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "admin.lifecycle.update_failed"), err)
		return
	}
	s.logAdminLifecycle(r, actor.ID, actor.Username, result.Username, event, reason)
	s.redirectAdminManageNotice(w, r, "admin.lifecycle.updated")
}

func (s *Server) redirectAdminManageError(w http.ResponseWriter, r *http.Request, key string) {
	values := url.Values{"manage_error": {key}}
	http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/admins?"+values.Encode(), http.StatusSeeOther)
}

func (s *Server) redirectAdminManageNotice(w http.ResponseWriter, r *http.Request, key string) {
	values := url.Values{"manage_notice": {key}}
	http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/admins?"+values.Encode(), http.StatusSeeOther)
}

func (s *Server) logAdminLifecycle(r *http.Request, actorID int64, actorName, target, event, reason string) {
	if s.auditService == nil {
		return
	}
	details := fmt.Sprintf("target=%q actor=%q", target, actorName)
	if reason != "" {
		details += fmt.Sprintf(" reason=%q", reason)
	}
	_ = s.auditService.Log(r.Context(), &audit.AuditEvent{
		Timestamp: time.Now().UTC(), UserID: actorID, Username: actorName,
		ActorType: "admin", ActorID: actorName, Action: event, Category: "admin",
		Severity: "warning", Resource: "admin_account", Details: details,
		IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true,
	})
}
