package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

type moderationSessionRow struct {
	ID         string
	IP         string
	UserAgent  string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastActive time.Time
}

type moderationUserPageData struct {
	PageData
	Username             string
	Email                string
	Role                 string
	AccountStatus        string
	Sessions             []moderationSessionRow
	LoginHistory         []userActivityEvent
	APIRequestCounts     []userAPIRequestCount
	Error                string
	Notice               string
	SMTPAvailable        bool
	ConfirmPasswordReset bool
}

func (s *Server) handleModerationUserAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	userID, ok := moderationUserID(w, r)
	if !ok {
		return
	}
	account, err := s.userService.GetByID(r.Context(), userID)
	if err != nil || account.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.user_not_found")
		return
	}
	securityStatus, statusErr := s.userTOTPService.GetSecurityStatus(r.Context(), userID)
	if statusErr != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.account_security_unavailable")
		return
	}
	sessions := make([]moderationSessionRow, 0)
	err = s.db.Read(r.Context(), func(read database.ReadQuerier) error {
		query, err := resolveServerSQL("SELECT id, ip_address, user_agent, created_at, expires_at, last_active FROM user_sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_active DESC LIMIT 20", s.db.GetType())
		if err != nil {
			return err
		}
		rows, err := read.Query(query, userID, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var row moderationSessionRow
			var created, expires, active int64
			if err := rows.Scan(&row.ID, &row.IP, &row.UserAgent, &created, &expires, &active); err != nil {
				return err
			}
			row.CreatedAt, row.ExpiresAt, row.LastActive = time.Unix(created, 0).UTC(), time.Unix(expires, 0).UTC(), time.Unix(active, 0).UTC()
			sessions = append(sessions, row)
		}
		return rows.Err()
	})
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_sessions_unavailable")
		return
	}
	loginHistory, apiRequestCounts, err := s.userActivitySummary(r.Context(), userID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.audit_unavailable")
		return
	}
	apiresponse.Success(w, map[string]any{
		"id": account.ID, "username": account.Username, "email": users.MaskEmailAddress(account.Email), "role": account.Role,
		"security": securityStatus, "sessions": sessions, "login_history": loginHistory, "api_request_counts": apiRequestCounts,
	})
}

func (s *Server) handleAdminModerationUserPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	userID, ok := moderationUserID(w, r)
	if !ok {
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		localizedHTTPError(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	data := moderationUserPageData{PageData: PageData{Active: "moderation-users", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}}}
	user, err := s.userService.GetByID(r.Context(), userID)
	if err != nil || user.IsAdmin {
		s.handle404(w, r)
		return
	}
	data.Username, data.Email, data.Role = user.Username, users.MaskEmailAddress(user.Email), user.Role
	data.AccountStatus = "active"
	statusQuery, err := resolveServerSQL("SELECT account_status FROM users WHERE id = ? AND is_admin = 0", s.db.GetType())
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.settings_unavailable"), err)
		return
	}
	if err := s.db.Read(r.Context(), func(read database.ReadQuerier) error {
		return read.QueryRow(statusQuery, userID).Scan(&data.AccountStatus)
	}); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.settings_unavailable"), err)
		return
	}
	data.SMTPAvailable = s.emailMailer != nil && s.emailMailer.Configured()
	data.ConfirmPasswordReset = r.URL.Query().Get("confirm") == "password_reset"
	data.LoginHistory, data.APIRequestCounts, err = s.userActivitySummary(r.Context(), userID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.audit_unavailable"), err)
		return
	}
	pageStatus := http.StatusOK
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil || s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.rejectCSRF(w, r)
			return
		}
		var recorder *httptest.ResponseRecorder
		action := r.FormValue("action")
		if action == "" && strings.HasSuffix(r.URL.Path, "/2fa/disable") {
			action = "mfa_disable"
		}
		switch action {
		case "disable", "enable":
			status := "disabled"
			if action == "enable" {
				status = "active"
			}
			request := r.Clone(r.Context())
			request.Method = http.MethodPost
			request.SetPathValue("id", strconv.Itoa(userID))
			recorder = httptest.NewRecorder()
			s.handleModerationUserStatusAPI(recorder, request, status)
		case "delete":
			request := r.Clone(r.Context())
			request.Method = http.MethodDelete
			request.Body = io.NopCloser(strings.NewReader(`{"confirm":true,"username":` + strconv.Quote(r.FormValue("username")) + `,"reason":` + strconv.Quote(r.FormValue("reason")) + `}`))
			request.SetPathValue("id", strconv.Itoa(userID))
			recorder = httptest.NewRecorder()
			s.handleModerationUserDeleteAPI(recorder, request)
		case "sessions_revoke":
			request := r.Clone(r.Context())
			request.Method = http.MethodPost
			request.SetPathValue("id", strconv.Itoa(userID))
			recorder = httptest.NewRecorder()
			s.handleModerationSessionsRevokeAPI(recorder, request)
		case "role":
			request := r.Clone(r.Context())
			request.Method = http.MethodPut
			request.Body = io.NopCloser(strings.NewReader(`{"role":` + strconv.Quote(r.FormValue("role")) + `}`))
			request.SetPathValue("id", strconv.Itoa(userID))
			recorder = httptest.NewRecorder()
			s.handleModerationUserRoleAPI(recorder, request)
		case "password_reset":
			data.ConfirmPasswordReset = r.FormValue("confirm") == "password_reset"
			if s.authLifecycle == nil {
				data.Error = "errors.password_reset_email_unavailable"
				pageStatus = http.StatusServiceUnavailable
				break
			}
			verified, verificationErr := s.authLifecycle.IsEmailVerified(r.Context(), userID)
			if verificationErr != nil {
				data.Error = "errors.email_verification_unavailable"
				pageStatus = http.StatusInternalServerError
				break
			}
			if !verified {
				data.Error = "errors.email_verification_required"
				pageStatus = http.StatusConflict
				break
			}
			if !data.SMTPAvailable {
				data.Error = "errors.password_reset_email_unavailable"
				pageStatus = http.StatusServiceUnavailable
				break
			}
			if r.FormValue("confirm") != "password_reset" {
				data.Error = "errors.request_invalid"
				pageStatus = http.StatusBadRequest
				break
			}
			reason := strings.Join(strings.Fields(r.FormValue("reason")), " ")
			if utf8.RuneCountInString(reason) < 10 || utf8.RuneCountInString(reason) > 500 {
				data.Error = "errors.request_invalid"
				pageStatus = http.StatusBadRequest
				break
			}
			if err := s.logAdminPasswordResetRequested(r, userID, reason); err != nil {
				s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.audit_event_record_failed"), err)
				return
			}
			if err := s.sendAdminPasswordReset(r, user.Email); err != nil {
				data.Error = "errors.password_reset_email_unavailable"
				break
			}
			if err := s.logModerationEvent(r.Context(), r, userID, "user.password_reset_sent", "reason="+reason); err != nil {
				data.Error = "errors.audit_event_record_failed"
				pageStatus = http.StatusInternalServerError
				break
			}
			http.Redirect(w, r, r.URL.Path+"?saved=password_reset", http.StatusSeeOther)
			return
		case "mfa_disable":
			request := r.Clone(r.Context())
			request.Method = http.MethodPost
			request.Body = io.NopCloser(strings.NewReader(`{"confirm":true,"username":` + strconv.Quote(r.FormValue("confirm")) + `,"reason":` + strconv.Quote(r.FormValue("reason")) + `}`))
			request.SetPathValue("id", strconv.Itoa(userID))
			recorder = httptest.NewRecorder()
			s.handleModerationUserMFADisableAPI(recorder, request)
		default:
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.moderation_action_unknown")
			return
		}
		if recorder != nil && (recorder.Code < 200 || recorder.Code >= 300) {
			data.Error = "errors.user_operation_failed"
			var envelope struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if json.Unmarshal(recorder.Body.Bytes(), &envelope) == nil && envelope.Error.Code == "MFA_NOT_ENABLED" {
				data.Error = "moderation_user.error_mfa_not_enabled"
			}
		} else if recorder != nil {
			http.Redirect(w, r, r.URL.Path+"?saved="+action, http.StatusSeeOther)
			return
		}
	}
	if r.URL.Query().Get("saved") == "sessions_revoke" {
		data.Notice = "moderation_user.notice_sessions_revoked"
	} else if r.URL.Query().Get("saved") == "role" {
		data.Notice = "moderation_user.notice_role_updated"
	} else if r.URL.Query().Get("saved") == "password_reset" {
		data.Notice = "moderation_user.notice_password_reset_sent"
	} else if r.URL.Query().Get("saved") == "mfa_disable" {
		data.Notice = "moderation_user.notice_mfa_disabled"
	}
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	if err := s.db.Read(r.Context(), func(read database.ReadQuerier) error {
		query, err := resolveServerSQL("SELECT id, ip_address, user_agent, created_at, expires_at, last_active FROM user_sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_active DESC LIMIT 20", s.db.GetType())
		if err != nil {
			return err
		}
		rows, err := read.Query(query, userID, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var row moderationSessionRow
			var created, expires, active int64
			if scanErr := rows.Scan(&row.ID, &row.IP, &row.UserAgent, &created, &expires, &active); scanErr == nil {
				row.CreatedAt, row.ExpiresAt, row.LastActive = time.Unix(created, 0).UTC(), time.Unix(expires, 0).UTC(), time.Unix(active, 0).UTC()
				data.Sessions = append(data.Sessions, row)
			} else {
				log.Printf("scan moderated user session row: %v", scanErr)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return nil
	}); err != nil {
		log.Printf("read moderated user session rows: %v", err)
	}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "moderation_user.title") + " " + data.Username
	data.NoIndex = true
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(pageStatus)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/moderation_user.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "errors.settings_unavailable"), err)
	}
}

func (s *Server) handleModerationUserStatusAPI(w http.ResponseWriter, r *http.Request, status string) {
	if r.Method != http.MethodPost || status != "active" && status != "disabled" {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	userID, ok := moderationUserID(w, r)
	if !ok {
		return
	}
	account, err := s.userService.GetByID(r.Context(), userID)
	if err != nil || account.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.user_not_found")
		return
	}
	if status == "active" {
		verified, err := s.userEmailVerified(r, account)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.email_verification_unavailable")
			return
		}
		if !verified {
			status = "pending_verification"
		}
	}
	if err := s.userService.SetAccountStatus(r.Context(), userID, status); err != nil {
		if err == users.ErrUserNotFound {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.user_not_found")
		} else {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_operation_failed")
		}
		return
	}
	action := "user.enabled"
	if status == "disabled" {
		action = "user.disabled"
	}
	if err := s.logModerationEvent(r.Context(), r, userID, action, ""); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.audit_event_record_failed")
		return
	}
	apiresponse.Success(w, map[string]string{"id": strconv.Itoa(userID), "status": status})
}

func (s *Server) handleModerationUserPasswordResetAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	userID, ok := moderationUserID(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request struct {
		Reason string `json:"reason"`
	}
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return
	}
	request.Reason = strings.Join(strings.Fields(request.Reason), " ")
	if utf8.RuneCountInString(request.Reason) < 10 || utf8.RuneCountInString(request.Reason) > 500 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
		return
	}
	account, err := s.userService.GetByID(r.Context(), userID)
	if err != nil || account.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.user_not_found")
		return
	}
	if s.authLifecycle == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.password_reset_email_unavailable")
		return
	}
	verified, err := s.authLifecycle.IsEmailVerified(r.Context(), userID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.email_verification_unavailable")
		return
	}
	if !verified {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusConflict, "EMAIL_NOT_VERIFIED", "errors.email_verification_required")
		return
	}
	if s.emailMailer == nil || !s.emailMailer.Configured() {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.password_reset_email_unavailable")
		return
	}
	if err := s.sendAdminPasswordReset(r, account.Email); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadGateway, "errors.password_reset_email_unavailable")
		return
	}
	if err := s.logModerationEvent(r.Context(), r, userID, "user.password_reset_sent", "reason="+request.Reason); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.audit_event_record_failed")
		return
	}
	apiresponse.Write(w, http.StatusAccepted, map[string]any{"sent": true})
}

func (s *Server) handleModerationUserMFADisableAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	userID, ok := moderationUserID(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request struct {
		Confirm  bool   `json:"confirm"`
		Username string `json:"username"`
		Reason   string `json:"reason"`
	}
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return
	}
	account, err := s.userService.GetByID(r.Context(), userID)
	if err != nil || account.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.user_not_found")
		return
	}
	request.Reason = strings.Join(strings.Fields(request.Reason), " ")
	if !request.Confirm || request.Username != account.Username || utf8.RuneCountInString(request.Reason) < 10 || utf8.RuneCountInString(request.Reason) > 500 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
		return
	}
	if s.userTOTPService == nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusServiceUnavailable, "MFA_UNAVAILABLE", "errors.account_security_unavailable")
		return
	}
	if s.emailMailer == nil || !s.emailMailer.Configured() {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusServiceUnavailable, "EMAIL_DELIVERY_UNAVAILABLE", "errors.password_reset_email_unavailable")
		return
	}
	revoked, err := s.userTOTPService.DisableMFAByAdmin(r.Context(), userID)
	if errors.Is(err, users.ErrUserMFANotEnabled) {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusConflict, "MFA_NOT_ENABLED", "errors.account_security_unavailable")
		return
	}
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.account_security_unavailable")
		return
	}
	if err := s.logModerationEvent(r.Context(), r, userID, "user.mfa_disabled", fmt.Sprintf("reason=%s disabled_by=admin sessions_revoked=%d", request.Reason, revoked)); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.audit_event_record_failed")
		return
	}
	if err := s.sendAuthLifecycleTemplate(r.Context(), "2fa_disabled", account.Email, map[string]string{
		"method": "admin", "ip": loginClientAddress(r),
	}, r); err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusBadGateway, "EMAIL_DELIVERY_FAILED", "MFA was reset but the security notification could not be delivered")
		return
	}
	apiresponse.Success(w, map[string]bool{"mfa_enabled": false})
}

func (s *Server) handleModerationUserDeleteAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodDelete)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	userID, ok := moderationUserID(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request struct {
		Confirm  bool   `json:"confirm"`
		Username string `json:"username"`
		Reason   string `json:"reason"`
	}
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return
	}
	account, err := s.userService.GetByID(r.Context(), userID)
	if err != nil || account.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.user_not_found")
		return
	}
	request.Reason = strings.Join(strings.Fields(request.Reason), " ")
	if !request.Confirm || request.Username != account.Username || utf8.RuneCountInString(request.Reason) < 10 || utf8.RuneCountInString(request.Reason) > 500 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
		return
	}
	purgeAfter, err := s.userService.SoftDelete(r.Context(), userID, time.Now().UTC())
	if err != nil {
		if err == users.ErrUserNotFound {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.user_not_found")
		} else {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_operation_failed")
		}
		return
	}
	if err := s.logModerationEvent(r.Context(), r, userID, "user.deleted", "reason="+request.Reason); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.audit_event_record_failed")
		return
	}
	w.WriteHeader(http.StatusAccepted)
	apiresponse.Success(w, map[string]any{"id": strconv.Itoa(userID), "status": "deleted", "purge_after": purgeAfter})
}

func (s *Server) logAdminPasswordResetRequested(r *http.Request, userID int, reason string) error {
	if s.auditService == nil {
		return fmt.Errorf("audit service is unavailable")
	}
	actor := admin.FromContext(r.Context())
	if actor == nil {
		return fmt.Errorf("administrator session is unavailable")
	}
	if err := s.auditService.Log(r.Context(), &audit.AuditEvent{
		Timestamp: time.Now().UTC(), ActorType: "anonymous",
		Action: "user.password_reset_requested", Category: "authentication", Severity: "info",
		Resource: "account", IPAddress: loginClientAddress(r), Success: true,
	}); err != nil {
		return fmt.Errorf("audit user password reset request: %w", err)
	}
	return s.auditService.Log(r.Context(), &audit.AuditEvent{
		Timestamp: time.Now().UTC(), Username: actor.Username, ActorType: "admin", ActorID: actor.Username,
		Action: "admin.user_password_reset_requested", Category: "user", Severity: "info",
		Resource: "user", ResourceID: int64(userID), Details: "reason=" + reason,
		IPAddress: loginClientAddress(r), Success: true,
	})
}

func (s *Server) sendAdminPasswordReset(r *http.Request, email string) error {
	if s.authLifecycle == nil || s.emailMailer == nil || !s.emailMailer.Configured() {
		return fmt.Errorf("password reset email is unavailable")
	}
	if r == nil {
		return fmt.Errorf("request is unavailable")
	}
	ctx := r.Context()
	baseURL := s.authLifecycleBaseURL(r)
	if baseURL == "" {
		return fmt.Errorf("public origin is unavailable")
	}
	token, err := s.authLifecycle.CreatePasswordResetToken(ctx, email, authLifecycleTokenTTL)
	if err != nil {
		return fmt.Errorf("create password reset token: %w", err)
	}
	link := baseURL + "/server/auth/password/reset/" + url.PathEscape(token)
	if err := s.sendAuthLifecycleTemplate(ctx, "password_reset_admin", email, map[string]string{
		"reset_link": link, "expires": "1 hour",
	}, r); err != nil {
		return fmt.Errorf("deliver password reset email: %w", err)
	}
	return nil
}

func (s *Server) handleModerationSessionsRevokeAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	userID, ok := moderationUserID(w, r)
	if !ok {
		return
	}
	if _, err := s.userService.GetByID(r.Context(), userID); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.user_not_found")
		return
	}
	now := time.Now().UTC().Unix()
	var revoked int64
	err := s.db.WriteForTable(r.Context(), "user_sessions", func(tx *sql.Tx) error {
		query := "UPDATE user_sessions SET expires_at = ? WHERE user_id = ? AND expires_at > ?"
		if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
			query = "UPDATE user_sessions SET expires_at = $1 WHERE user_id = $2 AND expires_at > $3"
		}
		query, err := resolveServerSQL(query, s.db.GetType())
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(r.Context(), query, now, userID, now)
		if err != nil {
			return err
		}
		revoked, err = result.RowsAffected()
		return err
	})
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.sessions_revoke_failed")
		return
	}
	if err := s.logModerationEvent(r.Context(), r, userID, "user.sessions_revoked", fmt.Sprintf("revoked=%d", revoked)); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.audit_event_record_failed")
		return
	}
	apiresponse.Success(w, map[string]int64{"revoked": revoked})
}

func (s *Server) handleModerationUserRoleAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", http.MethodPut)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	userID, ok := moderationUserID(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request struct {
		Role string `json:"role"`
	}
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return
	}
	request.Role = strings.TrimSpace(request.Role)
	roleCatalog := users.NewRepository(s.db)
	role, err := roleCatalog.GetRoleByName(r.Context(), request.Role)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
		return
	}
	account, err := s.userService.GetByID(r.Context(), userID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.user_not_found")
		return
	}
	if account.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.admin_user_security_change_forbidden")
		return
	}
	oldRole := account.Role
	if oldRole != request.Role {
		query, err := resolveServerSQL("UPDATE users SET role_id = ? WHERE id = ? AND is_admin = 0", s.db.GetType())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_role_update_failed")
			return
		}
		var changed int64
		err = s.db.WriteForTable(r.Context(), "users", func(tx *sql.Tx) error {
			result, err := tx.ExecContext(r.Context(), query, role.ID, userID)
			if err != nil {
				return err
			}
			changed, err = result.RowsAffected()
			return err
		})
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_role_update_failed")
			return
		}
		if changed != 1 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusConflict, "errors.user_role_update_failed")
			return
		}
		if err := s.logModerationEvent(r.Context(), r, userID, "user.role_changed", fmt.Sprintf("old_role=%s new_role=%s", oldRole, request.Role)); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.audit_event_record_failed")
			return
		}
	}
	apiresponse.Success(w, map[string]string{"id": strconv.Itoa(userID), "role": request.Role})
}

func moderationUserID(w http.ResponseWriter, r *http.Request) (int, bool) {
	value := r.PathValue("id")
	if value == "" {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		for index, part := range parts[:max(0, len(parts)-1)] {
			if part == "users" {
				value = parts[index+1]
				break
			}
		}
	}
	id, err := strconv.Atoi(value)
	if err != nil || id < 1 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.user_id_invalid")
		return 0, false
	}
	return id, true
}

func (s *Server) logModerationEvent(ctx context.Context, r *http.Request, userID int, action, details string) error {
	if s.auditService == nil {
		return fmt.Errorf("audit service is unavailable")
	}
	actor := admin.FromContext(r.Context())
	username := "system"
	actorID := ""
	if actor != nil {
		username = actor.Username
		actorID = actor.Username
	}
	return s.auditService.Log(ctx, &audit.AuditEvent{
		Timestamp: time.Now().UTC(), Username: username, ActorType: "admin", ActorID: actorID,
		Action: action, Category: "user", Severity: "info", Resource: "user",
		ResourceID: int64(userID), Details: details, IPAddress: loginClientAddress(r), Success: true,
	})
}
