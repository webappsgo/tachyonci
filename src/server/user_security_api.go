package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

type userSecurityRequest struct {
	Action            string          `json:"action"`
	CurrentPassword   string          `json:"current_password"`
	Code              string          `json:"code"`
	TOTPCode          string          `json:"totp_code"`
	RecoveryKey       string          `json:"recovery_key"`
	ChallengeID       string          `json:"challenge_id"`
	Credential        json.RawMessage `json:"credential"`
	AcknowledgementID string          `json:"acknowledgement_id"`
	Acknowledged      bool            `json:"acknowledged"`
}

func (s *Server) handleUserPasswordChangeAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user, ok := currentRegularUser(w, r)
	if !ok {
		return
	}
	var request struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&request); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.account_security_request_invalid")
		return
	}
	if _, err := s.userService.VerifyCurrentPassword(r.Context(), user.ID, request.CurrentPassword); err != nil {
		apiresponse.ErrorForStatus(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	update := &users.UpdateUserRequest{Password: request.NewPassword}
	if err := update.Validate(); err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "new password does not meet the password requirements")
		return
	}
	if _, err := s.userService.Update(r.Context(), user.ID, update); err != nil {
		if message, ok := passwordInputErrorMessage(err); ok {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, message)
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.password_change_failed")
		return
	}
	if err := s.createAccountNotification(r.Context(), user.ID, false, "password_changed", i18n.T(requestPageLanguage(r), "user_notification_settings.event_password_changed"), "", "/users/security", "password_changed", map[string]string{"method": "password", "ip": loginClientAddress(r)}); err != nil {
		log.Printf("user password notification failed for account %d: %v", user.ID, err)
	}
	apiresponse.Success(w, map[string]bool{"updated": true})
}

func (s *Server) handleUserTOTPStatusAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user, ok := currentRegularUser(w, r)
	if !ok {
		return
	}
	status, err := s.userTOTPService.GetSecurityStatus(r.Context(), user.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.account_security_unavailable")
		return
	}
	apiresponse.Success(w, status)
}

func (s *Server) handleUserTOTPStartAPI(w http.ResponseWriter, r *http.Request) {
	s.handleUserTOTPAPI(w, r, "start")
}

func (s *Server) handleUserTOTPVerifyAPI(w http.ResponseWriter, r *http.Request) {
	s.handleUserTOTPAPI(w, r, "verify")
}

func (s *Server) handleUserTOTPAPI(w http.ResponseWriter, r *http.Request, step string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user, ok := currentRegularUser(w, r)
	if !ok {
		return
	}
	request, ok := decodeUserSecurityRequest(w, r)
	if !ok {
		return
	}
	switch {
	case step == "start" && request.Action != "" && request.Action != "start":
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid TOTP setup step")
	case step == "verify" && request.Action != "" && request.Action != "confirm":
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid TOTP verification step")
	case step == "verify" || step == "" && request.Action == "confirm":
		codes, acknowledgementID, err := s.userTOTPService.ConfirmTOTPSetupWithAcknowledgement(r.Context(), user.ID, request.Code)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "authenticator code could not be confirmed")
			return
		}
		apiresponse.Success(w, map[string]any{"status": "pending_ack", "recovery_keys": codes, "acknowledgement_id": acknowledgementID})
	case step == "" && request.Action == "acknowledge":
		if !request.Acknowledged || strings.TrimSpace(request.AcknowledgementID) == "" {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "recovery-code acknowledgment failed")
			return
		}
		if err := s.userTOTPService.AcknowledgeTOTPRecoveryCodesWithID(r.Context(), user.ID, request.AcknowledgementID); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "recovery-code acknowledgment failed")
			return
		}
		s.notifyTwoFactorChanged(r.Context(), r, user.ID, false, true)
		apiresponse.Success(w, map[string]bool{"enabled": true})
	default:
		setup, err := s.userTOTPService.StartTOTPSetup(r.Context(), user.ID, request.CurrentPassword)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "two-factor setup could not be started")
			return
		}
		apiresponse.Success(w, map[string]string{
			"status":  "pending_setup",
			"secret":  setup.Secret,
			"qr_code": string(userTOTPQRCodeDataURI(setup.ProvisioningURI)),
		})
	}
}

func (s *Server) handleUserTOTPDisableAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user, ok := currentRegularUser(w, r)
	if !ok {
		return
	}
	request, ok := decodeUserSecurityRequest(w, r)
	if !ok {
		return
	}
	if _, err := s.userService.VerifyCurrentPassword(r.Context(), user.ID, request.CurrentPassword); err != nil {
		apiresponse.ErrorForStatus(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	if (strings.TrimSpace(request.TOTPCode) == "") == (strings.TrimSpace(request.RecoveryKey) == "") {
		apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "provide exactly one authenticator code or recovery key")
		return
	}
	proof := request.TOTPCode
	if strings.TrimSpace(proof) == "" {
		proof = request.RecoveryKey
	}
	if err := s.userTOTPService.DisableTOTP(r.Context(), user.ID, proof); err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "two-factor authentication could not be disabled")
		return
	}
	s.notifyTwoFactorChanged(r.Context(), r, user.ID, false, false)
	apiresponse.Success(w, map[string]bool{"enabled": false})
}

func (s *Server) handleUserRecoveryAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user, ok := currentRegularUser(w, r)
	if !ok {
		return
	}
	status, err := s.userTOTPService.GetSecurityStatus(r.Context(), user.ID)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "recovery status is unavailable")
		return
	}
	apiresponse.Success(w, map[string]any{"remaining": status.RecoveryKeysRemaining, "acknowledged": status.RecoveryAcknowledged})
}

func (s *Server) handleUserRecoveryAckAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user, ok := currentRegularUser(w, r)
	if !ok {
		return
	}
	var acknowledgement struct {
		AcknowledgementID string `json:"acknowledgement_id"`
		Acknowledged      bool   `json:"acknowledged"`
	}
	if strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.rejectCSRF(w, r)
			return
		}
		acknowledgement.AcknowledgementID = r.FormValue("acknowledgement_id")
		acknowledgement.Acknowledged = r.FormValue("acknowledged") == "true"
	} else {
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&acknowledgement) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "user_security.setup_error_recovery_ack_required")
			return
		}
	}
	if !acknowledgement.Acknowledged || strings.TrimSpace(acknowledgement.AcknowledgementID) == "" {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "user_security.setup_error_recovery_ack_required")
		return
	}
	err := s.userService.AcknowledgePasskeyRecoveryCodes(r.Context(), user.ID, acknowledgement.AcknowledgementID)
	if errors.Is(err, users.ErrInvalidCredentials) {
		err = s.userTOTPService.AcknowledgeTOTPRecoveryCodesWithID(r.Context(), user.ID, acknowledgement.AcknowledgementID)
	}
	if errors.Is(err, users.ErrInvalidTOTPRecoveryAcknowledgement) {
		apiresponse.ErrorForStatus(w, http.StatusConflict, "recovery-key acknowledgment is invalid or expired")
		return
	}
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "user_security.error_recovery_ack_failed")
		return
	}
	apiresponse.Success(w, map[string]string{"status": "active"})
}

func (s *Server) handleUserRecoveryRegenerateAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user, ok := currentRegularUser(w, r)
	if !ok {
		return
	}
	request, ok := decodeUserSecurityRequest(w, r)
	if !ok {
		return
	}
	if _, err := s.userService.VerifyCurrentPassword(r.Context(), user.ID, request.CurrentPassword); err != nil {
		apiresponse.ErrorForStatus(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	status, err := s.userTOTPService.GetSecurityStatus(r.Context(), user.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "user_security.error_recovery_regenerate")
		return
	}
	hasPasskey := false
	for _, passkey := range status.Passkeys {
		hasPasskey = hasPasskey || passkey.Enabled
	}
	if status.TOTPEnabled {
		if strings.TrimSpace(request.TOTPCode) == "" || request.ChallengeID != "" || len(request.Credential) != 0 || !s.userTOTPService.VerifyTOTP(r.Context(), user.ID, request.TOTPCode) {
			apiresponse.ErrorForStatus(w, http.StatusUnauthorized, "a valid authenticator code is required")
			return
		}
	} else if hasPasskey {
		if strings.TrimSpace(request.TOTPCode) != "" || !s.verifyUserReauthPasskey(r, user.ID, request.ChallengeID, request.Credential) {
			apiresponse.ErrorForStatus(w, http.StatusUnauthorized, "a valid passkey assertion is required")
			return
		}
	} else if strings.TrimSpace(request.TOTPCode) != "" || request.ChallengeID != "" || len(request.Credential) != 0 {
		apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "no second factor is configured for this account")
		return
	}
	codes, err := s.userTOTPService.RegenerateRecoveryCodes(r.Context(), user.ID)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "recovery codes could not be regenerated")
		return
	}
	apiresponse.Success(w, map[string]any{"recovery_codes": codes})
}

func (s *Server) handleUserSecuritySessionsAPI(w http.ResponseWriter, r *http.Request) {
	user, ok := currentRegularUser(w, r)
	if !ok {
		return
	}
	if r.URL.Path == "/api/"+s.config.Server.APIVersion+"/users/security/sessions" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		page, limit := 1, 250
		if value := r.URL.Query().Get("page"); value != "" {
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed < 1 {
				apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
				return
			}
			page = parsed
		}
		if value := r.URL.Query().Get("limit"); value != "" {
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed < 1 || parsed > 250 {
				apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
				return
			}
			limit = parsed
		}
		if page-1 > int(^uint(0)>>1)/limit {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
			return
		}
		now := time.Now().UTC().Unix()
		countQuery, err := resolveServerSQL("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND expires_at > ?", s.db.GetType())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.sessions_unavailable")
			return
		}
		listSQL := "SELECT id, ip_address, user_agent, source, created_at, last_active FROM user_sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_active DESC LIMIT ? OFFSET ?"
		listArgs := []any{user.ID, now, limit, (page - 1) * limit}
		if s.db.GetType() == "mssql" || s.db.GetType() == "sqlserver" {
			listSQL = "SELECT id, ip_address, user_agent, source, created_at, last_active FROM user_sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_active DESC OFFSET ? ROWS FETCH NEXT ? ROWS ONLY"
			listArgs = []any{user.ID, now, (page - 1) * limit, limit}
		}
		listQuery, err := resolveServerSQL(listSQL, s.db.GetType())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.sessions_unavailable")
			return
		}
		claims := users.GetClaimsFromContext(r.Context())
		sessions := make([]map[string]any, 0)
		var total int
		err = s.db.Read(r.Context(), func(read database.ReadQuerier) error {
			if err := read.QueryRow(countQuery, user.ID, now).Scan(&total); err != nil {
				return err
			}
			rows, err := read.Query(listQuery, listArgs...)
			if err != nil {
				return err
			}
			defer func() {
				if err := rows.Close(); err != nil {
					log.Printf("close user session rows: %v", err)
				}
			}()
			for rows.Next() {
				var id, ipAddress, userAgent, source string
				var createdAt, lastActive int64
				if err := rows.Scan(&id, &ipAddress, &userAgent, &source, &createdAt, &lastActive); err != nil {
					return err
				}
				sessions = append(sessions, map[string]any{
					"session_id": id, "created_at": time.Unix(createdAt, 0).UTC().Format(time.RFC3339),
					"last_seen_at": time.Unix(lastActive, 0).UTC().Format(time.RFC3339),
					"ip":           ipAddress, "user_agent": userAgent, "source": source,
					"current": claims != nil && claims.ID == id,
				})
			}
			return rows.Err()
		})
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.sessions_unavailable")
			return
		}
		pages := (total + limit - 1) / limit
		apiresponse.Success(w, map[string]any{
			"data":       sessions,
			"pagination": map[string]int{"page": page, "limit": limit, "total": total, "pages": pages},
		})
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodDelete)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	id := r.PathValue("session_id")
	if id == "" {
		id = strings.TrimPrefix(r.URL.Path, "/api/"+s.config.Server.APIVersion+"/users/security/sessions/")
	}
	if strings.Contains(id, "/") {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.session_not_found")
		return
	}
	if id == "" || len(id) > 64 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.session_not_found")
		return
	}
	query, err := resolveServerSQL("UPDATE user_sessions SET expires_at = ? WHERE id = ? AND user_id = ? AND expires_at > ?", s.db.GetType())
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "session could not be revoked")
		return
	}
	var changed int64
	err = s.db.WriteForTable(r.Context(), "user_sessions", func(tx *sql.Tx) error {
		result, err := tx.ExecContext(r.Context(), query, time.Now().UTC().Unix(), id, user.ID, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		changed, err = result.RowsAffected()
		return err
	})
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "session could not be revoked")
		return
	}
	if changed != 1 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.session_not_found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func currentRegularUser(w http.ResponseWriter, r *http.Request) (*users.User, bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return nil, false
	}
	return user, true
}

func decodeUserSecurityRequest(w http.ResponseWriter, r *http.Request) (userSecurityRequest, bool) {
	defer func() { _ = r.Body.Close() }()
	var request userSecurityRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&request)
	if err != nil && err != io.EOF || err == nil && decoder.Decode(&struct{}{}) != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.account_security_request_invalid")
		return userSecurityRequest{}, false
	}
	return request, true
}
