package server

import (
	"database/sql"
	"encoding/base64"
	"fmt"
	htmltemplate "html/template"
	"net/http"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

type userSecurityPageData struct {
	PageData
	Status                    users.UserSecurityStatus
	TOTPSecret                string
	TOTPQRCode                htmltemplate.URL
	TOTPSetup                 bool
	RecoveryKeys              []string
	RecoveryAcknowledgementID string
	Error                     string
}

type userRecoveryPageData struct {
	PageData
	Remaining        int
	RecoveryKeys     []string
	Error            string
	TOTPEnabled      bool
	PasskeyOnly      bool
	RecoveryKeySlots []int
}

type userSecuritySession struct {
	ID         string
	IPAddress  string
	UserAgent  string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastActive time.Time
	Current    bool
}

type userSecuritySessionsPageData struct {
	PageData
	Sessions []userSecuritySession
	Notice   string
}

func (s *Server) handleUserRecoveryPage(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	data := userRecoveryPageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "user_security.recovery_title"), Active: "security", User: &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}}}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.rejectCSRF(w, r)
			return
		}
		status, err := s.userTOTPService.GetSecurityStatus(r.Context(), user.ID)
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_security.recovery_unavailable"), err)
			return
		}
		if _, err := s.userService.VerifyCurrentPassword(r.Context(), user.ID, r.FormValue("current_password")); err != nil {
			data.Error = i18n.T(requestPageLanguage(r), "user_security.error_current_password")
			w.WriteHeader(http.StatusUnauthorized)
		} else if status.TOTPEnabled && !s.userTOTPService.VerifyTOTP(r.Context(), user.ID, r.FormValue("totp_code")) {
			data.Error = i18n.T(requestPageLanguage(r), "user_security.error_totp_code")
			w.WriteHeader(http.StatusUnauthorized)
		} else if !status.TOTPEnabled && hasEnabledUserPasskey(status.Passkeys) {
			data.Error = i18n.T(requestPageLanguage(r), "user_security.passkey_recovery_no_javascript")
			w.WriteHeader(http.StatusUnauthorized)
		} else if !status.TOTPEnabled && strings.TrimSpace(r.FormValue("totp_code")) != "" {
			data.Error = i18n.T(requestPageLanguage(r), "user_security.error_totp_code")
			w.WriteHeader(http.StatusUnauthorized)
		} else if data.RecoveryKeys, err = s.userTOTPService.RegenerateRecoveryCodes(r.Context(), user.ID); err != nil {
			data.Error = i18n.T(requestPageLanguage(r), "user_security.error_recovery_regenerate")
			w.WriteHeader(http.StatusBadRequest)
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	status, err := s.userTOTPService.GetSecurityStatus(r.Context(), user.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_security.recovery_unavailable"), err)
		return
	}
	data.Remaining = status.RecoveryKeysRemaining
	data.TOTPEnabled = status.TOTPEnabled
	data.PasskeyOnly = !status.TOTPEnabled && hasEnabledUserPasskey(status.Passkeys)
	if data.PasskeyOnly {
		data.PageScripts = []string{"user-recovery"}
		data.RecoveryKeySlots = make([]int, 10)
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_recovery.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_security.recovery_render_error"), err)
	}
}

func hasEnabledUserPasskey(passkeys []users.PasskeySummary) bool {
	for _, passkey := range passkeys {
		if passkey.Enabled {
			return true
		}
	}
	return false
}

func (s *Server) handleUserSecuritySessionsPage(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || len(r.PostForm) != 1 || len(r.PostForm["csrf_token"]) != 1 || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			localizedHTTPError(w, r, http.StatusForbidden, "errors.request_invalid")
			return
		}
		id := r.PathValue("session_id")
		if id == "" || len(id) > 64 {
			localizedHTTPError(w, r, http.StatusNotFound, "errors.session_not_found")
			return
		}
		query, err := resolveServerSQL(`UPDATE user_sessions SET expires_at = ? WHERE id = ? AND user_id = ? AND expires_at > ?`, s.db.GetType())
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_security.sessions_unavailable"), err)
			return
		}
		revoked := false
		now := time.Now().UTC().Unix()
		err = s.db.WriteForTable(r.Context(), "user_sessions", func(tx *sql.Tx) error {
			result, err := tx.ExecContext(r.Context(), query, now, id, user.ID, now)
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			revoked = changed == 1
			return err
		})
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_security.sessions_unavailable"), err)
			return
		}
		if !revoked {
			localizedHTTPError(w, r, http.StatusNotFound, "errors.session_not_found")
			return
		}
		claims := users.GetClaimsFromContext(r.Context())
		if claims != nil && claims.ID == id {
			details := "session_duration=unknown"
			if claims.IssuedAt != nil {
				details = "session_duration=" + time.Since(claims.IssuedAt.Time).Round(time.Second).String()
			}
			s.logAuthAudit(r, "user.logout", "user", claims.Subject, "user", details, int64(user.ID), true)
			expireCookie(w, r, users.AuthCookieName, s)
			if token, err := s.csrfManager.GenerateToken(""); err == nil {
				s.SetCSRFCookie(w, token, r)
			}
			w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/users/security/sessions?revoked=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	query, err := resolveServerSQL(`SELECT id, ip_address, user_agent, created_at, expires_at, last_active FROM user_sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_active DESC`, s.db.GetType())
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_security.sessions_unavailable"), err)
		return
	}
	claims := users.GetClaimsFromContext(r.Context())
	sessions := make([]userSecuritySession, 0)
	if err := s.db.Read(r.Context(), func(read database.ReadQuerier) error {
		rows, err := read.Query(query, user.ID, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id, ipAddress, userAgent string
			var createdAt, expiresAt, lastActive int64
			if err := rows.Scan(&id, &ipAddress, &userAgent, &createdAt, &expiresAt, &lastActive); err != nil {
				return err
			}
			sessions = append(sessions, userSecuritySession{
				ID: id, IPAddress: ipAddress, UserAgent: userAgent,
				CreatedAt: time.Unix(createdAt, 0).UTC(), ExpiresAt: time.Unix(expiresAt, 0).UTC(),
				LastActive: time.Unix(lastActive, 0).UTC(), Current: claims != nil && claims.ID == id,
			})
		}
		return rows.Err()
	}); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_security.sessions_unavailable"), err)
		return
	}
	data := userSecuritySessionsPageData{
		PageData: PageData{Title: i18n.T(requestPageLanguage(r), "user_security.sessions_title"), Active: "security", User: &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}},
		Sessions: sessions,
	}
	if r.URL.Query().Get("revoked") == "1" {
		data.Notice = i18n.T(requestPageLanguage(r), "user_security.sessions_revoked")
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_security_sessions.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_security.sessions_render_error"), err)
	}
}

func (s *Server) handleUserSecurityPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		user := users.GetUserFromContext(r.Context())
		if user == nil || user.IsAdmin {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.renderUserSecurityPageError(w, r, "user_security.error_form_expired", http.StatusBadRequest)
			return
		}
		if _, err := s.userService.VerifyCurrentPassword(r.Context(), user.ID, r.FormValue("current_password")); err != nil {
			s.renderUserSecurityPageError(w, r, "user_security.error_current_password", http.StatusUnauthorized)
			return
		}
		update := &users.UpdateUserRequest{Password: r.FormValue("new_password")}
		if err := update.Validate(); err != nil {
			s.renderUserSecurityPageError(w, r, "user_security.error_password_minimum", http.StatusBadRequest)
			return
		}
		if _, err := s.userService.Update(r.Context(), user.ID, update); err != nil {
			if key := passwordInputErrorKey(err); key != "" {
				s.renderUserSecurityPageError(w, r, "user_security."+key, http.StatusBadRequest)
				return
			}
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_security.error_password_change"), err)
			return
		}
		http.Redirect(w, r, "/users/security?password=updated", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	s.renderUserSecurityPage(w, r)
}

func (s *Server) handleUserTOTPSetupPage(w http.ResponseWriter, r *http.Request, step string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.renderUserSecurityPageError(w, r, "user_security.error_form_expired", http.StatusBadRequest)
		return
	}
	data := userSecurityPageData{TOTPSetup: true}
	switch step {
	case "start":
		setup, err := s.userTOTPService.StartTOTPSetup(r.Context(), user.ID, r.FormValue("current_password"))
		if err != nil {
			s.renderUserSecurityPageError(w, r, "user_security.error_totp_setup", http.StatusBadRequest)
			return
		}
		data.TOTPSecret = setup.Secret
		data.TOTPQRCode = htmltemplate.URL(userTOTPQRCodeDataURI(setup.ProvisioningURI))
	case "verify":
		codes, acknowledgementID, err := s.userTOTPService.ConfirmTOTPSetupWithAcknowledgement(r.Context(), user.ID, r.FormValue("code"))
		if err != nil {
			s.renderUserSecurityPageError(w, r, "user_security.error_totp_confirm", http.StatusBadRequest)
			return
		}
		data.TOTPSetup = false
		data.RecoveryKeys = codes
		data.RecoveryAcknowledgementID = acknowledgementID
	default:
		http.NotFound(w, r)
		return
	}
	s.renderUserSecurityPageData(w, r, data, http.StatusOK)
}

func (s *Server) handleUserTOTPDisablePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.renderUserSecurityPageError(w, r, "user_security.error_form_expired", http.StatusBadRequest)
		return
	}
	if _, err := s.userService.VerifyCurrentPassword(r.Context(), user.ID, r.FormValue("current_password")); err != nil {
		s.renderUserSecurityPageError(w, r, "user_security.error_current_password", http.StatusUnauthorized)
		return
	}
	totpCode := strings.TrimSpace(r.FormValue("totp_code"))
	recoveryKey := strings.TrimSpace(r.FormValue("recovery_key"))
	if (totpCode == "") == (recoveryKey == "") {
		s.renderUserSecurityPageError(w, r, "user_security.error_proof_choice", http.StatusUnprocessableEntity)
		return
	}
	proof := totpCode
	if proof == "" {
		proof = recoveryKey
	}
	if err := s.userTOTPService.DisableTOTP(r.Context(), user.ID, proof); err != nil {
		s.renderUserSecurityPageError(w, r, "user_security.error_totp_disable", http.StatusBadRequest)
		return
	}
	s.notifyTwoFactorChanged(r.Context(), r, user.ID, false, false)
	http.Redirect(w, r, "/users/security", http.StatusSeeOther)
}

func (s *Server) handleUserRecoveryKeysAckPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.renderUserSecurityPageError(w, r, "user_security.error_form_expired", http.StatusBadRequest)
		return
	}
	if r.FormValue("recovery_keys_saved") != "on" {
		s.renderUserSecurityPageError(w, r, "user_security.error_recovery_saved", http.StatusBadRequest)
		return
	}
	acknowledgementID := strings.TrimSpace(r.FormValue("acknowledgement_id"))
	if acknowledgementID == "" || r.FormValue("acknowledged") != "true" {
		s.renderUserSecurityPageError(w, r, "user_security.error_recovery_ack_invalid", http.StatusBadRequest)
		return
	}
	var err error
	if r.FormValue("credential_type") == "passkey" {
		err = s.userService.AcknowledgePasskeyRecoveryCodes(r.Context(), user.ID, acknowledgementID)
	} else if r.FormValue("credential_type") == "totp" {
		err = s.userTOTPService.AcknowledgeTOTPRecoveryCodesWithID(r.Context(), user.ID, acknowledgementID)
	} else {
		err = fmt.Errorf("invalid credential type")
	}
	if err != nil {
		s.renderUserSecurityPageError(w, r, "user_security.error_recovery_ack_failed", http.StatusBadRequest)
		return
	}
	if r.FormValue("credential_type") == "totp" {
		s.notifyTwoFactorChanged(r.Context(), r, user.ID, false, true)
	}
	http.Redirect(w, r, "/users/security", http.StatusSeeOther)
}

func (s *Server) handleUserPasskeysPage(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.renderUserSecurityPageError(w, r, "user_security.error_form_expired", http.StatusBadRequest)
			return
		}
		if r.FormValue("action") != "revoke" {
			s.renderUserSecurityPageError(w, r, "user_security.error_passkey_action", http.StatusBadRequest)
			return
		}
		if err := s.userService.RevokePasskey(r.Context(), user.ID, r.FormValue("credential_id")); err != nil {
			s.renderUserSecurityPageError(w, r, "user_security.error_passkey_remove", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/users/security/passkeys?removed=1", http.StatusSeeOther)
		return
	}
	s.renderUserSecurityPage(w, r)
}

func (s *Server) renderUserSecurityPage(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	status, err := s.userTOTPService.GetSecurityStatus(r.Context(), user.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Account security is unavailable", err)
		return
	}
	data := userSecurityPageData{
		PageData: PageData{Title: i18n.T(requestPageLanguage(r), "user_security.title"), Active: "security", User: &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}},
		Status:   status,
	}
	if r.URL.Query().Get("password") == "updated" {
		data.Error = i18n.T(requestPageLanguage(r), "user_security.notice_password_updated")
	}
	if r.URL.Query().Get("removed") == "1" {
		data.Error = i18n.T(requestPageLanguage(r), "user_security.notice_passkey_removed")
	}
	s.renderUserSecurityPageData(w, r, data, http.StatusOK)
}

func (s *Server) renderUserSecurityPageError(w http.ResponseWriter, r *http.Request, message string, statusCode int) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	status, err := s.userTOTPService.GetSecurityStatus(r.Context(), user.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Account security is unavailable", err)
		return
	}
	data := userSecurityPageData{
		PageData: PageData{Title: i18n.T(requestPageLanguage(r), "user_security.title"), Active: "security", User: &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}},
		Status:   status, Error: i18n.T(requestPageLanguage(r), strings.TrimSpace(message)),
	}
	s.renderUserSecurityPageData(w, r, data, statusCode)
}

func (s *Server) renderUserSecurityPageData(w http.ResponseWriter, r *http.Request, data userSecurityPageData, statusCode int) {
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(statusCode)
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_security.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render account security page", err)
	}
}

func userTOTPQRCodeDataURI(uri string) string {
	png, err := qrcode.Encode(uri, qrcode.Medium, 256)
	if err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
}
