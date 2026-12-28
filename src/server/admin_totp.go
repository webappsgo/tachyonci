package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
)

type adminTOTPRequest struct {
	Password          string `json:"password"`
	CurrentPassword   string `json:"current_password"`
	Code              string `json:"code"`
	TOTPCode          string `json:"totp_code"`
	RecoveryKey       string `json:"recovery_key"`
	AcknowledgementID string `json:"acknowledgement_id"`
	PartialToken      string `json:"partial_token"`
	ReturnTo          string `json:"return_to"`
}

type adminRecoveryKeysRequest struct {
	CurrentPassword string          `json:"current_password"`
	TOTPCode        string          `json:"totp_code"`
	ChallengeID     string          `json:"challenge_id"`
	Credential      json.RawMessage `json:"credential"`
}

type adminSecurityPageData struct {
	PageData
	AdminUsername     string
	Status            admin.SecurityStatus
	TOTPEnabled       bool
	HasPasskey        bool
	TOTPStage         string
	TOTPSecret        string
	TOTPURI           string
	TOTPQRCode        string
	RecoveryCodes     []string
	AcknowledgementID string
	PartialToken      string
	Error             string
	Sessions          []adminSessionView
}

func (s *Server) handleAdminTOTPLoginPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	cookie, err := r.Cookie(admin.AdminCookieName)
	if err != nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	claims, err := s.validateAdminPartialSession(r.Context(), cookie.Value)
	if err != nil {
		expireCookie(w, r, admin.AdminCookieName, s)
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	account, err := s.adminService.GetByID(r.Context(), claims.AdminID)
	if err != nil || !account.Enabled || account.Username != claims.Username {
		expireCookie(w, r, admin.AdminCookieName, s)
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	s.renderAdminTOTPLogin(w, r, cookie.Value, "", http.StatusOK)
}

func (s *Server) handleAdminSecurityPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	status, err := s.adminService.GetSecurityStatus(r.Context(), account.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.account_security_unavailable"), err)
		return
	}
	data := adminSecurityPageData{}
	if cookie, err := r.Cookie(admin.AdminCookieName); err == nil {
		if claims, err := s.adminSessions.Validate(cookie.Value); err == nil && claims.AdminID == account.ID {
			query, queryErr := resolveServerSQL(`SELECT id, created_at, last_active, ip_address, COALESCE(user_agent, '') FROM admin_sessions WHERE admin_id = ? AND expires_at > ? ORDER BY last_active DESC`, s.db.GetType())
			if queryErr == nil {
				queryErr = s.db.Read(r.Context(), func(read database.ReadQuerier) error {
					rows, err := read.Query(query, account.ID, time.Now().UTC().Unix())
					if err != nil {
						return err
					}
					for rows.Next() {
						var item adminSessionView
						if err := rows.Scan(&item.ID, &item.CreatedAt, &item.LastSeen, &item.IP, &item.UserAgent); err != nil {
							_ = rows.Close()
							return err
						}
						item.Current = item.ID == claims.ID
						data.Sessions = append(data.Sessions, item)
					}
					if err := rows.Err(); err != nil {
						_ = rows.Close()
						return err
					}
					if err := rows.Close(); err != nil {
						return err
					}
					return nil
				})
			}
			if queryErr != nil {
				log.Printf("list administrator sessions: %v", queryErr)
			}
		}
	}
	s.renderAdminSecurityPage(w, r, account.Username, status, data, http.StatusOK)
}

func (s *Server) handleAdminSecurityStatusAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	status, err := s.adminService.GetSecurityStatus(r.Context(), account.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.account_security_unavailable")
		return
	}
	writePreferenceJSON(w, http.StatusOK, status)
}

func (s *Server) handleAdminTOTPSetupAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if isHTMLForm(r) && !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	if !s.adminMFAAllows("totp") {
		s.writeAdminTOTPError(w, r, account.Username, http.StatusForbidden, "TOTP is disabled by administrator policy", false)
		return
	}
	request, err := decodeAdminTOTPRequest(w, r)
	if err != nil {
		s.writeAdminTOTPError(w, r, account.Username, http.StatusBadRequest, "invalid TOTP setup request", request.ReturnTo == "setup")
		return
	}
	if request.ReturnTo == "setup" && !s.requireSetupProgress(w, r, 4) {
		return
	}
	password := request.CurrentPassword
	if password == "" {
		password = request.Password
	}
	setup, err := s.adminService.StartTOTPSetup(r.Context(), account.ID, password)
	if err != nil {
		s.writeAdminTOTPError(w, r, account.Username, http.StatusBadRequest, err.Error(), request.ReturnTo == "setup")
		return
	}
	if isHTMLForm(r) {
		if request.ReturnTo == "setup" {
			data := s.setupPageData(r, 4)
			data.TOTPStage = "verify"
			data.TOTPSecret = setup.Secret
			data.TOTPURI = setup.ProvisioningURI
			data.TOTPQRCode = totpQRCodeDataURI(setup.ProvisioningURI)
			s.renderSetupPage(w, r, data, http.StatusOK)
			return
		}
		status, _ := s.adminService.GetSecurityStatus(r.Context(), account.ID)
		data := adminSecurityPageData{TOTPStage: "verify", TOTPSecret: setup.Secret, TOTPURI: setup.ProvisioningURI, TOTPQRCode: totpQRCodeDataURI(setup.ProvisioningURI)}
		s.renderAdminSecurityPage(w, r, account.Username, status, data, http.StatusOK)
		return
	}
	writePreferenceJSON(w, http.StatusOK, setup)
}

func (s *Server) handleAdminTOTPEnableAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if isHTMLForm(r) && !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	if !s.adminMFAAllows("totp") {
		s.writeAdminTOTPError(w, r, account.Username, http.StatusForbidden, "TOTP is disabled by administrator policy", false)
		return
	}
	request, err := decodeAdminTOTPRequest(w, r)
	if err != nil {
		s.writeAdminTOTPError(w, r, account.Username, http.StatusBadRequest, "invalid TOTP confirmation request", request.ReturnTo == "setup")
		return
	}
	if request.ReturnTo == "setup" && !s.requireSetupProgress(w, r, 4) {
		return
	}
	codes, acknowledgementID, err := s.adminService.ConfirmTOTPSetupWithAcknowledgement(r.Context(), account.ID, request.Code)
	if err != nil {
		s.writeAdminTOTPError(w, r, account.Username, http.StatusBadRequest, err.Error(), request.ReturnTo == "setup")
		return
	}
	if isHTMLForm(r) {
		if request.ReturnTo == "setup" {
			data := s.setupPageData(r, 4)
			data.TOTPStage = "recovery"
			data.RecoveryCodes = codes
			s.renderSetupPage(w, r, data, http.StatusOK)
			return
		}
		status, _ := s.adminService.GetSecurityStatus(r.Context(), account.ID)
		data := adminSecurityPageData{TOTPStage: "recovery", RecoveryCodes: codes, AcknowledgementID: acknowledgementID}
		s.renderAdminSecurityPage(w, r, account.Username, status, data, http.StatusOK)
		return
	}
	writePreferenceJSON(w, http.StatusOK, map[string]any{"recovery_keys": codes, "acknowledgement_id": acknowledgementID, "enabled": false, "acknowledgement_required": true})
}

func (s *Server) handleAdminTOTPDisableAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if isHTMLForm(r) && !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	request, err := decodeAdminTOTPRequest(w, r)
	if err != nil {
		s.writeAdminTOTPError(w, r, account.Username, http.StatusBadRequest, "invalid TOTP disable request", false)
		return
	}
	if _, err := s.adminService.VerifyCurrentPassword(r.Context(), account.ID, request.CurrentPassword); err != nil {
		s.writeAdminTOTPError(w, r, account.Username, http.StatusUnauthorized, "current password is incorrect", false)
		return
	}
	totpCode := strings.TrimSpace(request.TOTPCode)
	recoveryKey := strings.TrimSpace(request.RecoveryKey)
	if (totpCode == "") == (recoveryKey == "") {
		s.writeAdminTOTPError(w, r, account.Username, http.StatusUnprocessableEntity, "provide exactly one authenticator code or recovery key", false)
		return
	}
	status, err := s.adminService.GetSecurityStatus(r.Context(), account.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Account security is unavailable", err)
		return
	}
	if !status.TOTPEnabled {
		s.writeAdminTOTPError(w, r, account.Username, http.StatusBadRequest, "TOTP is not enabled", false)
		return
	}
	if s.config.Server.MFA.Enabled && s.adminMFAAllows("totp") {
		remaining := false
		if s.adminMFAAllows("passkey") {
			for _, passkey := range status.Passkeys {
				remaining = remaining || passkey.Enabled
			}
		}
		if !remaining {
			if isHTMLForm(r) {
				s.writeAdminTOTPError(w, r, account.Username, http.StatusConflict, "MFA_REQUIRED", false)
				return
			}
			apiresponse.ErrorWithStatus(w, http.StatusConflict, "MFA_REQUIRED", "at least one allowed second factor must remain enrolled")
			return
		}
	}
	proof := totpCode
	if proof == "" {
		proof = recoveryKey
	}
	if err := s.adminService.DisableTOTP(r.Context(), account.ID, proof); err != nil {
		s.writeAdminTOTPError(w, r, account.Username, http.StatusBadRequest, "The authenticator or recovery code is invalid.", false)
		return
	}
	s.notifyTwoFactorChanged(r.Context(), r, account.ID, true, false)
	if isHTMLForm(r) {
		http.Redirect(w, r, s.adminSecurityPath(account.Username), http.StatusSeeOther)
		return
	}
	writePreferenceJSON(w, http.StatusOK, map[string]bool{"enabled": false})
}

func (s *Server) handleAdminTOTPRecoveryKeysAPI(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	form := isHTMLForm(r)
	if form && !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	if account.Username != username {
		apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.admin_profile_mismatch")
		return
	}
	var request adminRecoveryKeysRequest
	if form {
		if err := r.ParseForm(); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
			return
		}
		request.CurrentPassword = r.FormValue("current_password")
		request.TOTPCode = r.FormValue("totp_code")
		request.ChallengeID = r.FormValue("challenge_id")
		request.Credential = json.RawMessage(r.FormValue("credential"))
	} else {
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
			return
		}
	}
	if _, err := s.adminService.VerifyCurrentPassword(r.Context(), account.ID, request.CurrentPassword); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	status, err := s.adminService.GetSecurityStatus(r.Context(), account.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.account_security_unavailable")
		return
	}
	if !s.verifyAdminTokenSecondFactor(r, account.ID, status, request.TOTPCode, request.ChallengeID, request.Credential) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	codes, err := s.adminService.RegenerateRecoveryCodes(r.Context(), account.ID)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "recovery keys could not be regenerated")
		return
	}
	if form {
		updated, _ := s.adminService.GetSecurityStatus(r.Context(), account.ID)
		data := adminSecurityPageData{TOTPStage: "recovery-regenerated", RecoveryCodes: codes}
		s.renderAdminSecurityPage(w, r, account.Username, updated, data, http.StatusOK)
		return
	}
	apiresponse.Success(w, map[string]any{"recovery_keys": codes})
}

func (s *Server) handleAdminTOTPVerifyAPI(w http.ResponseWriter, r *http.Request) {
	s.finishAdminTOTPLogin(w, r, false)
}

func (s *Server) handleAdminTOTPRecoveryAPI(w http.ResponseWriter, r *http.Request) {
	s.finishAdminTOTPLogin(w, r, true)
}

func (s *Server) finishAdminTOTPLogin(w http.ResponseWriter, r *http.Request, recoveryOnly bool) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	form := isHTMLForm(r)
	if form && !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	request, err := decodeAdminTOTPRequest(w, r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}
	partial, err := s.validateAdminPartialSession(r.Context(), request.PartialToken)
	if err != nil {
		s.finishUserTOTPLogin(w, r, request, recoveryOnly, form)
		return
	}
	if !s.isAllowlistedRequest(r) && s.loginLimiter != nil && s.loginLimiter.attemptForLogin(loginClientAddress(r), partial.Username) {
		s.logLoginRateLimit(r)
		s.writeTOTPLoginFailure(w, r, request.PartialToken, form, http.StatusTooManyRequests)
		return
	}
	valid := false
	if !recoveryOnly {
		valid = s.adminService.VerifyTOTP(r.Context(), partial.AdminID, request.Code)
	} else {
		valid = s.adminService.ConsumeRecoveryCode(r.Context(), partial.AdminID, request.Code)
	}
	if !valid {
		if !s.isAllowlistedRequest(r) && s.loginLimiter != nil && s.loginLimiter.failure(loginClientAddress(r)) {
			s.logLoginRateLimit(r)
		}
		s.logAuthAudit(r, "admin.login_failed", "anonymous", partial.Username, "admin", "reason=invalid_two_factor", 0, false)
		s.writeTOTPLoginFailure(w, r, request.PartialToken, form, http.StatusUnauthorized)
		return
	}
	account, err := s.adminService.GetByID(r.Context(), partial.AdminID)
	if err != nil || !account.Enabled || account.Username != partial.Username {
		s.writeTOTPLoginFailure(w, r, "", form, http.StatusUnauthorized)
		return
	}
	consumed, err := s.consumeAdminPartialSession(r.Context(), request.PartialToken, partial)
	if err != nil || !consumed {
		s.writeTOTPLoginFailure(w, r, "", form, http.StatusUnauthorized)
		return
	}
	tokenValue := ""
	if form {
		source := partial.Source
		if source == "" {
			source = "local"
		}
		token, err := s.adminSessions.GenerateWithMetadataSource(account, source, "password", loginClientAddress(r), r.UserAgent())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.token_generation_failed")
			return
		}
		if partial.IDPSID != "" || partial.IDPSub != "" {
			if err := s.adminSessions.SetOIDCSessionIdentity(token, partial.IDPSID, partial.IDPSub); err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.token_generation_failed")
				return
			}
		}
		tokenValue = token
	} else {
		token, err := s.adminService.CreateLoginAPIToken(r.Context(), account.ID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.token_generation_failed")
			return
		}
		tokenValue = token.Token
	}
	auditAdminLogin(s, r, account)
	if recoveryOnly {
		if status, statusErr := s.adminService.GetSecurityStatus(r.Context(), account.ID); statusErr == nil {
			s.notifyRecoveryKeyUsed(r.Context(), r, account.ID, true, status.RecoveryKeysRemaining)
		} else {
			log.Printf("admin recovery-key status unavailable after use for account %d: %v", account.ID, statusErr)
		}
	}
	if form {
		expireCookie(w, r, "user_session", s)
		s.setSessionCookie(w, r, admin.AdminCookieName, tokenValue, s.sessionCookieMaxAge(true), http.SameSiteStrictMode)
		if recoveryOnly {
			http.Redirect(w, r, s.adminSecurityPath(account.Username), http.StatusSeeOther)
			return
		}
		if pending, pendingErr := s.adminService.SetupRequired(r.Context()); pendingErr == nil && pending {
			http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/setup?step=2", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/server/"+s.config.Server.AdminPath, http.StatusSeeOther)
		return
	}
	response := map[string]any{"authenticated": true, "type": "admin", "token": tokenValue}
	if recoveryOnly {
		status, statusErr := s.adminService.GetSecurityStatus(r.Context(), account.ID)
		if statusErr == nil {
			response["remaining_keys"] = status.RecoveryKeysRemaining
		}
		response["security_path"] = s.adminSecurityPath(account.Username)
	}
	writePreferenceJSON(w, http.StatusOK, response)
}

func (s *Server) writeTOTPLoginFailure(w http.ResponseWriter, r *http.Request, partial string, form bool, status int) {
	if form {
		s.renderAdminTOTPLogin(w, r, partial, i18n.T(requestPageLanguage(r), "admin_totp_login.error_invalid"), status)
		return
	}
	apiresponse.ErrorWithStatusKey(w, r, status, "INVALID_TWO_FACTOR", "admin_totp_login.error_invalid")
}

func (s *Server) renderAdminTOTPLogin(w http.ResponseWriter, r *http.Request, partial, message string, status int) {
	data := adminSecurityPageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "admin_totp_login.title"), NoIndex: true}, PartialToken: partial, Error: message}
	partialRequest := r.Clone(r.Context())
	if partial != "" {
		partialRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: partial})
		http.SetCookie(w, &http.Cookie{Name: admin.AdminCookieName, Value: partial, Path: "/", MaxAge: 5 * 60, HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode})
	}
	data.CSRFToken = s.GetCSRFToken(partialRequest)
	s.SetCSRFCookie(w, data.CSRFToken, partialRequest)
	s.populatePageData(&data.PageData, partialRequest)
	data.CSRFToken = s.GetCSRFToken(partialRequest)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(status)
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "auth/auth_2fa.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "admin_totp_login.error_render"), err)
	}
}

func (s *Server) renderAdminSecurityPage(w http.ResponseWriter, r *http.Request, username string, status admin.SecurityStatus, data adminSecurityPageData, code int) {
	data.PageData = PageData{NoIndex: true}
	data.AdminUsername = username
	data.Status = status
	data.TOTPEnabled = status.TOTPEnabled
	for _, passkey := range status.Passkeys {
		data.HasPasskey = data.HasPasskey || passkey.Enabled
	}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "user_security.title")
	for index := range data.Sessions {
		data.Sessions[index].CreatedAtDisplay = i18n.FormatTimeWithPreferences(time.Unix(data.Sessions[index].CreatedAt, 0), data.Lang, data.TimeZone, data.DateFormat, data.TimeFormat)
		data.Sessions[index].LastSeenDisplay = i18n.FormatTimeWithPreferences(time.Unix(data.Sessions[index].LastSeen, 0), data.Lang, data.TimeZone, data.DateFormat, data.TimeFormat)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if code != 0 {
		w.WriteHeader(code)
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "admin/security.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "errors.account_security_unavailable"), err)
	}
}

func (s *Server) writeAdminTOTPError(w http.ResponseWriter, r *http.Request, username string, status int, message string, setup bool) {
	if !isHTMLForm(r) {
		apiresponse.ErrorForStatusKey(w, r, status, "errors.second_factor_unavailable")
		return
	}
	if setup {
		data := s.setupPageData(r, 4)
		data.Error = i18n.T(requestPageLanguage(r), adminSecurityErrorKey(status, message))
		s.renderSetupPage(w, r, data, status)
		return
	}
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	securityStatus, _ := s.adminService.GetSecurityStatus(r.Context(), account.ID)
	s.renderAdminSecurityPage(w, r, username, securityStatus, adminSecurityPageData{Error: i18n.T(requestPageLanguage(r), adminSecurityErrorKey(status, message))}, status)
}

func adminSecurityErrorKey(status int, message string) string {
	switch message {
	case "invalid TOTP setup request", "invalid TOTP confirmation request", "invalid TOTP disable request":
		return "errors.request_body_invalid"
	case "current password is incorrect":
		return "user_security.error_current_password"
	case "provide exactly one authenticator code or recovery key":
		return "user_security.error_proof_choice"
	case "TOTP is not enabled":
		return "user_security.error_totp_disable"
	case "The authenticator or recovery code is invalid.":
		return "user_security.error_totp_code"
	default:
		if status >= http.StatusInternalServerError {
			return "errors.account_security_unavailable"
		}
		return "user_security.error_totp_setup"
	}
}

func (s *Server) adminProfileFromRequest(w http.ResponseWriter, r *http.Request) (*admin.Account, bool) {
	account := admin.FromContext(r.Context())
	if account == nil {
		var err error
		account, err = s.adminMiddleware.SessionFromRequest(r)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
			return nil, false
		}
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	profileIndex := -1
	for index, part := range parts {
		if part == "profile" {
			profileIndex = index
			break
		}
	}
	if profileIndex < 1 || parts[profileIndex-1] != account.Username {
		apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.admin_profile_access_denied")
		return nil, false
	}
	return account, true
}

func (s *Server) adminSecurityPath(username string) string {
	return "/server/" + s.config.Server.AdminPath + "/" + username + "/profile/security"
}

func decodeAdminTOTPRequest(w http.ResponseWriter, r *http.Request) (adminTOTPRequest, error) {
	var request adminTOTPRequest
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&request)
		return request, err
	}
	if err := r.ParseForm(); err != nil {
		return request, err
	}
	request.Password = r.FormValue("password")
	request.CurrentPassword = r.FormValue("current_password")
	request.Code = r.FormValue("code")
	request.TOTPCode = r.FormValue("totp_code")
	request.RecoveryKey = r.FormValue("recovery_key")
	request.PartialToken = r.FormValue("partial_token")
	request.ReturnTo = r.FormValue("return_to")
	return request, nil
}

func totpQRCodeDataURI(uri string) string {
	png, err := qrcode.Encode(uri, qrcode.Medium, 256)
	if err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
}

func isHTMLForm(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded")
}
