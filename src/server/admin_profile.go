package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

type adminProfilePageData struct {
	PageData
	Email       string
	Error       string
	Notice      string
	Issued      string
	TOTPEnabled bool
	HasPasskey  bool
}

func (s *Server) registerAdminProfileRoutes() {
	apiRoot := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath
	base := apiRoot + "/{admin_username}"
	handler := http.HandlerFunc(s.requireAdminProfileAPI(http.HandlerFunc(s.handleAdminProfileSubroutes)).ServeHTTP)
	for _, route := range []struct {
		method  string
		path    string
		summary string
	}{
		{http.MethodGet, base + "/profile", "Read the signed-in administrator profile"},
		{http.MethodPatch, base + "/profile", "Update the signed-in administrator profile"},
		{http.MethodPost, base + "/profile/password", "Change the signed-in administrator password"},
		{http.MethodGet, base + "/profile/token", "Read signed-in administrator profile-token metadata"},
		{http.MethodPost, base + "/profile/token", "Create or rotate the signed-in administrator profile token"},
		{http.MethodGet, base + "/profile/security", "Read signed-in administrator security status"},
		{http.MethodPost, base + "/profile/security/totp/setup", "Start administrator authenticator setup"},
		{http.MethodPost, base + "/profile/security/totp/verify", "Verify administrator authenticator setup"},
		{http.MethodPost, base + "/profile/security/passkey/setup", "Start administrator passkey setup"},
		{http.MethodPost, base + "/profile/security/passkey/register", "Complete administrator passkey registration"},
		{http.MethodPost, base + "/profile/security/totp/disable", "Disable administrator authenticator two-factor authentication"},
		{http.MethodPost, base + "/profile/security/totp/recovery-keys", "Regenerate administrator recovery keys"},
		{http.MethodPatch, base + "/profile/security/passkey/{id}", "Rename an administrator passkey"},
		{http.MethodDelete, base + "/profile/security/passkey/{id}", "Revoke an administrator passkey"},
		{http.MethodPost, base + "/profile/security/recovery-keys/ack", "Acknowledge administrator recovery keys"},
		{http.MethodPost, base + "/profile/security/reauthenticate/passkey/challenge", "Create an administrator passkey reauthentication challenge"},
		{http.MethodGet, base + "/profile/security/sessions", "List signed-in administrator sessions"},
		{http.MethodDelete, base + "/profile/security/sessions/{id}", "Revoke a signed-in administrator session"},
		{http.MethodGet, base + "/preferences", "Read signed-in administrator preferences"},
		{http.MethodPatch, base + "/preferences", "Update signed-in administrator preferences"},
		{http.MethodGet, base + "/notifications", "Read signed-in administrator notifications"},
		{http.MethodDelete, base + "/notifications", "Clear signed-in administrator notifications"},
		{http.MethodPost, base + "/notifications/read-all", "Mark all signed-in administrator notifications read"},
		{http.MethodPost, base + "/notifications/{notification_id}/read", "Mark one signed-in administrator notification read"},
		{http.MethodGet, base + "/notifications/preferences", "Read signed-in administrator notification preferences"},
		{http.MethodPatch, base + "/notifications/preferences", "Update signed-in administrator notification preferences"},
		{http.MethodGet, base + "/notifications/ws", "Open the signed-in administrator notification WebSocket"},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Listed: false, Handler: handler,
		})
	}
}

func (s *Server) requireAdminProfileAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requireAdminUserAPI(next).ServeHTTP(w, r)
	})
}

func (s *Server) handleAdminProfileSubroutes(w http.ResponseWriter, r *http.Request) {
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/"
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/"), "/")
	if len(parts) > 0 && parts[0] != "" {
		r.SetPathValue("admin_username", parts[0])
	}
	if len(parts) == 1 && parts[0] == "notifications" {
		s.handleAdminNotificationPolicyAPI(w, r)
		return
	}
	if len(parts) >= 2 && parts[1] == "notifications" {
		account, ok := s.adminPersonalAccount(w, r)
		if !ok {
			return
		}
		switch {
		case len(parts) == 2:
			s.handleAdminPersonalNotificationsAPI(w, r, account)
		case len(parts) == 3 && parts[2] == "preferences":
			s.handleAdminNotificationPreferencesAPI(w, r)
		case len(parts) == 3 && parts[2] == "ws":
			s.handleAdminNotificationsWebSocket(w, r)
		case len(parts) == 3 && parts[2] == "read-all":
			s.handleAdminPersonalNotificationsAPI(w, r, account)
		case len(parts) == 4 && parts[3] == "read":
			r.SetPathValue("notification_id", parts[2])
			s.handleAdminPersonalNotificationsAPI(w, r, account)
		default:
			apiresponse.ErrorForStatus(w, http.StatusNotFound, "notification route not found")
		}
		return
	}
	if len(parts) == 2 && parts[1] == "profile" {
		s.handleAdminProfileAPI(w, r)
		return
	}
	if len(parts) == 2 && parts[1] == "preferences" {
		s.handleAdminUIPreferencesAPI(w, r)
		return
	}
	if len(parts) == 3 && parts[1] == "profile" && parts[2] == "password" {
		s.handleAdminProfilePasswordAPI(w, r)
		return
	}
	if len(parts) == 3 && parts[1] == "profile" && parts[2] == "token" {
		s.handleAdminProfileTokenAPI(w, r)
		return
	}
	if len(parts) == 3 && parts[1] == "profile" && parts[2] == "security" {
		s.handleAdminSecurityStatusAPI(w, r)
		return
	}
	if len(parts) == 4 && parts[1] == "profile" && parts[2] == "security" && parts[3] == "sessions" {
		s.handleAdminSessionsAPI(w, r, parts[0], "")
		return
	}
	if len(parts) == 5 && parts[1] == "profile" && parts[2] == "security" && parts[3] == "sessions" {
		s.handleAdminSessionsAPI(w, r, parts[0], parts[4])
		return
	}
	if len(parts) == 5 && parts[1] == "profile" && parts[2] == "security" && parts[3] == "recovery-keys" && parts[4] == "ack" {
		s.handleAdminRecoveryKeysAckAPI(w, r, parts[0])
		return
	}
	if len(parts) == 6 && parts[1] == "profile" && parts[2] == "security" && parts[3] == "reauthenticate" && parts[4] == "passkey" && parts[5] == "challenge" {
		s.handleAdminReauthenticatePasskeyChallengeAPI(w, r, parts[0])
		return
	}
	if len(parts) == 5 && parts[1] == "profile" && parts[2] == "security" && parts[3] == "totp" {
		switch parts[4] {
		case "recovery-keys":
			s.handleAdminTOTPRecoveryKeysAPI(w, r, parts[0])
		case "setup":
			s.handleAdminTOTPSetupAPI(w, r)
		case "enable":
			s.handleAdminTOTPEnableAPI(w, r)
		case "verify":
			s.handleAdminTOTPEnableAPI(w, r)
		case "disable":
			s.handleAdminTOTPDisableAPI(w, r)
		default:
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
		}
		return
	}
	if len(parts) == 5 && parts[1] == "profile" && parts[2] == "security" && parts[3] == "passkey" {
		switch parts[4] {
		case "setup":
			s.handleAdminPasskeySetupAPI(w, r)
		case "register":
			s.handleAdminPasskeyRegistrationAPI(w, r)
		default:
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
		}
		return
	}
	if len(parts) == 6 && parts[1] == "profile" && parts[2] == "security" && parts[3] == "passkey" {
		r.SetPathValue("id", parts[5])
		s.handleAdminPasskeyCredentialAPI(w, r)
		return
	}
	apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
}

func (s *Server) handleAdminRecoveryKeysAckAPI(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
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
	var request struct {
		AcknowledgementID string `json:"acknowledgement_id"`
		Acknowledged      bool   `json:"acknowledged"`
		ReturnTo          string `json:"return_to"`
	}
	if strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
			s.rejectCSRF(w, r)
			return
		}
		request.AcknowledgementID = r.FormValue("acknowledgement_id")
		request.Acknowledged = r.FormValue("recovery_acknowledged") == "on" || r.FormValue("acknowledged") == "true"
		request.ReturnTo = r.FormValue("return_to")
	} else {
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "user_security.setup_error_recovery_ack_required")
			return
		}
	}
	if !request.Acknowledged || strings.TrimSpace(request.AcknowledgementID) == "" {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "user_security.setup_error_recovery_ack_required")
		return
	}
	err := s.adminService.AcknowledgeTOTPRecoveryCodesWithID(r.Context(), account.ID, request.AcknowledgementID)
	totpAcknowledged := err == nil
	if err != nil {
		err = s.adminService.AcknowledgePasskeyRecoveryCodesWithID(r.Context(), account.ID, request.AcknowledgementID)
	}
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "user_security.error_recovery_ack_failed")
		return
	}
	if totpAcknowledged {
		s.notifyTwoFactorChanged(r.Context(), r, account.ID, true, true)
	}
	if strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if request.ReturnTo == "setup" {
			if err := config.SaveSetupProgress(4); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "setup progress could not be saved")
				return
			}
			http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/setup?step=5", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, s.adminSecurityPath(account.Username), http.StatusSeeOther)
		return
	}
	apiresponse.Success(w, map[string]bool{"acknowledged": true})
}

func (s *Server) handleAdminAccountSubroutes(w http.ResponseWriter, r *http.Request) {
	base := "/server/" + s.config.Server.AdminPath + "/"
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/"), "/")
	if len(parts) >= 2 {
		r.SetPathValue("admin_username", parts[0])
		switch {
		case len(parts) == 2 && parts[1] == "profile":
			s.handleAdminProfilePage(w, r)
			return
		case len(parts) == 5 && parts[1] == "profile" && parts[2] == "security" && parts[3] == "totp":
			switch parts[4] {
			case "setup":
				s.handleAdminTOTPSetupAPI(w, r)
			case "verify":
				s.handleAdminTOTPEnableAPI(w, r)
			case "disable":
				s.handleAdminTOTPDisableAPI(w, r)
			case "recovery-keys":
				s.handleAdminTOTPRecoveryKeysAPI(w, r, parts[0])
			default:
				s.handle404(w, r)
			}
			return
		case len(parts) == 5 && parts[1] == "profile" && parts[2] == "security" && parts[3] == "passkey" && (parts[4] == "setup" || parts[4] == "register"):
			if !s.validateAdminSessionCSRF(r) {
				s.rejectCSRF(w, r)
				return
			}
			if parts[4] == "setup" {
				s.handleAdminPasskeySetupAPI(w, r)
			} else {
				s.handleAdminPasskeyRegistrationAPI(w, r)
			}
			return
		case len(parts) == 5 && parts[1] == "profile" && parts[2] == "security" && parts[3] == "recovery-keys" && parts[4] == "ack":
			s.handleAdminRecoveryKeysAckAPI(w, r, parts[0])
			return
		case len(parts) == 4 && parts[1] == "profile" && parts[2] == "token" && parts[3] == "existing":
			s.handleAdminExistingProfileTokenForm(w, r, parts[0])
			return
		case len(parts) == 6 && parts[1] == "profile" && parts[2] == "security" && parts[3] == "passkey" && (parts[5] == "rename" || parts[5] == "delete"):
			s.handleAdminPasskeyWebAction(w, r, parts[0], parts[4], parts[5])
			return
		case len(parts) == 6 && parts[1] == "profile" && parts[2] == "security" && parts[3] == "reauthenticate" && parts[4] == "passkey" && parts[5] == "challenge":
			s.handleAdminReauthenticatePasskeyChallengeWeb(w, r, parts[0])
			return
		case len(parts) == 3 && parts[1] == "profile" && parts[2] == "token":
			s.handleAdminProfileTokenForm(w, r, parts[0])
			return
		case len(parts) == 3 && parts[1] == "profile" && parts[2] == "security":
			s.handleAdminSecurityPage(w, r)
			return
		case len(parts) == 6 && parts[1] == "profile" && parts[2] == "security" && parts[3] == "sessions" && parts[5] == "revoke":
			s.handleAdminSessionRevokeForm(w, r, parts[0], parts[4])
			return
		case len(parts) == 2 && parts[1] == "preferences":
			s.handleAdminUIPreferences(w, r)
			return
		case len(parts) == 2 && parts[1] == "notifications":
			s.handleAdminPersonalNotifications(w, r)
			return
		case len(parts) == 3 && parts[1] == "notifications" && parts[2] == "preferences":
			s.handleAdminNotificationPreferences(w, r)
			return
		case len(parts) == 3 && parts[1] == "notifications" && parts[2] == "ws":
			s.handleAdminNotificationsWebSocket(w, r)
			return
		case len(parts) == 3 && parts[1] == "notifications" && (parts[2] == "read-all" || parts[2] == "clear"):
			s.handleAdminPersonalNotifications(w, r)
			return
		case len(parts) == 4 && parts[1] == "notifications" && parts[3] == "read":
			r.SetPathValue("notification_id", parts[2])
			s.handleAdminPersonalNotifications(w, r)
			return
		}
	}
	if len(parts) >= 2 && parts[0] == "security" && parts[1] == "reports" {
		s.handleAdminSecurityReports(w, r)
		return
	}
	if len(parts) >= 2 && parts[0] == "security" && parts[1] == "locked-accounts" {
		s.handleAdminLockedAccountsPage(w, r)
		return
	}
	s.handle404(w, r)
}

func (s *Server) handleAdminProfilePage(w http.ResponseWriter, r *http.Request) {
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	data := adminProfilePageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "admin_profile.title"), Active: "profile", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}}, Email: account.Email}
	security, err := s.adminService.GetSecurityStatus(r.Context(), account.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.account_security_unavailable"), err)
		return
	}
	data.TOTPEnabled = security.TOTPEnabled
	for _, passkey := range security.Passkeys {
		data.HasPasskey = data.HasPasskey || passkey.Enabled
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	responseStatus := 0
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Query().Get("result") == "token_error" {
		data.Error = "admin_profile.token_error"
	} else if r.URL.Query().Get("result") == "token_adopted" {
		data.Notice = "admin_profile.token_adopted"
	}
	if cookie, err := r.Cookie(adminTokenDeliveryCookie); err == nil {
		http.SetCookie(w, &http.Cookie{Name: adminTokenDeliveryCookie, Value: "", Path: adminProfileTokenPagePath(s.config.Server.AdminPath, account.Username), MaxAge: -1, HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode})
		if token, available := s.adminService.ConsumeTokenDelivery(account.ID, cookie.Value); available && validAdminTokenValue(token) {
			data.Issued = token
		}
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			data.Error = "admin_profile.form_error"
		} else if !s.validateSetupFormCSRF(r) {
			s.rejectCSRF(w, r)
			return
		} else if r.FormValue("action") == "email" {
			if err := s.adminService.UpdateEmail(r.Context(), account.ID, r.FormValue("current_password"), r.FormValue("email")); err != nil {
				data.Error = "admin_profile.email_error"
			} else {
				data.Email, data.Notice = r.FormValue("email"), "admin_profile.email_saved"
			}
		} else if r.FormValue("action") == "password" {
			changed, err := s.changeAdminPasswordAndSession(r.Context(), account, s.adminSessionIDForRequest(r, account.ID), r.FormValue("current_password"), r.FormValue("new_password"))
			if changed {
				s.recordAdminPasswordChanged(r, account)
			}
			if err != nil {
				if changed {
					responseStatus = http.StatusInternalServerError
				}
				if message, ok := passwordInputErrorMessage(err); ok {
					data.Error = message
				} else {
					data.Error = "admin_profile.password_error"
				}
			} else {
				if err := s.rotateCSRFTokenSecret(r.Context(), time.Now().UTC(), account.Username, "administrator password changed", "admin-password-change"); err != nil {
					log.Printf("administrator password changed but CSRF key rotation failed for account %d: %v", account.ID, err)
					data.Error = "admin_profile.password_error"
				} else {
					data.Notice = "admin_profile.password_saved"
				}
			}
		} else {
			data.Error = "admin_profile.action_error"
		}
		if data.Error != "" {
			if responseStatus == 0 {
				responseStatus = http.StatusBadRequest
			}
			w.WriteHeader(responseStatus)
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "admin/profile.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Administrator profile could not be rendered", err)
	}
}

func adminProfileTokenPagePath(adminPath, username string) string {
	return "/server/" + adminPath + "/" + username + "/profile"
}

func (s *Server) handleAdminProfileTokenForm(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	pagePath := adminProfileTokenPagePath(s.config.Server.AdminPath, account.Username)
	if username != account.Username {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4*1024)
	if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	if _, err := s.adminService.VerifyCurrentPassword(r.Context(), account.ID, r.FormValue("current_password")); err != nil {
		http.Redirect(w, r, pagePath+"?result=token_error", http.StatusSeeOther)
		return
	}
	security, err := s.adminService.GetSecurityStatus(r.Context(), account.ID)
	if err != nil {
		http.Redirect(w, r, pagePath+"?result=token_error", http.StatusSeeOther)
		return
	}
	if !s.verifyAdminTokenSecondFactor(r, account.ID, security, r.FormValue("totp_code"), r.FormValue("passkey_challenge_id"), json.RawMessage(r.FormValue("passkey_credential"))) {
		http.Redirect(w, r, pagePath+"?result=token_error", http.StatusSeeOther)
		return
	}
	token, err := s.adminService.RegenerateProfileAPIToken(r.Context(), account.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Administrator profile token could not be regenerated", err)
		return
	}
	handle, err := s.adminService.CreateTokenDelivery(account.ID, token.Token)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Administrator profile token could not be delivered", err)
		return
	}
	s.logAdminTokenAudit(r, account, "api_token_regenerated", token.Name)
	http.SetCookie(w, &http.Cookie{Name: adminTokenDeliveryCookie, Value: handle, Path: pagePath, MaxAge: 60, HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, pagePath, http.StatusSeeOther)
}

func (s *Server) handleAdminExistingProfileTokenForm(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	pagePath := adminProfileTokenPagePath(s.config.Server.AdminPath, account.Username)
	if username != account.Username {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4*1024)
	if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	fail := func() {
		s.logAuthAudit(r, "admin.profile_token_adoption_failed", "admin", account.Username, "admin_profile_token", "reason=invalid_credentials", int64(account.ID), false)
		if !s.isAllowlistedRequest(r) && s.loginLimiter != nil && s.loginLimiter.failure(loginClientAddress(r)) {
			s.logLoginRateLimit(r)
		}
		http.Redirect(w, r, pagePath+"?result=token_error", http.StatusSeeOther)
	}
	if _, err := s.adminService.VerifyCurrentPassword(r.Context(), account.ID, r.FormValue("current_password")); err != nil {
		fail()
		return
	}
	security, err := s.adminService.GetSecurityStatus(r.Context(), account.ID)
	if err != nil || !s.verifyAdminTokenSecondFactor(r, account.ID, security, r.FormValue("totp_code"), r.FormValue("passkey_challenge_id"), json.RawMessage(r.FormValue("passkey_credential"))) {
		fail()
		return
	}
	if err := s.adminService.AdoptProfileAPIToken(r.Context(), account.ID, r.FormValue("existing_token")); err != nil {
		fail()
		return
	}
	s.logAuthAudit(r, "admin.profile_token_adopted", "admin", account.Username, "admin_profile_token", "", int64(account.ID), true)
	http.Redirect(w, r, pagePath+"?result=token_adopted", http.StatusSeeOther)
}

func (s *Server) handleAdminProfileAPI(w http.ResponseWriter, r *http.Request) {
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		apiresponse.Success(w, map[string]any{"username": account.Username, "email": account.Email, "role": account.Role, "created_at": account.CreatedAt, "last_login": account.LastLogin})
	case http.MethodPatch:
		var request struct {
			Email           string `json:"email"`
			CurrentPassword string `json:"current_password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&request); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid profile request")
			return
		}
		if err := s.adminService.UpdateEmail(r.Context(), account.ID, request.CurrentPassword, request.Email); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "profile could not be updated")
			return
		}
		apiresponse.Success(w, map[string]string{"email": request.Email})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleAdminProfilePasswordAPI(w http.ResponseWriter, r *http.Request) {
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	var request struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.password_request_invalid")
			return
		}
		if !s.validateSetupFormCSRF(r) {
			s.rejectCSRF(w, r)
			return
		}
		request.CurrentPassword, request.NewPassword = r.FormValue("current_password"), r.FormValue("new_password")
	} else if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&request); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.password_request_invalid")
		return
	}
	changed, err := s.changeAdminPasswordAndSession(r.Context(), account, s.adminSessionIDForRequest(r, account.ID), request.CurrentPassword, request.NewPassword)
	if changed {
		s.recordAdminPasswordChanged(r, account)
	}
	if err != nil {
		if changed {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.password_change_failed")
			return
		}
		if message, ok := passwordInputErrorMessage(err); ok {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, message)
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.password_change_failed")
		return
	}
	if err := s.rotateCSRFTokenSecret(r.Context(), time.Now().UTC(), account.Username, "administrator password changed", "admin-password-change"); err != nil {
		log.Printf("administrator password changed but CSRF key rotation failed for account %d: %v", account.ID, err)
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.password_change_failed")
		return
	}
	apiresponse.Success(w, map[string]string{"status": "password changed"})
}
