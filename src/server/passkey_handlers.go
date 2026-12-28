package server

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	users "github.com/webappsgo/tachyonci/src/user"
)

type adminPasskeyRequest struct {
	Username             string `json:"username"`
	Password             string `json:"password"`
	CurrentPassword      string `json:"current_password"`
	Name                 string `json:"name"`
	CredentialID         string `json:"credential_id"`
	AcknowledgementID    string `json:"acknowledgement_id"`
	Action               string `json:"action"`
	ChallengeToken       string `json:"challenge_token"`
	PartialToken         string `json:"partial_token"`
	ReturnTo             string `json:"return_to"`
	RecoveryAcknowledged bool   `json:"recovery_acknowledged"`
}

type passkeySetupPageData struct {
	PageData
	Stage             string
	Error             string
	Name              string
	Options           template.JS
	Challenge         string
	PartialToken      string
	ReturnTo          string
	CSRFToken         string
	RecoveryCodes     []string
	CredentialID      string
	AcknowledgementID string
	APIPath           string
}

func (s *Server) handleAdminPasskeySetupAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writePasskeyAPIError(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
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
	if !s.adminMFAAllows("passkey") {
		s.writePasskeyError(w, r, account.Username, "setup_error_generic", "")
		return
	}
	request, err := decodeAdminPasskeyRequest(w, r)
	if err != nil {
		s.writePasskeyError(w, r, account.Username, "setup_error_request_invalid", request.ReturnTo)
		return
	}
	if request.ReturnTo == "setup" && !s.requireSetupProgress(w, r, 4) {
		return
	}
	password := request.CurrentPassword
	if password == "" {
		password = request.Password
	}
	if _, err := s.adminService.VerifyCurrentPassword(r.Context(), account.ID, password); err != nil {
		s.writePasskeyError(w, r, account.Username, "setup_error_password_invalid", request.ReturnTo)
		return
	}
	rp, rpID, origin, err := s.adminWebAuthn(r)
	if err != nil {
		s.writePasskeyError(w, r, account.Username, "setup_error_generic", request.ReturnTo)
		return
	}
	user, err := s.adminService.PasskeyRegistrationUser(r.Context(), account.ID, rpID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Passkey setup is unavailable", err)
		return
	}
	options, session, err := rp.BeginRegistration(user, webauthn.WithRegistrationOrigin(origin))
	if err != nil {
		s.writePasskeyError(w, r, account.Username, "setup_error_start", request.ReturnTo)
		return
	}
	challenge, err := s.adminService.CreateWebAuthnChallenge(r.Context(), account.ID, "registration", rpID, origin, passkeyRequestBinding(r, admin.AdminCookieName), session)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Passkey setup is unavailable", err)
		return
	}
	optionsJSON, err := json.Marshal(options)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Passkey setup is unavailable", err)
		return
	}
	if form {
		s.renderPasskeySetupPage(w, r, passkeySetupPageData{Stage: "register", Name: request.Name, Options: template.JS(optionsJSON), Challenge: challenge, ReturnTo: request.ReturnTo}, http.StatusOK)
		return
	}
	writePreferenceJSON(w, http.StatusOK, map[string]any{"options": options, "challenge_token": challenge})
}

func (s *Server) handleAdminPasskeyRegistrationAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writePasskeyAPIError(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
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
	if form {
		if err := r.ParseForm(); err != nil {
			s.writePasskeyError(w, r, account.Username, "setup_error_confirmation_invalid", "")
			return
		}
		request := adminPasskeyRequest{Action: r.FormValue("action"), CredentialID: r.FormValue("credential_id"), AcknowledgementID: r.FormValue("acknowledgement_id"), Name: r.FormValue("name")}
		if request.Action != "" {
			s.applyAdminPasskeyAction(w, r, account, request, true)
			return
		}
		if r.FormValue("recovery_acknowledged") == "on" {
			request := adminPasskeyRequest{Name: r.FormValue("name"), CredentialID: r.FormValue("credential_id"), AcknowledgementID: r.FormValue("acknowledgement_id"), ReturnTo: r.FormValue("return_to")}
			if request.ReturnTo == "setup" && !s.requireSetupProgress(w, r, 4) {
				return
			}
			if request.AcknowledgementID == "" || r.FormValue("recovery_acknowledged") != "on" {
				s.writePasskeyError(w, r, account.Username, "setup_error_recovery_ack_required", request.ReturnTo)
				return
			}
			if err := s.adminService.AcknowledgePasskeyRecoveryCodesWithID(r.Context(), account.ID, request.AcknowledgementID); err != nil {
				s.writePasskeyError(w, r, account.Username, "setup_error_generic", request.ReturnTo)
				return
			}
			if request.ReturnTo == "setup" {
				if err := config.SaveSetupProgress(4); err != nil {
					s.writePasskeyError(w, r, account.Username, "setup_error_save", request.ReturnTo)
					return
				}
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/setup?step=5", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, s.adminSecurityPath(account.Username), http.StatusSeeOther)
			return
		}
		writePasskeyAPIError(w, r, http.StatusBadRequest, "acknowledgment_required")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024*1024))
	if err != nil {
		writePasskeyAPIError(w, r, http.StatusBadRequest, "response_invalid")
		return
	}
	var request adminPasskeyRequest
	if err := json.Unmarshal(body, &request); err != nil {
		writePasskeyAPIError(w, r, http.StatusBadRequest, "response_invalid")
		return
	}
	if request.ReturnTo == "setup" && !s.requireSetupProgress(w, r, 4) {
		return
	}
	if request.Action != "" {
		s.applyAdminPasskeyAction(w, r, account, request, false)
		return
	}
	if !s.adminMFAAllows("passkey") {
		s.writePasskeyError(w, r, account.Username, "setup_error_generic", request.ReturnTo)
		return
	}
	if strings.TrimSpace(request.Name) == "" {
		request.Name = "Passkey"
	}
	rp, rpID, origin, err := s.adminWebAuthn(r)
	if err != nil {
		s.writePasskeyError(w, r, account.Username, "setup_error_generic", request.ReturnTo)
		return
	}
	session, challengeAdminID, err := s.adminService.ConsumeWebAuthnChallenge(r.Context(), request.ChallengeToken, "registration", rpID, origin, passkeyRequestBinding(r, admin.AdminCookieName))
	if err != nil || challengeAdminID != account.ID {
		s.writePasskeyError(w, r, account.Username, "setup_error_registration_invalid", request.ReturnTo)
		return
	}
	if !s.adminMFAAllows("passkey") {
		s.writePasskeyError(w, r, account.Username, "setup_error_generic", request.ReturnTo)
		return
	}
	user, err := s.adminService.PasskeyRegistrationUser(r.Context(), account.ID, rpID)
	if err != nil || subtle.ConstantTimeCompare(user.WebAuthnID(), session.UserID) != 1 {
		s.writePasskeyError(w, r, account.Username, "setup_error_registration_invalid", request.ReturnTo)
		return
	}
	requestBody := r.Clone(r.Context())
	requestBody.Body = io.NopCloser(bytes.NewReader(body))
	requestBody.Header.Set("Content-Type", "application/json")
	credential, err := rp.FinishRegistration(user, *session, requestBody)
	if err != nil {
		s.writePasskeyError(w, r, account.Username, "setup_error_register", request.ReturnTo)
		return
	}
	recoveryCodes, acknowledgementID, err := s.adminService.SavePasskey(r.Context(), account.ID, rpID, request.Name, credential, session.UserID)
	if err != nil {
		s.writePasskeyError(w, r, account.Username, "setup_error_generic", request.ReturnTo)
		return
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	if form {
		s.renderPasskeySetupPage(w, r, passkeySetupPageData{Stage: "recovery", Name: request.Name, CredentialID: credentialID, AcknowledgementID: acknowledgementID, RecoveryCodes: recoveryCodes, ReturnTo: request.ReturnTo}, http.StatusOK)
		return
	}
	writePreferenceJSON(w, http.StatusCreated, map[string]any{"passkey": admin.PasskeySummary{ID: credentialID, Name: request.Name, Enabled: false}, "recovery_keys": recoveryCodes, "acknowledgement_id": acknowledgementID, "acknowledgement_required": true})
}

func (s *Server) applyAdminPasskeyAction(w http.ResponseWriter, r *http.Request, account *admin.Account, request adminPasskeyRequest, form bool) {
	var err error
	switch request.Action {
	case "rename":
		if strings.TrimSpace(request.Name) == "" {
			err = fmt.Errorf("passkey name is required")
		} else {
			err = s.adminService.RenamePasskey(r.Context(), account.ID, "", request.CredentialID, request.Name)
		}
	case "revoke":
		allowed, checkErr := s.adminMFAFactorRemovalAllowed(r, account, "passkey", request.CredentialID)
		if checkErr != nil {
			err = checkErr
		} else if !allowed {
			err = errMFARequired
		} else {
			err = s.adminService.RevokePasskey(r.Context(), account.ID, "", request.CredentialID)
		}
	default:
		err = fmt.Errorf("unsupported passkey action")
	}
	if err != nil {
		if errors.Is(err, errMFARequired) {
			if form {
				status, _ := s.adminService.GetSecurityStatus(r.Context(), account.ID)
				s.renderAdminSecurityPage(w, r, account.Username, status, adminSecurityPageData{Error: i18n.T(requestPageLanguage(r), "user_security.setup_error_action")}, http.StatusConflict)
				return
			}
			writePreferenceJSON(w, http.StatusConflict, map[string]string{"code": "MFA_REQUIRED", "error": "at least one allowed second factor must remain enrolled"})
			return
		}
		if form {
			status, _ := s.adminService.GetSecurityStatus(r.Context(), account.ID)
			s.renderAdminSecurityPage(w, r, account.Username, status, adminSecurityPageData{Error: i18n.T(requestPageLanguage(r), "user_security.setup_error_action")}, http.StatusBadRequest)
			return
		}
		writePasskeyAPIError(w, r, http.StatusBadRequest, "action_failed")
		return
	}
	if form {
		http.Redirect(w, r, s.adminSecurityPath(account.Username), http.StatusSeeOther)
		return
	}
	writePreferenceJSON(w, http.StatusOK, map[string]bool{"updated": true})
}

func (s *Server) handleAdminPasskeyCredentialAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPatch && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "PATCH, DELETE")
		writePasskeyAPIError(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	request := adminPasskeyRequest{CredentialID: r.PathValue("id")}
	if r.Method == http.MethodPatch {
		var err error
		request, err = decodeAdminPasskeyRequest(w, r)
		if err != nil {
			writePasskeyAPIError(w, r, http.StatusBadRequest, "update_invalid")
			return
		}
		request.Action = "rename"
		request.CredentialID = r.PathValue("id")
	} else {
		request.Action = "revoke"
	}
	s.applyAdminPasskeyAction(w, r, account, request, false)
}

func (s *Server) handleAdminPasskeyWebAction(w http.ResponseWriter, r *http.Request, username, id, action string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	if account.Username != username {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	request := adminPasskeyRequest{CredentialID: id, Name: r.FormValue("name")}
	var err error
	switch action {
	case "rename":
		err = s.adminService.RenamePasskey(r.Context(), account.ID, "", id, request.Name)
	case "delete":
		if _, err = s.adminService.VerifyCurrentPassword(r.Context(), account.ID, r.FormValue("current_password")); err == nil {
			allowed, checkErr := s.adminMFAFactorRemovalAllowed(r, account, "passkey", id)
			if checkErr != nil {
				err = checkErr
			} else if !allowed {
				err = errMFARequired
			} else {
				err = s.adminService.RevokePasskey(r.Context(), account.ID, "", id)
			}
		}
	default:
		err = fmt.Errorf("unsupported passkey action")
	}
	if err != nil {
		if errors.Is(err, errMFARequired) {
			status, _ := s.adminService.GetSecurityStatus(r.Context(), account.ID)
			s.renderAdminSecurityPage(w, r, account.Username, status, adminSecurityPageData{Error: i18n.T(requestPageLanguage(r), "user_security.setup_error_action")}, http.StatusConflict)
			return
		}
		status, _ := s.adminService.GetSecurityStatus(r.Context(), account.ID)
		s.renderAdminSecurityPage(w, r, account.Username, status, adminSecurityPageData{Error: i18n.T(requestPageLanguage(r), "user_security.setup_error_action")}, http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, s.adminSecurityPath(account.Username), http.StatusSeeOther)
}

func (s *Server) handleAdminPasskeyLoginChallengeAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writePasskeyAPIError(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	client := loginClientAddress(r)
	request, err := decodeAdminPasskeyRequest(w, r)
	if err != nil {
		writePasskeyAPIError(w, r, http.StatusBadRequest, "challenge_invalid")
		return
	}
	identifier := strings.TrimSpace(request.Username)
	if request.PartialToken != "" {
		if claims, err := s.validateAdminPartialSession(r.Context(), request.PartialToken); err == nil {
			identifier = claims.Username
		}
	}
	if !s.isAllowlistedRequest(r) && s.loginLimiter != nil && s.loginLimiter.attemptForLogin(client, identifier) {
		s.logLoginRateLimit(r)
		writePasskeyAPIError(w, r, http.StatusTooManyRequests, "attempts_limited")
		return
	}
	rp, rpID, origin, err := s.adminWebAuthn(r)
	if err != nil {
		writePasskeyAPIError(w, r, http.StatusBadRequest, "host_unavailable")
		return
	}
	var account *admin.Account
	purpose := "passkey-primary"
	if request.PartialToken != "" {
		claims, err := s.validateAdminPartialSession(r.Context(), request.PartialToken)
		if err != nil {
			writePasskeyAPIError(w, r, http.StatusUnauthorized, "credentials_invalid")
			return
		}
		account, err = s.adminService.GetByID(r.Context(), claims.AdminID)
		if err != nil || !account.Enabled || account.Username != claims.Username {
			writePasskeyAPIError(w, r, http.StatusUnauthorized, "credentials_invalid")
			return
		}
		purpose = "passkey-second"
	} else {
		account, err = s.adminService.GetByUsername(r.Context(), strings.TrimSpace(request.Username))
		if err != nil || !account.Enabled {
			if !s.isAllowlistedRequest(r) && s.loginLimiter != nil && s.loginLimiter.failure(client) {
				s.logLoginRateLimit(r)
			}
			writePasskeyAPIError(w, r, http.StatusUnauthorized, "credentials_invalid")
			return
		}
	}
	user, err := s.adminService.PasskeyLoginUser(r.Context(), account.ID, rpID)
	if err != nil {
		if !s.isAllowlistedRequest(r) && s.loginLimiter != nil && s.loginLimiter.failure(client) {
			s.logLoginRateLimit(r)
		}
		writePasskeyAPIError(w, r, http.StatusUnauthorized, "credentials_invalid")
		return
	}
	options, session, err := rp.BeginLogin(user, webauthn.WithLoginOrigin(origin))
	if err != nil {
		writePasskeyAPIError(w, r, http.StatusBadRequest, "login_start_failed")
		return
	}
	binding := ""
	if request.PartialToken != "" {
		binding = tokenDigest("partial:" + request.PartialToken)
	}
	challenge, err := s.adminService.CreateWebAuthnChallenge(r.Context(), account.ID, purpose, rpID, origin, binding, session)
	if err != nil {
		writePasskeyAPIError(w, r, http.StatusInternalServerError, "login_start_failed")
		return
	}
	writePreferenceJSON(w, http.StatusOK, map[string]any{"options": options, "challenge_token": challenge, "partial_token": request.PartialToken})
}

func (s *Server) handleAdminPasskeyLoginVerifyAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writePasskeyAPIError(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024*1024))
	if err != nil {
		writePasskeyAPIError(w, r, http.StatusBadRequest, "response_invalid")
		return
	}
	var request adminPasskeyRequest
	if err := json.Unmarshal(body, &request); err != nil {
		writePasskeyAPIError(w, r, http.StatusBadRequest, "response_invalid")
		return
	}
	rp, rpID, origin, err := s.adminWebAuthn(r)
	if err != nil {
		writePasskeyAPIError(w, r, http.StatusBadRequest, "host_unavailable")
		return
	}
	purpose := "passkey-primary"
	var partialClaims *admin.PartialClaims
	if request.PartialToken != "" {
		partialClaims, err = s.validateAdminPartialSession(r.Context(), request.PartialToken)
		if err != nil {
			s.writePasskeyLoginFailure(w, r, "", http.StatusUnauthorized)
			return
		}
		purpose = "passkey-second"
	}
	binding := ""
	if request.PartialToken != "" {
		binding = tokenDigest("partial:" + request.PartialToken)
	}
	session, adminID, err := s.adminService.ConsumeWebAuthnChallenge(r.Context(), request.ChallengeToken, purpose, rpID, origin, binding)
	if err != nil {
		s.writePasskeyLoginFailure(w, r, request.PartialToken, http.StatusUnauthorized)
		return
	}
	account, err := s.adminService.GetByID(r.Context(), adminID)
	if err != nil || !account.Enabled {
		s.writePasskeyLoginFailure(w, r, request.PartialToken, http.StatusUnauthorized)
		return
	}
	if !s.isAllowlistedRequest(r) && s.loginLimiter != nil && s.loginLimiter.attemptForLogin(loginClientAddress(r), account.Username) {
		s.logLoginRateLimit(r)
		s.writePasskeyLoginFailure(w, r, request.PartialToken, http.StatusTooManyRequests)
		return
	}
	if partialClaims != nil && partialClaims.AdminID != adminID {
		s.writePasskeyLoginFailure(w, r, request.PartialToken, http.StatusUnauthorized)
		return
	}
	user, err := s.adminService.PasskeyLoginUser(r.Context(), adminID, rpID)
	if err != nil {
		s.writePasskeyLoginFailure(w, r, request.PartialToken, http.StatusUnauthorized)
		return
	}
	requestBody := r.Clone(r.Context())
	requestBody.Body = io.NopCloser(bytes.NewReader(body))
	requestBody.Header.Set("Content-Type", "application/json")
	credential, err := rp.FinishLogin(user, *session, requestBody)
	if err != nil {
		if !s.isAllowlistedRequest(r) && s.loginLimiter != nil && s.loginLimiter.failure(loginClientAddress(r)) {
			s.logLoginRateLimit(r)
		}
		s.logAuthAudit(r, "admin.login_failed", "anonymous", account.Username, "admin", "reason=invalid_passkey", 0, false)
		s.writePasskeyLoginFailure(w, r, request.PartialToken, http.StatusUnauthorized)
		return
	}
	if err := s.adminService.SavePasskeyCredential(r.Context(), credential, rpID); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Passkey login failed", err)
		return
	}
	if partialClaims != nil {
		consumed, err := s.consumeAdminPartialSession(r.Context(), request.PartialToken, partialClaims)
		if err != nil || !consumed {
			s.writePasskeyLoginFailure(w, r, "", http.StatusUnauthorized)
			return
		}
	}
	s.completeAdminPasskeyLogin(w, r, account, purpose)
}

func (s *Server) completeAdminPasskeyLogin(w http.ResponseWriter, r *http.Request, account *admin.Account, purpose string) {
	auditAdminLogin(s, r, account)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		token, err := s.adminService.CreateLoginAPIToken(r.Context(), account.ID)
		if err != nil {
			writePasskeyAPIError(w, r, http.StatusInternalServerError, "session_create_failed")
			return
		}
		writePreferenceJSON(w, http.StatusOK, map[string]any{"authenticated": true, "type": "admin", "token": token.Token})
		return
	}
	token, err := s.adminSessions.GenerateWithMetadata(account, "password", loginClientAddress(r), r.UserAgent())
	if err != nil {
		http.Error(w, i18n.T(requestPageLanguage(r), "user_security.setup_error_admin_session"), http.StatusInternalServerError)
		return
	}
	expireCookie(w, r, users.AuthCookieName, s)
	s.setSessionCookie(w, r, admin.AdminCookieName, token, s.sessionCookieMaxAge(true), http.SameSiteStrictMode)
	if purpose == "passkey-second" {
		if pending, pendingErr := s.adminService.SetupRequired(r.Context()); pendingErr == nil && pending {
			http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/setup?step=2", http.StatusSeeOther)
			return
		}
	}
	http.Redirect(w, r, "/server/"+s.config.Server.AdminPath, http.StatusSeeOther)
}

func (s *Server) writePasskeyLoginFailure(w http.ResponseWriter, r *http.Request, partial string, statusCode int) {
	if !strings.HasPrefix(r.URL.Path, "/api/") && partial != "" {
		s.renderAdminTOTPLogin(w, r, partial, i18n.T(requestPageLanguage(r), "admin_totp_login.error_passkey"), statusCode)
		return
	}
	writePasskeyAPIError(w, r, statusCode, "credential_invalid")
}

func (s *Server) adminWebAuthn(r *http.Request) (*webauthn.WebAuthn, string, string, error) {
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return nil, "", "", fmt.Errorf("passkeys require a valid server host")
	}
	hostname := host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		hostname = parsedHost
	}
	hostname = strings.Trim(strings.TrimSpace(hostname), "[]")
	rpID := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.config.Server.Domain)), ".")
	if rpID == "" {
		if !strings.EqualFold(hostname, "localhost") && net.ParseIP(hostname) == nil {
			return nil, "", "", fmt.Errorf("set the server domain before enrolling a passkey")
		}
		rpID = strings.ToLower(hostname)
	} else if !strings.EqualFold(hostname, rpID) {
		return nil, "", "", fmt.Errorf("request host does not match the configured server domain")
	}
	scheme := s.requestScheme(r)
	ip := net.ParseIP(rpID)
	if scheme != "https" && !strings.EqualFold(rpID, "localhost") && (ip == nil || !ip.IsLoopback()) {
		return nil, "", "", fmt.Errorf("passkeys require HTTPS outside localhost")
	}
	origin := scheme + "://" + host
	instance, err := webauthn.New(&webauthn.Config{RPDisplayName: s.config.Server.ApplicationName, RPID: rpID, RPOrigins: []string{origin}})
	if err != nil {
		return nil, "", "", err
	}
	return instance, rpID, origin, nil
}

func (s *Server) renderPasskeySetupPage(w http.ResponseWriter, r *http.Request, data passkeySetupPageData, status int) {
	data.PageData = PageData{Title: i18n.T(requestPageLanguage(r), "user_security.passkey_setup_title"), NoIndex: true}
	s.populatePageData(&data.PageData, r)
	if account, err := s.adminMiddleware.SessionFromRequest(r); err == nil {
		data.User = &UserContext{Username: account.Username, IsAdmin: true}
	}
	data.CSRFToken = data.PageData.CSRFToken
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if status != 0 {
		w.WriteHeader(status)
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "auth/passkey_setup.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Passkey setup page could not be rendered", err)
	}
}

func writePasskeyAPIError(w http.ResponseWriter, r *http.Request, status int, key string) {
	writePreferenceJSON(w, status, map[string]string{"error": i18n.T(requestPageLanguage(r), "passkey_api."+key)})
}

func (s *Server) writePasskeyError(w http.ResponseWriter, r *http.Request, username, message, returnTo string) {
	message = i18n.T(requestPageLanguage(r), "user_security."+message)
	if !isHTMLForm(r) {
		writePreferenceJSON(w, http.StatusBadRequest, map[string]string{"error": message})
		return
	}
	s.renderPasskeySetupPage(w, r, passkeySetupPageData{Stage: "start", Error: message, ReturnTo: returnTo}, http.StatusBadRequest)
}

func decodeAdminPasskeyRequest(w http.ResponseWriter, r *http.Request) (adminPasskeyRequest, error) {
	var request adminPasskeyRequest
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024*1024)).Decode(&request); err != nil {
			return request, err
		}
		return request, nil
	}
	if err := r.ParseForm(); err != nil {
		return request, err
	}
	request.Username = r.FormValue("username")
	request.Password = r.FormValue("password")
	request.CurrentPassword = r.FormValue("current_password")
	request.Name = r.FormValue("name")
	request.CredentialID = r.FormValue("credential_id")
	request.ChallengeToken = r.FormValue("challenge_token")
	request.PartialToken = r.FormValue("partial_token")
	request.ReturnTo = r.FormValue("return_to")
	request.RecoveryAcknowledged = r.FormValue("recovery_acknowledged") == "on" || r.FormValue("recovery_acknowledged") == "true"
	return request, nil
}
