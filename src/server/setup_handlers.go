package server

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	users "github.com/webappsgo/tachyonci/src/user"
)

type setupRequest struct {
	Token                string `json:"token"`
	Username             string `json:"username"`
	Password             string `json:"password"`
	PasswordConfirm      string `json:"confirm_password"`
	Email                string `json:"email"`
	CSRFToken            string `json:"csrf_token"`
	ApplicationName      string `json:"application_name"`
	Domain               string `json:"domain"`
	Mode                 string `json:"mode"`
	BackupEncrypt        bool   `json:"-"`
	BackupPassword       string `json:"backup_password"`
	TwoFactor            string `json:"two_factor"`
	TLSConfigured        bool   `json:"tls_configured"`
	TLSCertPath          string `json:"tls_cert_path"`
	TLSKeyPath           string `json:"tls_key_path"`
	Acknowledge          bool   `json:"acknowledge"`
	GeneratePassword     bool   `json:"generate_password"`
	CurrentPassword      string `json:"current_password"`
	TOTPCode             string `json:"totp_code"`
	Code                 string `json:"code"`
	TOTPStage            string `json:"totp_stage"`
	RecoveryAcknowledged bool   `json:"recovery_acknowledged"`
	Acknowledged         bool   `json:"acknowledged"`
	AcknowledgementID    string `json:"acknowledgement_id"`
}

type setupPageData struct {
	PageData
	Error             string
	Recovery          bool
	Step              int
	SetupToken        string
	APIToken          string
	GeneratedPassword string
	ApplicationName   string
	Domain            string
	Mode              string
	Timezone          string
	TLSConfigured     bool
	TLSCertPath       string
	TLSKeyPath        string
	TOTPStage         string
	TOTPSecret        string
	TOTPURI           string
	TOTPQRCode        string
	RecoveryCodes     []string
	AcknowledgementID string
}

func (s *Server) handleAdminRoot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	needed, err := s.setupRequired(r)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Setup status is unavailable", err)
		return
	}
	account, _ := s.adminMiddleware.SessionFromRequest(r)
	if needed && account == nil {
		s.handleAdminSetup(w, r)
		return
	}
	s.requireServerAdmin(http.HandlerFunc(s.handleAdminDashboard)).ServeHTTP(w, r)
}

func (s *Server) handleAdminSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	needed, err := s.setupRequired(r)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Setup status is unavailable", err)
		return
	}
	adminAccount, _ := s.adminMiddleware.SessionFromRequest(r)
	if needed && adminAccount == nil {
		count, countErr := s.adminService.Count(r.Context())
		if countErr != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Setup status is unavailable", countErr)
			return
		}
		if count > 0 && !s.adminService.PrimaryRecoveryPending() {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
	}
	if !needed && adminAccount == nil {
		s.handle404(w, r)
		return
	}
	step := 0
	if adminAccount != nil {
		progress, progressErr := s.setupCompletedStep(r)
		if progressErr != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Setup progress is unavailable", progressErr)
			return
		}
		step = progress + 1
		if step > 6 {
			step = 6
		}
	}
	recovery := needed && s.adminService.PrimaryRecoveryPending()
	title := i18n.T(requestPageLanguage(r), "setup_page.title_setup")
	if recovery {
		title = i18n.T(requestPageLanguage(r), "setup_page.title_recovery")
	}
	data := s.setupPageData(r, step)
	data.Recovery = recovery
	data.Title = title
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/setup.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Setup page could not be rendered", err)
	}
}

func (s *Server) handleSetupVerifyWeb(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderSetupError(w, r, http.StatusBadRequest, 0, "invalid setup request")
		return
	}
	token := r.FormValue("setup_token")
	needed, err := s.setupRequired(r)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Setup status is unavailable", err)
		return
	}
	if !needed || !s.adminService.VerifySetupToken(token) {
		s.renderSetupError(w, r, http.StatusUnauthorized, 0, "invalid setup token")
		return
	}
	if s.adminService.RecoveryScope() == "restore" {
		if err := s.completeRestoreVerification(r); err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Restore verification could not be completed", err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	data := s.setupPageData(r, 1)
	data.SetupToken = token
	data.Recovery = s.adminService.PrimaryRecoveryPending()
	s.renderSetupPage(w, r, data, http.StatusOK)
}

func (s *Server) handleSetupRecovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if !s.adminService.PrimaryRecoveryPending() || s.adminService.RecoveryScope() != "credentials" {
		apiresponse.ErrorWithStatus(w, http.StatusConflict, "SETUP_STEP_ORDER", "credential recovery is not pending")
		return
	}
	var token, password string
	if setupIsForm(r) {
		if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
			s.rejectCSRF(w, r)
			return
		}
		token = r.FormValue("setup_token")
		password = r.FormValue("password")
		if password != r.FormValue("confirm_password") {
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.setup_request_invalid")
			return
		}
	} else {
		token, _ = bearerTokenHeader(r.Header.Get("Authorization"))
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var request struct {
			Password string `json:"password"`
		}
		if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.setup_request_invalid")
			return
		}
		password = request.Password
	}
	if !s.adminService.VerifySetupToken(token) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.setup_token_invalid")
		return
	}
	account, err := s.adminService.CompletePrimaryRecovery(r.Context(), token, password)
	if err != nil {
		if err == admin.ErrSetupUnavailable {
			apiresponse.ErrorWithStatus(w, http.StatusUnauthorized, "UNAUTHORIZED", "recovery token is invalid or expired")
			return
		}
		apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "administrator credentials could not be recovered")
		return
	}
	if err := s.db.WriteForTable(r.Context(), "admin_sessions", func(tx *sql.Tx) error {
		query, err := resolveServerSQL("DELETE FROM admin_sessions WHERE admin_id = ?", s.db.GetType())
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(r.Context(), query, account.ID)
		return err
	}); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.setup_operation_failed")
		return
	}
	if err := s.adminService.FinalizePrimaryRecovery(); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.setup_operation_failed")
		return
	}
	if s.auditService != nil {
		_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "admin.credentials_recovered", "admin", int64(account.ID), "", true, nil)
	}
	if setupIsForm(r) {
		data := s.setupPageData(r, 1)
		data.Recovery = true
		data.APIToken = account.SetupAPIToken
		data.Title = i18n.T(requestPageLanguage(r), "setup_page.title_recovery")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/setup.tmpl", data); err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Setup recovery page could not be rendered", err)
		}
		return
	}
	apiresponse.Success(w, map[string]string{"token": account.SetupAPIToken})
}

func (s *Server) requireSetupFormToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if setupIsForm(r) {
			if err := r.ParseForm(); err != nil {
				s.renderSetupError(w, r, http.StatusBadRequest, 0, "invalid setup request")
				return
			}
			if !s.adminService.VerifySetupToken(r.FormValue("setup_token")) {
				s.renderSetupError(w, r, http.StatusUnauthorized, 0, "invalid setup token")
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) requireSetupBearer(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerTokenHeader(r.Header.Get("Authorization"))
		if !ok || !s.adminService.VerifySetupToken(token) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.setup_token_invalid")
			return
		}
		needed, err := s.setupRequired(r)
		if err != nil || !needed {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.setup_token_invalid")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleSetupStatusAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	needed, err := s.setupRequired(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.setup_status_unavailable")
		return
	}
	writePreferenceJSON(w, http.StatusOK, map[string]bool{"required": needed, "recovery": s.adminService.PrimaryRecoveryPending()})
}

func (s *Server) handleSetupVerifyAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	token, ok := bearerTokenHeader(r.Header.Get("Authorization"))
	needed, err := s.setupRequired(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.setup_status_unavailable")
		return
	}
	if !needed || !ok || !s.adminService.VerifySetupToken(token) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.setup_token_invalid")
		return
	}
	if s.adminService.RecoveryScope() == "restore" {
		if err := s.completeRestoreVerification(r); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.setup_operation_failed")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	writePreferenceJSON(w, http.StatusOK, map[string]bool{"valid": true})
}

func (s *Server) completeRestoreVerification(r *http.Request) error {
	primary, err := s.adminService.GetPrimary(r.Context())
	if err != nil {
		return err
	}
	if s.auditService != nil {
		if err := s.auditService.LogAction(r.Context(), int64(primary.ID), primary.Username, "admin.restore_verified", "admin", int64(primary.ID), "ip="+loginClientAddress(r), true, nil); err != nil {
			return err
		}
	}
	return s.adminService.FinalizePrimaryRecovery()
}

func (s *Server) handleSetupAccountAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if setupIsForm(r) && !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	var request setupRequest
	if err := decodeSetupRequest(w, r, &request); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.setup_request_invalid")
		return
	}
	if !setupIsForm(r) {
		if request.Token != "" {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.authorization_header_invalid")
			return
		}
		request.Token, _ = bearerTokenHeader(r.Header.Get("Authorization"))
	}
	if request.GeneratePassword {
		secret := make([]byte, 24)
		if _, err := rand.Read(secret); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.setup_operation_failed")
			return
		}
		request.Password = base64.RawURLEncoding.EncodeToString(secret)
		request.PasswordConfirm = request.Password
	}
	if request.Password != request.PasswordConfirm {
		if setupIsForm(r) {
			s.renderSetupError(w, r, http.StatusBadRequest, 1, "password confirmation does not match")
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.setup_request_invalid")
		return
	}
	var account *admin.Account
	var err error
	if s.adminService.PrimaryRecoveryPending() {
		account, err = s.adminService.CompletePrimaryRecovery(r.Context(), request.Token, request.Password)
	} else {
		account, err = s.adminService.CreatePrimary(r.Context(), request.Token, admin.CreateRequest{
			Username: request.Username,
			Password: request.Password,
			Email:    request.Email,
		})
	}
	if err != nil {
		status := http.StatusBadRequest
		if err == admin.ErrSetupUnavailable {
			status = http.StatusUnauthorized
		}
		if setupIsForm(r) {
			s.renderSetupError(w, r, status, 1, err.Error())
			return
		}
		apiresponse.ErrorForStatusKey(w, r, status, "errors.setup_operation_failed")
		return
	}
	if err := config.SaveSetupProgress(1); err != nil {
		log.Printf("warning: setup progress could not be saved: %v", err)
		s.handleError(w, r, http.StatusInternalServerError, "Setup progress could not be saved", err)
		return
	}
	token, err := s.adminSessions.GenerateWithMetadata(account, "password", loginClientAddress(r), r.UserAgent())
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.setup_operation_failed")
		return
	}
	expireCookie(w, r, users.AuthCookieName, s)
	s.setSessionCookie(w, r, admin.AdminCookieName, token, s.sessionCookieMaxAge(true), http.SameSiteStrictMode)
	if strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		sessionRequest := r.Clone(r.Context())
		cookies := sessionRequest.Cookies()
		sessionRequest.Header.Del("Cookie")
		for _, cookie := range cookies {
			if cookie.Name != csrfCookieName && cookie.Name != admin.AdminCookieName {
				sessionRequest.AddCookie(cookie)
			}
		}
		sessionRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: token})
		csrfToken, err := s.csrfManager.GenerateToken(sessionID(sessionRequest))
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "CSRF token could not be created", err)
			return
		}
		s.SetCSRFCookie(w, csrfToken, sessionRequest)
		sessionRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
		data := s.setupPageData(sessionRequest, 2)
		data.GeneratedPassword = request.Password
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/setup.tmpl", data); err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Setup wizard could not be rendered", err)
		}
		return
	}
	result := map[string]any{"account": account, "authenticated": true}
	if request.GeneratePassword {
		result["generated_password"] = request.Password
	}
	writePreferenceJSON(w, http.StatusCreated, result)
}

func (s *Server) handleSetupCompleteAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if setupIsForm(r) && !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	account, err := s.setupAdminAccount(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	progress, err := s.setupCompletedStep(r)
	if err != nil || progress != 5 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusConflict, "errors.setup_step_order_invalid")
		return
	}
	security, err := s.adminService.GetSecurityStatus(r.Context(), account.ID)
	if err != nil || security.TOTPEnabled && !security.RecoveryAcknowledged {
		apiresponse.ErrorForStatusKey(w, r, http.StatusConflict, "errors.recovery_acknowledgement_required")
		return
	}
	if err := s.adminService.CompleteSetup(r.Context()); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.setup_operation_failed")
		return
	}
	if err := config.SaveSetupProgress(6); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.setup_operation_failed")
		return
	}
	if setupIsForm(r) {
		http.Redirect(w, r, "/server/"+s.config.Server.AdminPath, http.StatusSeeOther)
		return
	}
	writePreferenceJSON(w, http.StatusOK, map[string]bool{"complete": true})
}

func (s *Server) handleSetupTokenAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if setupIsForm(r) && !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	account, err := s.setupAdminAccount(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	needed, err := s.setupRequired(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.setup_status_unavailable")
		return
	}
	progress, err := s.setupCompletedStep(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.setup_progress_unavailable")
		return
	}
	if !needed || (progress != 1 && progress != 2) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusConflict, "errors.setup_step_order_invalid")
		return
	}
	token, err := s.adminService.CreateSetupAPIToken(r.Context(), account.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Setup API token could not be issued", err)
		return
	}
	if progress == 1 {
		if err := config.SaveSetupProgress(2); err != nil {
			s.writeSetupAPIError(w, r, http.StatusInternalServerError, 2, "could not save setup progress")
			return
		}
	}
	if setupIsForm(r) {
		data := s.setupPageData(r, 2)
		data.APIToken = token.Token
		s.renderSetupPage(w, r, data, http.StatusOK)
		return
	}
	writePreferenceJSON(w, http.StatusOK, map[string]any{"api_token": token.Token, "name": token.Name, "scope": token.Scope})
}

func (s *Server) handleSetupConfigAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if setupIsForm(r) && !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	if setupIsForm(r) && r.FormValue("token_ack") != "1" {
		if !s.requireSetupProgress(w, r, 3) {
			return
		}
		account, err := s.setupAdminAccount(r)
		if err != nil {
			s.renderSetupError(w, r, http.StatusUnauthorized, 2, "administrator account unavailable")
			return
		}
		token, err := s.adminService.CreateSetupAPIToken(r.Context(), account.ID)
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Setup API token could not be replaced", err)
			return
		}
		data := s.setupPageData(r, 2)
		data.APIToken = token.Token
		s.renderSetupPage(w, r, data, http.StatusOK)
		return
	}
	if _, err := s.setupAdminAccount(r); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	if !s.requireSetupProgress(w, r, 3) {
		return
	}
	var request setupRequest
	if err := decodeSetupRequest(w, r, &request); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.setup_request_invalid")
		return
	}
	settings := s.currentSetupSettings()
	settings.ApplicationName = request.ApplicationName
	settings.Domain = request.Domain
	settings.Mode = request.Mode
	if err := config.SaveSetupSettings(settings); err != nil {
		if setupIsForm(r) {
			s.renderSetupError(w, r, http.StatusBadRequest, 3, err.Error())
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.setup_request_invalid")
		return
	}
	s.config.Server.ApplicationName = strings.TrimSpace(request.ApplicationName)
	s.config.Server.Domain = strings.TrimSpace(request.Domain)
	s.config.Server.Mode = strings.TrimSpace(request.Mode)
	if err := config.SaveSetupProgress(3); err != nil {
		s.writeSetupAPIError(w, r, http.StatusInternalServerError, 3, "could not save setup progress")
		return
	}
	s.finishSetupStep(w, r, 4)
}

func (s *Server) handleSetupSecurityAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if setupIsForm(r) && !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	account, err := s.setupAdminAccount(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	if !s.requireSetupProgress(w, r, 4) {
		return
	}
	var request setupRequest
	if err := decodeSetupRequest(w, r, &request); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.setup_request_invalid")
		return
	}
	if request.TwoFactor != "skip" && request.TwoFactor != "totp" && request.TwoFactor != "passkey" {
		s.writeSetupAPIError(w, r, http.StatusBadRequest, 4, "select a supported second-factor option")
		return
	}
	request.BackupEncrypt = strings.TrimSpace(request.BackupPassword) != ""
	if (request.BackupEncrypt && request.BackupPassword != request.PasswordConfirm) || (!request.BackupEncrypt && request.PasswordConfirm != "") {
		s.writeSetupAPIError(w, r, http.StatusBadRequest, 4, "backup password confirmation does not match")
		return
	}
	switch request.TOTPStage {
	case "verify":
		codes, acknowledgementID, err := s.adminService.ConfirmTOTPSetupWithAcknowledgement(r.Context(), account.ID, request.TOTPCode)
		if err != nil {
			s.writeSetupAPIError(w, r, http.StatusBadRequest, 4, err.Error())
			return
		}
		if setupIsForm(r) {
			data := s.setupPageData(r, 4)
			data.TOTPStage = "recovery"
			data.RecoveryCodes = codes
			data.AcknowledgementID = acknowledgementID
			s.renderSetupPage(w, r, data, http.StatusOK)
			return
		}
		writePreferenceJSON(w, http.StatusOK, map[string]any{"recovery_keys": codes, "acknowledgement_id": acknowledgementID, "acknowledgement_required": true})
		return
	case "acknowledge":
		if !request.RecoveryAcknowledged {
			s.writeSetupAPIError(w, r, http.StatusBadRequest, 4, "confirm that you saved all recovery codes")
			return
		}
		if err := s.adminService.AcknowledgeTOTPRecoveryCodesWithID(r.Context(), account.ID, request.AcknowledgementID); err != nil {
			s.writeSetupAPIError(w, r, http.StatusBadRequest, 4, err.Error())
			return
		}
		if err := config.SaveSetupProgress(4); err != nil {
			s.writeSetupAPIError(w, r, http.StatusInternalServerError, 4, "could not save setup progress")
			return
		}
		s.finishSetupStep(w, r, 5)
		return
	}
	settings := s.currentSetupSettings()
	settings.BackupEncryption = request.BackupEncrypt
	settings.BackupPassword = request.BackupPassword
	if err := config.SaveSetupSettings(settings); err != nil {
		s.writeSetupAPIError(w, r, http.StatusBadRequest, 4, err.Error())
		return
	}
	s.config.Server.Backup.EncryptionEnabled = request.BackupEncrypt
	s.config.Server.Backup.Password = request.BackupPassword
	if request.TwoFactor == "totp" {
		if setupIsForm(r) {
			data := s.setupPageData(r, 4)
			data.TOTPStage = "start"
			s.renderSetupPage(w, r, data, http.StatusOK)
			return
		}
		writePreferenceJSON(w, http.StatusOK, map[string]any{"saved": true, "next": "profile/security/totp/setup"})
		return
	}
	if request.TwoFactor == "passkey" {
		if setupIsForm(r) {
			s.renderPasskeySetupPage(w, r, passkeySetupPageData{Stage: "start", ReturnTo: "setup"}, http.StatusOK)
			return
		}
		writePreferenceJSON(w, http.StatusOK, map[string]any{"saved": true, "next": "profile/security/passkey/setup"})
		return
	}
	if err := config.SaveSetupProgress(4); err != nil {
		s.writeSetupAPIError(w, r, http.StatusInternalServerError, 4, "could not save setup progress")
		return
	}
	s.finishSetupStep(w, r, 5)
}

func (s *Server) handleSetupTOTPSetup(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeSetupTOTP(w, r) {
		return
	}
	account, err := s.setupAdminAccount(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	if !s.requireSetupProgress(w, r, 4) {
		return
	}
	setup, err := s.adminService.StartTOTPSetupForSetup(r.Context(), account.ID)
	if err != nil {
		s.writeSetupAPIError(w, r, http.StatusBadRequest, 4, err.Error())
		return
	}
	if setupIsForm(r) {
		data := s.setupPageData(r, 4)
		data.TOTPStage = "verify"
		data.TOTPSecret = setup.Secret
		data.TOTPURI = setup.ProvisioningURI
		data.TOTPQRCode = totpQRCodeDataURI(setup.ProvisioningURI)
		s.renderSetupPage(w, r, data, http.StatusOK)
		return
	}
	writePreferenceJSON(w, http.StatusOK, setup)
}

func (s *Server) handleSetupTOTPVerify(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeSetupTOTP(w, r) {
		return
	}
	account, err := s.setupAdminAccount(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	if !s.requireSetupProgress(w, r, 4) {
		return
	}
	code := r.FormValue("code")
	if !setupIsForm(r) {
		var request setupRequest
		if err := decodeSetupRequest(w, r, &request); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.setup_request_invalid")
			return
		}
		code = request.Code
	}
	codes, acknowledgementID, err := s.adminService.ConfirmTOTPSetupWithAcknowledgement(r.Context(), account.ID, code)
	if err != nil {
		s.writeSetupAPIError(w, r, http.StatusBadRequest, 4, err.Error())
		return
	}
	if setupIsForm(r) {
		data := s.setupPageData(r, 4)
		data.TOTPStage = "recovery"
		data.RecoveryCodes = codes
		data.AcknowledgementID = acknowledgementID
		s.renderSetupPage(w, r, data, http.StatusOK)
		return
	}
	writePreferenceJSON(w, http.StatusOK, map[string]any{"recovery_keys": codes, "acknowledgement_id": acknowledgementID, "acknowledgement_required": true})
}

func (s *Server) handleSetupTOTPRecoveryAck(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeSetupTOTP(w, r) {
		return
	}
	account, err := s.setupAdminAccount(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	if !s.requireSetupProgress(w, r, 4) {
		return
	}
	acknowledged := r.FormValue("recovery_acknowledged") == "on" || r.FormValue("acknowledged") == "true"
	acknowledgementID := r.FormValue("acknowledgement_id")
	if !setupIsForm(r) {
		var request setupRequest
		if err := decodeSetupRequest(w, r, &request); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.setup_request_invalid")
			return
		}
		acknowledged = request.Acknowledged
		acknowledgementID = request.AcknowledgementID
	}
	if !acknowledged {
		s.writeSetupAPIError(w, r, http.StatusBadRequest, 4, "confirm that you saved all recovery keys")
		return
	}
	if err := s.adminService.AcknowledgeTOTPRecoveryCodesWithID(r.Context(), account.ID, acknowledgementID); err != nil {
		s.writeSetupAPIError(w, r, http.StatusBadRequest, 4, err.Error())
		return
	}
	if err := config.SaveSetupProgress(4); err != nil {
		s.writeSetupAPIError(w, r, http.StatusInternalServerError, 4, "could not save setup progress")
		return
	}
	if setupIsForm(r) {
		s.finishSetupStep(w, r, 5)
		return
	}
	writePreferenceJSON(w, http.StatusOK, map[string]bool{"enabled": true, "recovery_keys_acknowledged": true})
}

func (s *Server) authorizeSetupTOTP(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return false
	}
	if r.Method == http.MethodPost && setupIsForm(r) {
		if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
			s.rejectCSRF(w, r)
			return false
		}
		if s.adminService.PrimaryRecoveryPending() || s.adminService.VerifySetupToken(r.FormValue("setup_token")) {
			return true
		}
		s.renderSetupError(w, r, http.StatusUnauthorized, 4, "invalid setup token")
		return false
	}
	token, ok := bearerTokenHeader(r.Header.Get("Authorization"))
	if !ok || !s.adminService.VerifySetupToken(token) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.setup_token_invalid")
		return false
	}
	needed, err := s.setupRequired(r)
	if err != nil || !needed {
		apiresponse.ErrorForStatusKey(w, r, http.StatusConflict, "errors.setup_inactive")
		return false
	}
	return true
}

func (s *Server) handleSetupServicesAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if setupIsForm(r) && !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	if _, err := s.setupAdminAccount(r); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	if !s.requireSetupProgress(w, r, 5) {
		return
	}
	var request setupRequest
	if err := decodeSetupRequest(w, r, &request); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.setup_request_invalid")
		return
	}
	settings := s.currentSetupSettings()
	settings.TLSConfigured = request.TLSConfigured
	settings.TLSCertPath = request.TLSCertPath
	settings.TLSKeyPath = request.TLSKeyPath
	if err := config.SaveSetupSettings(settings); err != nil {
		if setupIsForm(r) {
			s.renderSetupError(w, r, http.StatusBadRequest, 5, err.Error())
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.setup_request_invalid")
		return
	}
	s.config.Server.TLSEnabled = request.TLSConfigured
	s.config.Server.TLSCertPath = request.TLSCertPath
	s.config.Server.TLSKeyPath = request.TLSKeyPath
	if err := config.SaveSetupProgress(5); err != nil {
		s.writeSetupAPIError(w, r, http.StatusInternalServerError, 5, "could not save setup progress")
		return
	}
	s.finishSetupStep(w, r, 6)
}

func processTimezone() string {
	if timezone := strings.TrimSpace(os.Getenv("TZ")); timezone != "" {
		return timezone
	}
	return "America/New_York"
}

func (s *Server) currentSetupSettings() config.SetupSettings {
	return config.SetupSettings{
		ApplicationName:  s.config.Server.ApplicationName,
		Domain:           s.config.Server.Domain,
		Mode:             s.config.Server.Mode,
		TLSConfigured:    s.config.Server.TLSEnabled,
		TLSCertPath:      s.config.Server.TLSCertPath,
		TLSKeyPath:       s.config.Server.TLSKeyPath,
		BackupEncryption: s.config.Server.Backup.EncryptionEnabled,
		BackupPassword:   s.config.Server.Backup.Password,
		EncryptionKey:    s.config.EncryptionKey,
	}
}

func (s *Server) setupPageData(r *http.Request, step int) setupPageData {
	data := setupPageData{
		PageData:        PageData{Title: i18n.T(requestPageLanguage(r), "setup_page.title_setup"), NoIndex: true},
		Step:            step,
		SetupToken:      r.FormValue("setup_token"),
		ApplicationName: s.config.Server.ApplicationName,
		Domain:          s.config.Server.Domain,
		Mode:            s.config.Server.Mode,
		Timezone:        processTimezone(),
		TLSConfigured:   s.config.Server.TLSEnabled,
		TLSCertPath:     s.config.Server.TLSCertPath,
		TLSKeyPath:      s.config.Server.TLSKeyPath,
	}
	s.populatePageData(&data.PageData, r)
	if account, err := s.adminMiddleware.SessionFromRequest(r); err == nil {
		data.User = &UserContext{Username: account.Username, IsAdmin: true}
	}
	return data
}

func (s *Server) renderSetupError(w http.ResponseWriter, r *http.Request, status, step int, message string) {
	data := s.setupPageData(r, step)
	data.Error = message
	s.renderSetupPage(w, r, data, status)
}

func (s *Server) renderSetupPage(w http.ResponseWriter, r *http.Request, data setupPageData, status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if status != 0 {
		w.WriteHeader(status)
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/setup.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Setup wizard could not be rendered", err)
	}
}

func (s *Server) writeSetupAPIError(w http.ResponseWriter, r *http.Request, status, step int, message string) {
	if !setupIsForm(r) {
		apiresponse.ErrorForStatusKey(w, r, status, "errors.setup_operation_failed")
		return
	}
	data := s.setupPageData(r, step)
	data.Error = message
	s.renderSetupPage(w, r, data, status)
}

func (s *Server) finishSetupStep(w http.ResponseWriter, r *http.Request, step int) {
	if setupIsForm(r) {
		data := s.setupPageData(r, step)
		s.renderSetupPage(w, r, data, http.StatusOK)
		return
	}
	writePreferenceJSON(w, http.StatusOK, map[string]any{"saved": true, "next_step": step})
}

func (s *Server) setupCompletedStep(r *http.Request) (int, error) {
	progress, err := config.LoadSetupProgress()
	if err != nil || progress > 0 {
		return progress, err
	}
	count, err := s.adminService.Count(r.Context())
	if err != nil || count == 0 {
		return progress, err
	}
	// Older installations may have an administrator and an unconsumed setup
	// token from before progress was persisted. Resume at the API-token step.
	if err := config.SaveSetupProgress(1); err != nil {
		return 0, err
	}
	return 1, nil
}

func (s *Server) requireSetupProgress(w http.ResponseWriter, r *http.Request, step int) bool {
	needed, err := s.setupRequired(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.setup_status_unavailable")
		return false
	}
	progress, err := s.setupCompletedStep(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.setup_progress_unavailable")
		return false
	}
	if !needed || progress != step-1 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusConflict, "errors.setup_step_order_invalid")
		return false
	}
	return true
}

func setupIsForm(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded")
}

func (s *Server) validateSetupFormCSRF(r *http.Request) bool {
	cookie, err := r.Cookie(csrfCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(r.FormValue("csrf_token"))) == 1 && s.csrfManager.ValidateToken(sessionID(r), cookie.Value)
}

func (s *Server) setupRequired(r *http.Request) (bool, error) {
	needed, err := s.adminService.SetupRequired(r.Context())
	if err != nil || needed {
		return needed, err
	}
	return s.adminService.PrimaryRecoveryPending(), nil
}

func (s *Server) setupAdminAccount(r *http.Request) (*admin.Account, error) {
	if setupIsForm(r) {
		return s.adminMiddleware.SessionFromRequest(r)
	}
	return s.adminService.GetPrimary(r.Context())
}

func decodeSetupRequest(w http.ResponseWriter, r *http.Request, request *setupRequest) error {
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		return json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(request)
	}
	if err := r.ParseForm(); err != nil {
		return err
	}
	request.Token = r.FormValue("setup_token")
	if request.Token == "" {
		request.Token = r.FormValue("token")
	}
	request.Username = r.FormValue("username")
	request.Password = r.FormValue("password")
	request.PasswordConfirm = r.FormValue("confirm_password")
	request.Email = r.FormValue("email")
	request.CSRFToken = r.FormValue("csrf_token")
	request.ApplicationName = r.FormValue("application_name")
	request.Domain = r.FormValue("domain")
	request.Mode = r.FormValue("mode")
	request.BackupPassword = r.FormValue("backup_password")
	request.TwoFactor = r.FormValue("two_factor")
	request.TLSConfigured = r.FormValue("tls_configured") == "on" || r.FormValue("tls_configured") == "true"
	request.TLSCertPath = r.FormValue("tls_cert_path")
	request.TLSKeyPath = r.FormValue("tls_key_path")
	request.Acknowledge = r.FormValue("acknowledge") == "on" || r.FormValue("acknowledge") == "true"
	request.CurrentPassword = r.FormValue("current_password")
	request.TOTPCode = r.FormValue("totp_code")
	request.TOTPStage = r.FormValue("totp_stage")
	request.RecoveryAcknowledged = r.FormValue("recovery_acknowledged") == "on" || r.FormValue("recovery_acknowledged") == "true"
	return nil
}
