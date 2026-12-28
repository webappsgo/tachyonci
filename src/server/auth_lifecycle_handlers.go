package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"

	"net/http"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	users "github.com/webappsgo/tachyonci/src/user"
)

const authLifecycleTokenTTL = time.Hour

type authLifecyclePageData struct {
	PageData
	Message       string
	Error         string
	Token         string
	SMTPAvailable bool
	Username      string
	Email         string
}

func (s *Server) handleAuthPasswordForgotAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	s.setAuthLifecycleHeaders(w)
	if !s.isAllowlistedRequest(r) {
		allowed, retry := s.allowAuthAbuseRequest(r, "password_reset", 3, time.Hour)
		if !allowed {
			setRateLimitRetryAfter(w, retry)
			apiresponse.ErrorWithStatusKey(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "errors.rate_limit_exceeded")
			return
		}
	}
	if s.config == nil || !s.config.Server.Email.Enabled {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.password_reset_email_unavailable")
		return
	}
	var request struct {
		Email string `json:"email"`
	}
	if !decodeLifecycleJSON(w, r, &request) {
		return
	}
	s.issuePasswordReset(r, strings.TrimSpace(request.Email))
	apiresponse.Write(w, http.StatusAccepted, map[string]any{"message": "If an account matches that email address, password reset instructions will be sent."})
}

func (s *Server) handleAuthPasswordResetAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	s.setAuthLifecycleHeaders(w)
	var request struct {
		Token       string `json:"token"`
		NewPassword string `json:"new_password"`
	}
	if !decodeLifecycleJSON(w, r, &request) {
		return
	}
	if s.authLifecycle == nil {
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "password reset is unavailable")
		return
	}
	if err := s.resetAuthPassword(r, request.Token, request.NewPassword); err != nil {
		if message, ok := passwordInputErrorMessage(err); ok {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, message)
			return
		}
		if errors.Is(err, users.ErrPasswordTooShort) || errors.Is(err, users.ErrInvalidPassword) {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "new password does not meet the password requirements")
		} else {
			apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "TOKEN_INVALID", "reset token is invalid or expired")
		}
		return
	}
	s.logAuthAudit(r, "auth.password_reset", "anonymous", "", "account", "method=one_time_token", 0, true)
	apiresponse.Success(w, map[string]bool{"password_updated": true})
}

func (s *Server) handleAuthVerifyAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	s.setAuthLifecycleHeaders(w)
	var request struct {
		Token string `json:"token"`
	}
	if !decodeLifecycleJSON(w, r, &request) {
		return
	}
	if err := s.verifyLifecycleEmail(r, request.Token); err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "TOKEN_INVALID", "verification token is invalid or expired")
		return
	}
	s.logAuthAudit(r, "user.email_verified", "anonymous", "", "user", "method=one_time_token", 0, true)
	apiresponse.Success(w, map[string]bool{"email_verified": true})
}

func (s *Server) handleAuthUsernameForgotAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	s.setAuthLifecycleHeaders(w)
	if !s.isAllowlistedRequest(r) {
		allowed, retry := s.allowAuthAbuseRequest(r, "password_reset", 3, time.Hour)
		if !allowed {
			setRateLimitRetryAfter(w, retry)
			apiresponse.ErrorWithStatusKey(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "errors.rate_limit_exceeded")
			return
		}
	}
	if s.config == nil || !s.config.Server.Email.Enabled {
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "email delivery is unavailable")
		return
	}
	var request struct {
		Email string `json:"email"`
	}
	if !decodeLifecycleJSON(w, r, &request) {
		return
	}
	if user, err := s.userService.GetByEmail(r.Context(), strings.TrimSpace(request.Email)); err == nil {
		_ = s.sendAuthLifecycleTemplate(r.Context(), "username_reminder", user.Email, map[string]string{"username": user.Username, "recipient_username": user.Username}, r)
	} else if account, err := s.adminService.GetByEmail(r.Context(), strings.TrimSpace(request.Email)); err == nil {
		_ = s.sendAuthLifecycleTemplate(r.Context(), "username_reminder", account.Email, map[string]string{"username": account.Username, "recipient_username": account.Username}, r)
	}
	apiresponse.Write(w, http.StatusAccepted, map[string]any{"message": "If an account matches that email address, username instructions will be sent."})
}

func (s *Server) handleAuthPasswordForgotPage(w http.ResponseWriter, r *http.Request) {
	s.setAuthLifecycleHeaders(w)
	switch r.Method {
	case http.MethodGet:
		s.renderAuthLifecyclePage(w, r, "auth/password_forgot.tmpl", authLifecyclePageData{})
	case http.MethodPost:
		if !s.isAllowlistedRequest(r) {
			allowed, retry := s.allowAuthAbuseRequest(r, "password_reset", 3, time.Hour)
			if !allowed {
				setRateLimitRetryAfter(w, retry)
				s.renderAuthLifecyclePageStatus(w, r, "auth/password_forgot.tmpl", authLifecyclePageData{Error: i18n.T(requestPageLanguage(r), "password_forgot.error_rate_limit")}, http.StatusTooManyRequests)
				return
			}
		}
		if err := r.ParseForm(); err != nil || !s.validAuthLifecycleCSRF(r) {
			s.renderAuthLifecyclePageStatus(w, r, "auth/password_forgot.tmpl", authLifecyclePageData{Error: i18n.T(requestPageLanguage(r), "password_forgot.error_form_expired")}, http.StatusBadRequest)
			return
		}
		s.issuePasswordReset(r, strings.TrimSpace(r.FormValue("email")))
		s.renderAuthLifecyclePage(w, r, "auth/password_forgot.tmpl", authLifecyclePageData{Message: i18n.T(requestPageLanguage(r), "password_forgot.message_sent")})
	default:
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleAuthUsernameForgotPage(w http.ResponseWriter, r *http.Request) {
	s.setAuthLifecycleHeaders(w)
	switch r.Method {
	case http.MethodGet:
		s.renderAuthLifecyclePage(w, r, "page/username_forgot.tmpl", authLifecyclePageData{})
	case http.MethodPost:
		if !s.isAllowlistedRequest(r) {
			allowed, retry := s.allowAuthAbuseRequest(r, "password_reset", 3, time.Hour)
			if !allowed {
				setRateLimitRetryAfter(w, retry)
				s.renderAuthLifecyclePageStatus(w, r, "page/username_forgot.tmpl", authLifecyclePageData{Error: i18n.T(requestPageLanguage(r), "password_forgot.error_rate_limit")}, http.StatusTooManyRequests)
				return
			}
		}
		if err := r.ParseForm(); err != nil || !s.validAuthLifecycleCSRF(r) {
			s.renderAuthLifecyclePageStatus(w, r, "page/username_forgot.tmpl", authLifecyclePageData{Error: i18n.T(requestPageLanguage(r), "password_forgot.error_form_expired")}, http.StatusBadRequest)
			return
		}
		email := strings.TrimSpace(r.FormValue("email"))
		if user, err := s.userService.GetByEmail(r.Context(), email); err == nil {
			_ = s.sendAuthLifecycleTemplate(r.Context(), "username_reminder", user.Email, map[string]string{"username": user.Username, "recipient_username": user.Username}, r)
		} else if account, err := s.adminService.GetByEmail(r.Context(), email); err == nil {
			_ = s.sendAuthLifecycleTemplate(r.Context(), "username_reminder", account.Email, map[string]string{"username": account.Username, "recipient_username": account.Username}, r)
		}
		s.renderAuthLifecyclePage(w, r, "page/username_forgot.tmpl", authLifecyclePageData{Message: i18n.T(requestPageLanguage(r), "username_forgot.message_sent")})
	default:
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleAuthPasswordResetPage(w http.ResponseWriter, r *http.Request) {
	s.setAuthLifecycleHeaders(w)
	switch r.Method {
	case http.MethodGet:
		token := r.PathValue("token")
		if token == "" {
			token = r.URL.Query().Get("token")
		}
		if token == "" {
			s.renderAuthLifecyclePage(w, r, "auth/password_reset.tmpl", authLifecyclePageData{})
			return
		}
		valid := s.authLifecycle != nil && s.authLifecycle.ValidatePasswordReset(r.Context(), token) == nil
		if !valid && s.adminService != nil {
			valid = s.adminService.ValidatePasswordResetToken(r.Context(), token) == nil
		}
		if !valid {
			s.renderAuthLifecyclePageStatus(w, r, "auth/password_reset.tmpl", authLifecyclePageData{Error: i18n.T(requestPageLanguage(r), "password_reset.error_invalid")}, http.StatusNotFound)
			return
		}
		s.renderAuthLifecyclePage(w, r, "auth/password_reset.tmpl", authLifecyclePageData{Token: token})
	case http.MethodPost:
		if err := r.ParseForm(); err != nil || !s.validAuthLifecycleCSRF(r) {
			s.renderAuthLifecyclePageStatus(w, r, "auth/password_reset.tmpl", authLifecyclePageData{Token: r.FormValue("token"), Error: i18n.T(requestPageLanguage(r), "password_reset.error_form_expired")}, http.StatusBadRequest)
			return
		}
		if s.authLifecycle == nil {
			s.renderAuthLifecyclePageStatus(w, r, "auth/password_reset.tmpl", authLifecyclePageData{Error: i18n.T(requestPageLanguage(r), "password_reset.error_unavailable")}, http.StatusServiceUnavailable)
			return
		}
		token := r.PathValue("token")
		if token == "" {
			token = r.FormValue("token")
		}
		if err := s.resetAuthPassword(r, token, r.FormValue("new_password")); err != nil {
			message := i18n.T(requestPageLanguage(r), "password_reset.error_invalid")
			if key := passwordInputErrorKey(err); key != "" {
				message = i18n.T(requestPageLanguage(r), "user_security."+key)
			} else if errors.Is(err, users.ErrPasswordTooShort) || errors.Is(err, users.ErrInvalidPassword) {
				message = i18n.T(requestPageLanguage(r), "password_reset.error_minimum")
			}
			s.renderAuthLifecyclePageStatus(w, r, "auth/password_reset.tmpl", authLifecyclePageData{Error: message}, http.StatusBadRequest)
			return
		}
		s.renderAuthLifecyclePage(w, r, "auth/password_reset.tmpl", authLifecyclePageData{Message: i18n.T(requestPageLanguage(r), "password_reset.message_success")})
	default:
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleAuthActivationPage(w http.ResponseWriter, r *http.Request) {
	s.setAuthLifecycleHeaders(w)
	token := r.PathValue("token")
	if token == "" {
		token = strings.TrimPrefix(r.URL.Path, "/server/auth/activate/")
		if strings.Contains(token, "/") || token == r.URL.Path {
			token = ""
		}
	}
	switch r.Method {
	case http.MethodGet:
		account, err := s.authLifecycle.ValidateActivation(r.Context(), token)
		if err != nil {
			s.renderAuthLifecyclePageStatus(w, r, "auth/account_activation.tmpl", authLifecyclePageData{Error: i18n.T(requestPageLanguage(r), "account_activation.error_invalid")}, http.StatusNotFound)
			return
		}
		s.renderAuthLifecyclePage(w, r, "auth/account_activation.tmpl", authLifecyclePageData{Token: token, Username: account.Username, Email: account.Email})
	case http.MethodPost:
		if err := r.ParseForm(); err != nil || !s.validAuthLifecycleCSRF(r) {
			s.renderAuthLifecyclePageStatus(w, r, "auth/account_activation.tmpl", authLifecyclePageData{Error: i18n.T(requestPageLanguage(r), "account_activation.error_form_expired")}, http.StatusBadRequest)
			return
		}
		if err := s.authLifecycle.Activate(r.Context(), token, r.FormValue("password")); err != nil {
			message := i18n.T(requestPageLanguage(r), "account_activation.error_invalid")
			status := http.StatusNotFound
			if key := passwordInputErrorKey(err); key != "" {
				message = i18n.T(requestPageLanguage(r), "user_security."+key)
				status = http.StatusBadRequest
			} else if errors.Is(err, users.ErrPasswordTooShort) || errors.Is(err, users.ErrInvalidPassword) {
				message = i18n.T(requestPageLanguage(r), "account_activation.error_minimum")
				status = http.StatusBadRequest
			}
			s.renderAuthLifecyclePageStatus(w, r, "auth/account_activation.tmpl", authLifecyclePageData{Error: message}, status)
			return
		}
		s.logAuthAudit(r, "user.account_activated", "anonymous", "", "user", "method=one_time_token", 0, true)
		s.renderAuthLifecyclePage(w, r, "auth/account_activation.tmpl", authLifecyclePageData{Message: i18n.T(requestPageLanguage(r), "account_activation.message_success")})
	default:
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleAuthActivationAPI(w http.ResponseWriter, r *http.Request) {
	s.setAuthLifecycleHeaders(w)
	token := r.PathValue("token")
	switch r.Method {
	case http.MethodGet:
		if _, err := s.authLifecycle.ValidateActivation(r.Context(), token); err != nil {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "INVALID_ACTIVATION", "account_activation.error_invalid")
			return
		}
		apiresponse.Success(w, map[string]bool{"valid": true})
	case http.MethodPost:
		var request struct {
			Password string `json:"password"`
		}
		if !decodeLifecycleJSON(w, r, &request) {
			return
		}
		if err := s.authLifecycle.Activate(r.Context(), token, request.Password); err != nil {
			if message, ok := passwordInputErrorMessage(err); ok {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, message)
				return
			}
			if errors.Is(err, users.ErrPasswordTooShort) || errors.Is(err, users.ErrInvalidPassword) {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, "password does not meet the requirements")
				return
			}
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "INVALID_ACTIVATION", "account_activation.error_invalid")
			return
		}
		s.logAuthAudit(r, "user.account_activated", "anonymous", "", "user", "method=one_time_token", 0, true)
		apiresponse.Success(w, map[string]bool{"activated": true})
	default:
		w.Header().Set("Allow", "GET, POST")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleAuthVerifyPage(w http.ResponseWriter, r *http.Request) {
	s.setAuthLifecycleHeaders(w)
	token := r.PathValue("token")
	if token == "" {
		token = strings.TrimPrefix(r.URL.Path, "/server/auth/verify/")
		if strings.Contains(token, "/") || token == r.URL.Path {
			token = ""
		}
	}
	switch r.Method {
	case http.MethodGet:
		pending, err := s.validatePendingUserEmailChange(r, token)
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "email_verification.error_check"), err)
			return
		}
		if !pending && (s.authLifecycle == nil || s.authLifecycle.ValidateEmail(r.Context(), token) != nil) {
			s.renderAuthLifecyclePageStatus(w, r, "auth/email_verification.tmpl", authLifecyclePageData{Error: i18n.T(requestPageLanguage(r), "email_verification.error_invalid")}, http.StatusNotFound)
			return
		}
		s.renderAuthLifecyclePage(w, r, "auth/email_verification.tmpl", authLifecyclePageData{Token: token})
	case http.MethodPost:
		if err := r.ParseForm(); err != nil || !s.validAuthLifecycleCSRF(r) {
			s.renderAuthLifecyclePageStatus(w, r, "auth/email_verification.tmpl", authLifecyclePageData{Error: i18n.T(requestPageLanguage(r), "email_verification.error_form_expired")}, http.StatusBadRequest)
			return
		}
		pending, err := s.validatePendingUserEmailChange(r, token)
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "email_verification.error_check"), err)
			return
		}
		if pending {
			if _, _, err := s.verifyPendingUserEmailChange(r, token); err != nil {
				s.renderAuthLifecyclePageStatus(w, r, "auth/email_verification.tmpl", authLifecyclePageData{Error: i18n.T(requestPageLanguage(r), "email_verification.error_invalid")}, http.StatusBadRequest)
				return
			}
		} else if err := s.verifyLifecycleEmail(r, token); err != nil {
			s.renderAuthLifecyclePageStatus(w, r, "auth/email_verification.tmpl", authLifecyclePageData{Error: i18n.T(requestPageLanguage(r), "email_verification.error_invalid")}, http.StatusBadRequest)
			return
		}
		s.logAuthAudit(r, "user.email_verified", "anonymous", "", "user", "method=one_time_token", 0, true)
		s.renderAuthLifecyclePage(w, r, "auth/email_verification.tmpl", authLifecyclePageData{Message: i18n.T(requestPageLanguage(r), "email_verification.message_success")})
	default:
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) issuePasswordReset(r *http.Request, email string) {
	if s.authLifecycle == nil || s.config == nil || !s.config.Server.Email.Enabled || email == "" {
		return
	}
	var token string
	var err error
	if s.authLifecycle != nil {
		token, err = s.authLifecycle.CreatePasswordResetToken(r.Context(), email, authLifecycleTokenTTL)
	} else {
		err = users.ErrInvalidLifecycleToken
	}
	if err != nil {
		token, err = s.adminService.CreatePasswordResetToken(r.Context(), email, authLifecycleTokenTTL)
		if err != nil {
			return
		}
	}
	baseURL := s.authLifecycleBaseURL(r)
	if baseURL == "" {
		return
	}
	link := baseURL + "/server/auth/password/reset/" + url.PathEscape(token)
	_ = s.sendAuthLifecycleTemplate(r.Context(), "password_reset", email, map[string]string{
		"reset_link": link, "expires": "30 minutes", "ip": loginClientAddress(r),
	}, r)
}

func (s *Server) resetAuthPassword(r *http.Request, token, password string) error {
	if s.authLifecycle != nil {
		err := s.authLifecycle.ResetPassword(r.Context(), token, password)
		if err == nil {
			s.logAuthAudit(r, "user.password_reset", "anonymous", "", "user", "method=one_time_token", 0, true)
			return nil
		}
		if !errors.Is(err, users.ErrInvalidLifecycleToken) {
			return err
		}
	}
	if err := s.adminService.ResetPasswordWithToken(r.Context(), token, password); err != nil {
		return err
	}
	s.logAuthAudit(r, "admin.password_reset", "anonymous", "", "admin", "method=one_time_token", 0, true)
	return nil
}

func (s *Server) verifyLifecycleEmail(r *http.Request, token string) error {
	if s.authLifecycle == nil {
		return errors.New("email verification is unavailable")
	}
	return s.authLifecycle.VerifyEmail(r.Context(), token)
}

func decodeLifecycleJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	defer func() { _ = r.Body.Close() }()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return false
	}
	return true
}

func (s *Server) validAuthLifecycleCSRF(r *http.Request) bool {
	return s.csrfManager != nil && s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token"))
}

func (s *Server) renderAuthLifecyclePage(w http.ResponseWriter, r *http.Request, template string, data authLifecyclePageData) {
	s.renderAuthLifecyclePageStatus(w, r, template, data, http.StatusOK)
}

func (s *Server) renderAuthLifecyclePageStatus(w http.ResponseWriter, r *http.Request, page string, data authLifecyclePageData, status int) {
	s.populatePageData(&data.PageData, r)
	data.Title = "Account recovery"
	switch page {
	case "auth/password_forgot.tmpl":
		data.Title = i18n.T(requestPageLanguage(r), "password_forgot.title")
	case "auth/password_reset.tmpl":
		data.Title = i18n.T(requestPageLanguage(r), "password_reset.title")
	case "page/username_forgot.tmpl":
		data.Title = i18n.T(requestPageLanguage(r), "username_forgot.title")
	case "auth/account_activation.tmpl":
		data.Title = i18n.T(requestPageLanguage(r), "account_activation.title")
	case "auth/email_verification.tmpl":
		data.Title = i18n.T(requestPageLanguage(r), "email_verification.title")
	}
	data.SMTPAvailable = s.config != nil && s.config.Server.Email.Enabled
	data.NoIndex = true
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(status)
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", page, data); err != nil {
		message := i18n.T(requestPageLanguage(r), "password_forgot.error_render")
		switch page {
		case "auth/password_reset.tmpl":
			message = i18n.T(requestPageLanguage(r), "password_reset.error_render")
		case "auth/account_activation.tmpl":
			message = i18n.T(requestPageLanguage(r), "account_activation.error_render")
		case "auth/email_verification.tmpl":
			message = i18n.T(requestPageLanguage(r), "email_verification.error_render")
		}
		s.handleError(w, r, http.StatusInternalServerError, message, err)
	}
}

func (s *Server) setAuthLifecycleHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
}

func (s *Server) authLifecycleBaseURL(request ...*http.Request) string {
	if s == nil || s.config == nil {
		return ""
	}
	if len(request) > 0 && request[0] != nil {
		if absolute, ok := s.BuildAbsoluteURL(request[0], "/"); ok {
			return strings.TrimSuffix(absolute, "/")
		}
	}
	if startupURL, ok := s.BuildStartupURL("/"); ok {
		return strings.TrimSuffix(startupURL, "/")
	}
	return ""
}
