package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	users "github.com/webappsgo/tachyonci/src/user"
)

// handleLoginAPI authenticates either a server administrator or an enabled regular user.
func (s *Server) handleLoginAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	var request users.LoginRequest
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&request); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
			return
		}
	} else {
		if err := r.ParseForm(); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.form_invalid")
			return
		}
		request.Identifier = r.FormValue("identifier")
		request.Username, request.Password = r.FormValue("username"), r.FormValue("password")
	}
	identifier := strings.TrimSpace(request.Identifier)
	if identifier == "" {
		identifier = strings.TrimSpace(request.Username)
	}
	request.Identifier = identifier
	request.Username = identifier
	client := loginClientAddress(r)
	allowlisted := s.isAllowlistedRequest(r)
	request.Allowlisted = allowlisted
	if !allowlisted && s.loginLimiter != nil && s.loginLimiter.attemptForLogin(client, identifier) {
		s.logLoginRateLimit(r)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusTooManyRequests, "LOGIN_LOCKED", "errors.authentication_attempts_limited")
		return
	}

	account, adminErr := s.adminService.LoginFromAllowlistedIP(r.Context(), request.Username, request.Password, allowlisted)
	if errors.Is(adminErr, admin.ErrLoginLocked) {
		s.logAuthAudit(r, "admin.login_failed", "anonymous", request.Username, "admin", "reason=locked", 0, false)
		if s.loginLimiter != nil {
			if s.loginLimiter.failure(client) {
				s.logLoginRateLimit(r)
			}
		}
		apiresponse.ErrorWithStatusKey(w, r, http.StatusTooManyRequests, "LOGIN_LOCKED", "errors.authentication_attempts_limited")
		return
	}
	if account != nil {
		if enabled, securityErr := s.adminService.TOTPEnabled(r.Context(), account.ID); securityErr != nil {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "SECURITY_STATUS_FAILED", "errors.user_operation_failed")
			return
		} else if enabled {
			partial, err := s.createAdminPartialSession(r.Context(), account)
			if err != nil {
				apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "SESSION_FAILED", "errors.token_generation_failed")
				return
			}
			s.logAuthAudit(r, "admin.login_pending_two_factor", "anonymous", account.Username, "admin", "factor=totp", 0, true)
			writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"requires_2fa": true, "partial_token": partial}})
			return
		}
		token, err := s.adminService.CreateLoginAPIToken(r.Context(), account.ID)
		if err != nil {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "TOKEN_ISSUE_FAILED", "errors.token_generation_failed")
			return
		}
		auditAdminLogin(s, r, account)
		writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": token.Token, "type": "admin"}})
		return
	}
	if s.config.Server.UsersEnabled {
		user, err := s.userService.Login(r.Context(), &request)
		if err == nil {
			verified, verificationErr := s.userEmailVerified(r, user)
			if verificationErr != nil {
				apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "EMAIL_VERIFICATION_STATUS_FAILED", "errors.email_verification_unavailable")
				return
			}
			if !verified {
				apiresponse.ErrorWithStatusKey(w, r, http.StatusForbidden, "EMAIL_VERIFICATION_REQUIRED", "errors.email_verification_required")
				return
			}
			if s.userTOTPService != nil {
				if enabled, securityErr := s.userTOTPService.MFAEnabled(r.Context(), user.ID); securityErr != nil {
					apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "SECURITY_STATUS_FAILED", "errors.user_operation_failed")
					return
				} else if enabled {
					partial, challengeErr := s.newUserLoginChallenge(r.Context(), user)
					if challengeErr != nil {
						apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "SESSION_FAILED", "errors.token_generation_failed")
						return
					}
					s.logAuthAudit(r, "user.login_pending_two_factor", "anonymous", user.Username, "user", "factor=totp", int64(user.ID), true)
					writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"requires_2fa": true, "type": "user", "partial_token": partial}})
					return
				}
			}
			token, err := s.userService.CreateLoginAPIToken(r.Context(), user.ID)
			if err != nil {
				apiresponse.ErrorWithStatusKey(w, r, http.StatusInternalServerError, "TOKEN_ISSUE_FAILED", "errors.token_generation_failed")
				return
			}
			auditUserLogin(s, r, user)
			writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": token.Token, "type": "user"}})
			return
		}
	}
	s.logAuthAudit(r, "admin.login_failed", "anonymous", request.Username, "admin", "reason=invalid_credentials", 0, false)
	if s.config.Server.UsersEnabled {
		s.logAuthAudit(r, "user.login_failed", "anonymous", "", "user", "reason=invalid_credentials", 0, false)
	}
	if !allowlisted && s.loginLimiter != nil && s.loginLimiter.failure(client) {
		s.logLoginRateLimit(r)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusTooManyRequests, "LOGIN_LOCKED", "errors.authentication_attempts_limited")
		return
	}
	apiresponse.ErrorWithStatusKey(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "errors.credentials_invalid")
}

func (s *Server) handleAPILogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	token, ok := bearerTokenHeader(r.Header.Get("Authorization"))
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="tachyonci"`)
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if _, err := s.adminService.AuthenticateAPIToken(r.Context(), token); err == nil {
		if err := s.adminService.RevokeAPITokenValue(r.Context(), token); err == nil {
			apiresponse.Success(w, map[string]bool{"logged_out": true})
			return
		}
	}
	user, _, err := s.userService.ResolveAPIToken(r.Context(), token)
	if err == nil && user != nil && s.userService.RevokeAPITokenValue(r.Context(), user.ID, token) == nil {
		apiresponse.Success(w, map[string]bool{"logged_out": true})
		return
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="tachyonci", error="invalid_token"`)
	apiresponse.ErrorForStatus(w, http.StatusUnauthorized, "invalid authentication token")
}
