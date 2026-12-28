package server

import (
	"net/http"

	"github.com/webappsgo/tachyonci/src/apiresponse"
)

// handleAuthCheck validates a machine supplied bearer token without returning
// any credential material.
func (s *Server) handleAuthCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	client := loginClientAddress(r)
	if !s.isAllowlistedRequest(r) && s.loginLimiter != nil && s.loginLimiter.blocked(client) {
		s.logLoginRateLimit(r)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "errors.authentication_attempts_limited")
		return
	}
	token, ok := bearerTokenHeader(r.Header.Get("Authorization"))
	if ok && s.adminService != nil {
		if account, err := s.adminService.AuthenticateAPIToken(r.Context(), token); err == nil && account != nil {
			apiresponse.Success(w, map[string]string{"kind": "operator"})
			return
		}
	}
	if ok && s.config != nil && s.config.Server.UsersEnabled && s.userMiddleware != nil && s.userService != nil {
		if user, _, err := s.userMiddleware.ResolveBearer(r.Context(), token); err == nil && user != nil {
			apiresponse.Success(w, map[string]string{"kind": "user"})
			return
		}
		if user, err := s.userService.GetByAPIToken(r.Context(), token); err == nil && user != nil {
			apiresponse.Success(w, map[string]string{"kind": "user"})
			return
		}
		if user, _, err := s.userService.ResolveAPIToken(r.Context(), token); err == nil && user != nil {
			apiresponse.Success(w, map[string]string{"kind": "user"})
			return
		}
	}
	if !failedBearerWasCounted(r) && !s.isAllowlistedRequest(r) && s.loginLimiter != nil && s.loginLimiter.failure(client) {
		s.logLoginRateLimit(r)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "errors.authentication_attempts_limited")
		return
	}
	challenge := `Bearer realm="tachyonci"`
	if ok {
		challenge = `Bearer realm="tachyonci", error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
}
