package server

import (
	"net/http"
	"strconv"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	users "github.com/webappsgo/tachyonci/src/user"
)

const userTokenDeliveryCookie = "tachyonci_user_token_delivery"

func (s *Server) handleUserAPITokenRotation(w http.ResponseWriter, r *http.Request) {
	account := users.GetUserFromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("token_id"), 10, 64)
	if err != nil || id < 1 {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid token id")
		return
	}
	token, err := s.userService.RotateAPIToken(r.Context(), account.ID, id)
	if err != nil {
		if err == users.ErrInvalidAPIToken {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.token_not_found")
		} else {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.token_rotation_failed")
		}
		return
	}
	if s.auditService != nil {
		_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "token.rotated", "user_token", id, "", true, nil)
	}
	apiresponse.Success(w, map[string]any{"id": token.ID, "token": token.Token})
}

func (s *Server) handleUserTokenRotationForm(w http.ResponseWriter, r *http.Request) {
	account := users.GetUserFromContext(r.Context())
	if account == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("token_id"), 10, 64)
	if err != nil || id < 1 {
		http.Redirect(w, r, "/users/tokens?rotation=failed", http.StatusSeeOther)
		return
	}
	token, err := s.userService.RotateAPIToken(r.Context(), account.ID, id)
	if err != nil {
		http.Redirect(w, r, "/users/tokens?rotation=failed", http.StatusSeeOther)
		return
	}
	handle, err := s.userService.CreateTokenDelivery(account.ID, token.Token)
	if err != nil {
		http.Redirect(w, r, "/users/tokens?rotation=failed", http.StatusSeeOther)
		return
	}
	if s.auditService != nil {
		_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "token.rotated", "user_token", id, "", true, nil)
	}
	http.SetCookie(w, &http.Cookie{Name: userTokenDeliveryCookie, Value: handle, Path: "/users/tokens", MaxAge: 60, HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/users/tokens", http.StatusSeeOther)
}

func (s *Server) handleUserTokenDeleteForm(w http.ResponseWriter, r *http.Request) {
	account := users.GetUserFromContext(r.Context())
	if account == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("token_id"), 10, 64)
	if err != nil || id < 1 {
		http.Redirect(w, r, "/users/tokens?revoke=failed", http.StatusSeeOther)
		return
	}
	if err := s.userService.RevokeAPIToken(r.Context(), account.ID, id); err != nil {
		http.Redirect(w, r, "/users/tokens?revoke=failed", http.StatusSeeOther)
		return
	}
	if s.auditService != nil {
		_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "token.revoked", "user_token", id, "", true, nil)
	}
	s.notifyUserOptionalEvent(r, account.ID, "api_token_revoked", "user_notification_settings.event_api_token_revoked", "/users/tokens")
	http.Redirect(w, r, "/users/tokens?revoked=1", http.StatusSeeOther)
}
