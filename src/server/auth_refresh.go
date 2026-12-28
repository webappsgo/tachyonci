package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	users "github.com/webappsgo/tachyonci/src/user"
)

func (s *Server) handleSessionRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	adminCookie, adminErr := r.Cookie(admin.AdminCookieName)
	userCookie, userErr := r.Cookie(users.AuthCookieName)
	adminPresent := adminErr == nil
	userPresent := userErr == nil
	if adminPresent && userPresent {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "AMBIGUOUS_SESSION", "errors.authentication_required")
		return
	}
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.authorization_header_invalid")
		return
	}
	hasAdmin := adminPresent && adminCookie.Value != ""
	hasUser := userPresent && userCookie.Value != ""
	if !hasAdmin && !hasUser {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	var token string
	var expires time.Time
	var err error
	if hasAdmin {
		if _, err = s.adminMiddleware.SessionFromRequest(r); err == nil {
			token, expires, err = s.adminSessions.Rotate(r.Context(), adminCookie.Value, loginClientAddress(r), r.UserAgent())
		}
		if err == nil {
			s.setSessionCookie(w, r, admin.AdminCookieName, token, s.adminSessions.RemainingSessionCookieMaxAge(token), http.SameSiteStrictMode)
		}
	} else {
		token, expires, err = s.authManager.RotateSessionWithMetadata(r.Context(), userCookie.Value, loginClientAddress(r), r.UserAgent())
		if err == nil {
			s.setSessionCookie(w, r, users.AuthCookieName, token, s.authManager.RemainingSessionCookieMaxAge(token), http.SameSiteStrictMode)
		}
	}
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	apiresponse.Write(w, http.StatusOK, map[string]string{"expires_at": expires.UTC().Format(time.RFC3339)})
}
