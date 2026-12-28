package server

import (
	"context"
	"encoding/base64"
	"net/http"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func loadPreviousCookieSigningKey(ctx context.Context, db *database.Database) ([]byte, time.Time, error) {
	encoded, found, err := db.GetAppSecretValue(ctx, "cookie_signing_key_previous")
	if err != nil || !found {
		return nil, time.Time{}, err
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, time.Time{}, nil
	}
	untilValue, found, err := db.GetAppSecretValue(ctx, "cookie_signing_key_previous_until")
	if err != nil || !found {
		return nil, time.Time{}, err
	}
	until, err := time.Parse(time.RFC3339Nano, untilValue)
	if err != nil {
		return nil, time.Time{}, nil
	}
	return key, until.UTC(), nil
}

func (s *Server) reissuePreviousSessionCookie(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.config == nil {
		return
	}
	if s.adminSessions != nil {
		if cookie, err := r.Cookie(admin.AdminCookieName); err == nil && cookie.Value != "" {
			if claims, validateErr := s.adminSessions.ValidateForRequest(cookie.Value, http.MethodHead); validateErr == nil && claims.CookieSignedWithPrevious {
				if value, resignErr := s.adminSessions.ResignCookie(cookie.Value); resignErr == nil {
					s.setSessionCookie(w, r, admin.AdminCookieName, value, s.sessionCookieMaxAge(true), http.SameSiteStrictMode)
				}
			}
		}
	}
	if s.authManager != nil {
		if cookie, err := r.Cookie(users.AuthCookieName); err == nil && cookie.Value != "" {
			if claims, validateErr := s.authManager.ValidateToken(cookie.Value); validateErr == nil && claims.CookieSignedWithPrevious {
				if value, resignErr := s.authManager.ResignCookie(cookie.Value); resignErr == nil {
					s.setSessionCookie(w, r, users.AuthCookieName, value, s.sessionCookieMaxAge(false), http.SameSiteStrictMode)
				}
			}
		}
	}
}

func (s *Server) sessionCookieMaxAge(adminSession bool) int {
	if s == nil || s.config == nil {
		return 0
	}
	if adminSession {
		maxAge := s.config.Server.Session.Admin.MaxAge
		if maxAge <= 0 {
			maxAge = time.Duration(admin.AdminSessionMaxAge) * time.Second
		}
		return int(maxAge.Seconds())
	}
	maxAge := s.config.Server.Session.User.MaxAge
	if maxAge <= 0 {
		maxAge = time.Duration(users.SessionMaxAge) * time.Second
	}
	return int(maxAge.Seconds())
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, name, value string, maxAge int, sameSite http.SameSite) {
	if maxAge <= 0 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: sameSite})
	if s.csrfManager != nil {
		if token, err := s.csrfManager.GenerateToken(""); err == nil {
			s.SetCSRFCookie(w, token, r)
		}
	}
}
