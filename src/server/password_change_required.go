package server

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	users "github.com/webappsgo/tachyonci/src/user"
)

type forcedPasswordPageData struct {
	PageData
	Error string
}

func (s *Server) passwordChangeGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if forcedPasswordRouteAllowed(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		forced := false
		if cookie, err := r.Cookie(admin.AdminCookieName); err == nil && cookie.Value != "" {
			if claims, err := s.adminSessions.Validate(cookie.Value); err == nil {
				forced = claims.MustChangePassword
			}
		} else if cookie, err := r.Cookie(users.AuthCookieName); err == nil && cookie.Value != "" {
			if claims, err := s.authManager.ValidateToken(cookie.Value); err == nil {
				forced = claims.MustChangePassword
			}
		}
		if !forced {
			if token := bearerAuthorizationToken(r.Header.Get("Authorization")); token != "" {
				if claims, err := s.adminSessions.Validate(token); err == nil {
					forced = claims.MustChangePassword
					if account, lookupErr := s.adminService.GetByID(r.Context(), claims.AdminID); lookupErr == nil {
						forced = account.MustChangePassword
					}
				}
				if claims, err := s.authManager.ValidateToken(token); err == nil {
					forced = claims.MustChangePassword
				}
				if account, _, err := s.userMiddleware.ResolveBearer(r.Context(), token); err == nil {
					forced = account.MustChangePassword
				}
			}
		}
		if !forced {
			next.ServeHTTP(w, r)
			return
		}
		if forcedPasswordAPIRouteAllowed(r.URL.Path, s.config.Server.APIVersion) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			apiresponse.ErrorWithStatus(w, http.StatusForbidden, "PASSWORD_CHANGE_REQUIRED", "change your password before continuing")
			return
		}
		http.Redirect(w, r, "/server/auth/password/change-required", http.StatusSeeOther)
	})
}

func forcedPasswordRouteAllowed(path string) bool {
	return path == "/server/auth/password/change-required" || path == "/server/auth/logout" || path == "/server/auth/csrf" || strings.HasPrefix(path, "/static/") || path == "/favicon.ico"
}

func forcedPasswordAPIRouteAllowed(path, version string) bool {
	prefix := "/api/" + strings.Trim(version, "/") + "/server/auth/"
	return path == prefix+"password/change-required" || path == prefix+"logout" || path == prefix+"csrf"
}

func bearerAuthorizationToken(header string) string {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t\r\n") {
		return ""
	}
	return token
}

func (s *Server) handleCSRFRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	token := s.GetCSRFToken(r)
	s.SetCSRFCookie(w, token, r)
	w.Header().Set("Cache-Control", "no-store")
	apiresponse.Success(w, map[string]string{"csrf_token": token})
}

func (s *Server) handlePasswordChangeRequiredPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	adminAccount, userAccount, isAdmin := s.forcedPasswordPrincipal(r)
	if (isAdmin && (adminAccount == nil || !adminAccount.MustChangePassword)) || (!isAdmin && (userAccount == nil || !userAccount.MustChangePassword)) {
		destination := "/"
		if isAdmin {
			destination = "/server/" + s.config.Server.AdminPath
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	data := forcedPasswordPageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "forced_password.title"), User: nil}}
	if isAdmin {
		data.User = &UserContext{ID: int64(adminAccount.ID), Username: adminAccount.Username, Email: adminAccount.Email, IsAdmin: true}
	} else {
		data.User = &UserContext{ID: int64(userAccount.ID), Username: userAccount.Username, Email: userAccount.Email}
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if r.ParseForm() != nil || !s.validatePrivacyFormCSRF(w, r) {
			return
		}
		newPassword := r.FormValue("new_password")
		if isAdmin {
			oldCookie, cookieErr := r.Cookie(admin.AdminCookieName)
			if cookieErr != nil {
				s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "forced_password.error_previous_session"), cookieErr)
				return
			}
			claims, claimsErr := s.adminSessions.Validate(oldCookie.Value)
			if claimsErr != nil {
				s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "forced_password.error_previous_session"), claimsErr)
				return
			}
			token, err := s.rotateAdminPasswordSession(r.Context(), adminAccount, claims.ID, newPassword, loginClientAddress(r), r.UserAgent())
			if err != nil {
				if key := passwordInputErrorKey(err); key != "" {
					data.Error = i18n.T(requestPageLanguage(r), "user_security."+key)
				} else {
					s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "forced_password.error_change"), err)
					return
				}
				w.WriteHeader(http.StatusBadRequest)
			} else {
				s.setSessionCookie(w, r, admin.AdminCookieName, token, s.sessionCookieMaxAge(true), http.SameSiteStrictMode)
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath, http.StatusSeeOther)
				return
			}
		} else {
			oldCookie, cookieErr := r.Cookie(users.AuthCookieName)
			if cookieErr != nil {
				s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "forced_password.error_previous_session"), cookieErr)
				return
			}
			claims, claimsErr := s.authManager.ValidateToken(oldCookie.Value)
			if claimsErr != nil {
				s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "forced_password.error_previous_session"), claimsErr)
				return
			}
			token, err := s.rotateUserPasswordSession(r.Context(), userAccount, claims.ID, newPassword, loginClientAddress(r), r.UserAgent())
			if err != nil {
				if key := passwordInputErrorKey(err); key != "" {
					data.Error = i18n.T(requestPageLanguage(r), "user_security."+key)
				} else {
					s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "forced_password.error_change"), err)
					return
				}
				w.WriteHeader(http.StatusBadRequest)
			} else {
				s.setSessionCookie(w, r, users.AuthCookieName, token, s.sessionCookieMaxAge(false), http.SameSiteStrictMode)
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
		}
	}
	s.populatePageData(&data.PageData, r)
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	data.NoIndex = true
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "auth/password_change_required.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "forced_password.error_render"), err)
	}
}

func (s *Server) forcedPasswordPrincipal(r *http.Request) (*admin.Account, *users.User, bool) {
	if cookie, err := r.Cookie(admin.AdminCookieName); err == nil && cookie.Value != "" {
		account, err := s.adminMiddleware.SessionFromRequest(r)
		if err == nil {
			return account, nil, true
		}
	}
	if cookie, err := r.Cookie(users.AuthCookieName); err == nil && cookie.Value != "" {
		claims, err := s.authManager.ValidateToken(cookie.Value)
		if err == nil {
			account, err := s.userService.GetByID(r.Context(), claims.UserID)
			if err == nil {
				return nil, account, false
			}
		}
	}
	return nil, nil, false
}

func (s *Server) handlePasswordChangeRequiredAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	var request struct {
		NewPassword string `json:"new_password"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&request) != nil || request.NewPassword == "" {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "new_password is required")
		return
	}
	token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if claims, err := s.adminSessions.Validate(token); err == nil && claims.MustChangePassword {
		account, err := s.adminService.GetByID(r.Context(), claims.AdminID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.password_change_failed")
			return
		}
		if account.MustChangePassword {
			if err := s.adminService.SetPasswordForRestrictedSession(r.Context(), account.ID, request.NewPassword); err != nil {
				if message, ok := passwordInputErrorMessage(err); ok {
					apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, message)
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
			apiresponse.Success(w, map[string]bool{"changed": true})
			return
		}
	}
	if user, claims, err := s.userMiddleware.ResolveBearer(r.Context(), token); err == nil && claims.MustChangePassword {
		if user.MustChangePassword {
			if _, err := s.userService.Update(r.Context(), user.ID, &users.UpdateUserRequest{Password: request.NewPassword}); err != nil {
				if message, ok := passwordInputErrorMessage(err); ok {
					apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, message)
					return
				}
				apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.password_change_failed")
				return
			}
			apiresponse.Success(w, map[string]bool{"changed": true})
			return
		}
	}
	apiresponse.ErrorForStatus(w, http.StatusForbidden, "password change is not required for this session")
}
