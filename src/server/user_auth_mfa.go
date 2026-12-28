package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	users "github.com/webappsgo/tachyonci/src/user"
)

type userLoginChallenge struct {
	UserID    int       `json:"user_id"`
	Username  string    `json:"username"`
	Source    string    `json:"source,omitempty"`
	IDPSID    string    `json:"idp_sid,omitempty"`
	IDPSub    string    `json:"idp_sub,omitempty"`
	Nonce     string    `json:"nonce"`
	ExpiresAt time.Time `json:"expires_at"`
}

type userTOTPLoginPageData struct {
	PageData
	PartialToken string
	Error        string
}

const userPartialSessionCookieName = "partial_session"

func (s *Server) newUserLoginChallenge(ctx context.Context, user *users.User) (string, error) {
	return s.newUserLoginChallengeSource(ctx, user, "local")
}

func (s *Server) newUserLoginChallengeSource(ctx context.Context, user *users.User, source string, idp ...string) (string, error) {
	secret := s.currentInstallationSecret()
	if len(secret) != 32 {
		return "", fmt.Errorf("installation secret is unavailable")
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	claims := userLoginChallenge{UserID: user.ID, Username: user.Username, Source: source, Nonce: base64.RawURLEncoding.EncodeToString(nonce), ExpiresAt: time.Now().UTC().Add(s.partialSessionTTL())}
	if len(idp) > 0 {
		claims.IDPSID = idp[0]
	}
	if len(idp) > 1 {
		claims.IDPSub = idp[1]
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(encoded))
	token := encoded + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if err := s.storePartialSession(ctx, token, "user", user.ID, claims.ExpiresAt); err != nil {
		return "", err
	}
	return token, nil
}

func (s *Server) parseUserLoginChallenge(value string) (userLoginChallenge, bool) {
	payload, signature, ok := strings.Cut(value, ".")
	secret := s.currentInstallationSecret()
	if !ok || len(secret) != 32 {
		return userLoginChallenge{}, false
	}
	provided, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return userLoginChallenge{}, false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(payload))
	if !hmac.Equal(provided, mac.Sum(nil)) {
		return userLoginChallenge{}, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return userLoginChallenge{}, false
	}
	var claims userLoginChallenge
	if json.Unmarshal(decoded, &claims) != nil || claims.UserID < 1 || claims.Username == "" || claims.Nonce == "" || !claims.ExpiresAt.After(time.Now()) {
		return userLoginChallenge{}, false
	}
	return claims, true
}

func (s *Server) renderUserTOTPLogin(w http.ResponseWriter, r *http.Request, token, message string, status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if token == "" {
		expireCookie(w, r, userPartialSessionCookieName, s)
	} else {
		http.SetCookie(w, &http.Cookie{Name: userPartialSessionCookieName, Value: token, Path: "/server/auth/", MaxAge: int(s.partialSessionTTL().Seconds()), HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode})
	}
	csrf := s.GetCSRFToken(r)
	s.SetCSRFCookie(w, csrf, r)
	data := userTOTPLoginPageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "user_totp_login.title"), CSRFToken: csrf}, PartialToken: token, Error: message}
	s.populatePageData(&data.PageData, r)
	data.CSRFToken = csrf
	w.WriteHeader(status)
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "auth/user_totp_login.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_totp_login.error_render"), err)
	}
}

func (s *Server) finishUserTOTPLogin(w http.ResponseWriter, r *http.Request, request adminTOTPRequest, recoveryOnly, form bool) {
	if form && request.PartialToken == "" {
		if cookie, err := r.Cookie(userPartialSessionCookieName); err == nil {
			request.PartialToken = cookie.Value
		}
	}
	claims, ok := s.parseUserLoginChallenge(request.PartialToken)
	if !ok {
		s.writeUserTOTPLoginFailure(w, r, request.PartialToken, form, http.StatusUnauthorized)
		return
	}
	active, err := s.partialSessionActive(r.Context(), request.PartialToken, "user", claims.UserID, time.Now())
	if err != nil || !active {
		s.writeUserTOTPLoginFailure(w, r, "", form, http.StatusUnauthorized)
		return
	}
	user, err := s.userService.GetByID(r.Context(), claims.UserID)
	if err != nil || user.IsAdmin || user.Username != claims.Username {
		s.writeUserTOTPLoginFailure(w, r, "", form, http.StatusUnauthorized)
		return
	}
	if !s.isAllowlistedRequest(r) && s.loginLimiter != nil && s.loginLimiter.attemptForLogin(loginClientAddress(r), user.Username) {
		s.logLoginRateLimit(r)
		s.writeUserTOTPLoginFailure(w, r, request.PartialToken, form, http.StatusTooManyRequests)
		return
	}
	valid := s.userTOTPService.VerifyTOTP(r.Context(), user.ID, request.Code)
	if recoveryOnly {
		valid = s.userTOTPService.ConsumeRecoveryCode(r.Context(), user.ID, request.Code)
	}
	if !valid {
		if !s.isAllowlistedRequest(r) && s.loginLimiter != nil && s.loginLimiter.failure(loginClientAddress(r)) {
			s.logLoginRateLimit(r)
		}
		if err := s.userService.RecordLoginActivity(r.Context(), user.ID, "failure"); err != nil {
			log.Printf("record failed user two-factor login: %v", err)
		}
		s.logAuthAudit(r, "user.login_failed", "anonymous", "", "user", "reason=invalid_two_factor", 0, false)
		s.writeUserTOTPLoginFailure(w, r, request.PartialToken, form, http.StatusUnauthorized)
		return
	}
	consumed, err := s.consumePartialSession(r.Context(), request.PartialToken, "user", claims.UserID, time.Now())
	if err != nil || !consumed {
		s.writeUserTOTPLoginFailure(w, r, "", form, http.StatusUnauthorized)
		return
	}
	if recoveryOnly {
		if status, statusErr := s.userTOTPService.GetSecurityStatus(r.Context(), user.ID); statusErr == nil {
			s.notifyRecoveryKeyUsed(r.Context(), r, user.ID, false, status.RecoveryKeysRemaining)
		} else {
			log.Printf("user recovery-key status unavailable after use for account %d: %v", user.ID, statusErr)
		}
	}
	if form {
		source := claims.Source
		if source == "" {
			source = "local"
		}
		token, err := s.authManager.GenerateLoginTokenWithMetadata(r.Context(), user, loginClientAddress(r), r.UserAgent(), source)
		if err != nil {
			log.Printf("complete user login session for account %d: %v", user.ID, err)
			localizedHTTPError(w, r, http.StatusInternalServerError, "errors.user_session_create_failed")
			return
		}
		if claims.IDPSID != "" || claims.IDPSub != "" {
			if err := s.authManager.SetOIDCSessionIdentity(token, claims.IDPSID, claims.IDPSub); err != nil {
				localizedHTTPError(w, r, http.StatusInternalServerError, "errors.user_session_create_failed")
				return
			}
		}
		auditUserLogin(s, r, user)
		expireCookie(w, r, admin.AdminCookieName, s)
		expireCookie(w, r, userPartialSessionCookieName, s)
		s.setSessionCookie(w, r, users.AuthCookieName, token, s.sessionCookieMaxAge(false), http.SameSiteStrictMode)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	token, err := s.userService.CreateLoginAPIToken(r.Context(), user.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.token_generation_failed")
		return
	}
	auditUserLogin(s, r, user)
	response := map[string]any{"authenticated": true, "type": "user", "token": token.Token}
	if recoveryOnly {
		if status, statusErr := s.userTOTPService.GetSecurityStatus(r.Context(), user.ID); statusErr == nil {
			response["remaining_keys"] = status.RecoveryKeysRemaining
		}
	}
	writePreferenceJSON(w, http.StatusOK, response)
}

func (s *Server) writeUserTOTPLoginFailure(w http.ResponseWriter, r *http.Request, token string, form bool, status int) {
	if form {
		s.renderUserTOTPLogin(w, r, token, i18n.T(requestPageLanguage(r), "user_totp_login.error_invalid"), status)
		return
	}
	apiresponse.ErrorWithStatusKey(w, r, status, "INVALID_TWO_FACTOR", "user_totp_login.error_invalid")
}
