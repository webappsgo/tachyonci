package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

// csrfCookieName is the cookie holding the double-submit CSRF token
const csrfCookieName = "csrf_token"

// csrfExemptAPISuffixes are the API paths exempt from CSRF regardless of the
// configured api_version prefix
var csrfExemptAPISuffixes = []string{
	"/auth/login",
	"/auth/register",
	"/nodes/register",
}

// CSRFManager signs double-submit CSRF nonces with the shared application key.
type CSRFManager struct {
	db            *database.Database
	secret        []byte
	previous      []byte
	previousUntil time.Time
	mu            sync.RWMutex
}

// NewCSRFManager creates a manager with a process-local key for isolated use.
// The server replaces it with the persisted application key during startup.
func NewCSRFManager() *CSRFManager {
	manager := &CSRFManager{}
	manager.secret = make([]byte, 32)
	if _, err := rand.Read(manager.secret); err != nil {
		manager.secret = nil
	}
	return manager
}

// SetDatabase configures the shared application-secret store and loads its key ring.
func (cm *CSRFManager) SetDatabase(db *database.Database) error {
	if cm == nil || db == nil {
		return errors.New("CSRF application-secret store is unavailable")
	}
	cm.mu.Lock()
	cm.db = db
	cm.mu.Unlock()
	return cm.RefreshSecretRing()
}

// RefreshSecretRing loads the current and still-valid previous HMAC keys.
func (cm *CSRFManager) RefreshSecretRing() error {
	cm.mu.RLock()
	db := cm.db
	cm.mu.RUnlock()
	if db == nil {
		cm.mu.RLock()
		defer cm.mu.RUnlock()
		if len(cm.secret) != 32 {
			return errors.New("CSRF signing key is unavailable")
		}
		return nil
	}
	values, err := db.GetAppSecretValues(context.Background(), "csrf_token_secret", "csrf_token_secret_previous", "csrf_token_secret_previous_until")
	if err != nil {
		return fmt.Errorf("read CSRF signing key ring: %w", err)
	}
	current, err := base64.StdEncoding.DecodeString(values["csrf_token_secret"])
	if err != nil || len(current) != 32 {
		return errors.New("current CSRF signing key is invalid")
	}
	var previous []byte
	var previousUntil time.Time
	if encoded := values["csrf_token_secret_previous"]; encoded != "" {
		previous, err = base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(previous) != 32 {
			return errors.New("previous CSRF signing key is invalid")
		}
		previousUntil, err = time.Parse(time.RFC3339Nano, values["csrf_token_secret_previous_until"])
		if err != nil {
			return errors.New("previous CSRF signing key expiry is invalid")
		}
		if !time.Now().UTC().Before(previousUntil) {
			previous = nil
			previousUntil = time.Time{}
		}
	}
	cm.mu.Lock()
	cm.secret = append(cm.secret[:0], current...)
	cm.previous = append(cm.previous[:0], previous...)
	cm.previousUntil = previousUntil
	cm.mu.Unlock()
	return nil
}

// GenerateToken creates a signed nonce; the session argument is retained for callers.
func (cm *CSRFManager) GenerateToken(_ string) (string, error) {
	if err := cm.RefreshSecretRing(); err != nil {
		return "", err
	}
	nonceBytes := make([]byte, 32)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", err
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	cm.mu.RLock()
	secret := append([]byte(nil), cm.secret...)
	cm.mu.RUnlock()
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("csrf-v1|" + nonce))
	return nonce + "." + hex.EncodeToString(mac.Sum(nil)), nil
}

// ValidateToken reports whether the token has a valid current or grace-period MAC.
func (cm *CSRFManager) ValidateToken(_ string, token string) bool {
	if token == "" || cm.RefreshSecretRing() != nil {
		return false
	}
	separator := strings.LastIndexByte(token, '.')
	if separator < 1 || separator == len(token)-1 {
		return false
	}
	nonce := token[:separator]
	decoded, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil || len(decoded) != 32 {
		return false
	}
	supplied, err := hex.DecodeString(token[separator+1:])
	if err != nil || len(supplied) != sha256.Size {
		return false
	}
	cm.mu.RLock()
	current := append([]byte(nil), cm.secret...)
	previous := append([]byte(nil), cm.previous...)
	previousUntil := cm.previousUntil
	cm.mu.RUnlock()
	if validCSRFMAC(current, nonce, supplied) {
		return true
	}
	return len(previous) == 32 && time.Now().UTC().Before(previousUntil) && validCSRFMAC(previous, nonce, supplied)
}

func validCSRFMAC(secret []byte, nonce string, supplied []byte) bool {
	if len(secret) != 32 {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("csrf-v1|" + nonce))
	return subtle.ConstantTimeCompare(supplied, mac.Sum(nil)) == 1
}

// sessionID returns the session identifier a CSRF token is bound to. Browsers
// that have no session cookie yet are bound to the empty (anonymous) session
func sessionID(r *http.Request) string {
	if r.URL.Path == "/server/auth/external/username" {
		if cookie, err := r.Cookie("external_pending"); err == nil && cookie.Value != "" {
			return "external:" + cookie.Value
		}
	}
	if cookie, err := r.Cookie(admin.AdminCookieName); err == nil && cookie.Value != "" {
		return "admin:" + cookie.Value
	}
	if cookie, err := r.Cookie(users.AuthCookieName); err == nil && cookie.Value != "" {
		return "user:" + cookie.Value
	}
	return ""
}

// csrfExempt reports whether the path is exempt from CSRF validation
func csrfExempt(path string) bool {
	if !strings.HasPrefix(path, "/api/") {
		return false
	}

	for _, suffix := range csrfExemptAPISuffixes {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}

	// Node agents authenticate with their own registration token
	return strings.Contains(path, "/nodes/") && strings.HasSuffix(path, "/heartbeat")
}

func csrfFrontendPath(path string) bool {
	return path == "/" || path == "/server" || strings.HasPrefix(path, "/server/") ||
		path == "/users" || strings.HasPrefix(path, "/users/") || path == "/projects" || strings.HasPrefix(path, "/projects/")
}

// CSRFMiddleware validates the CSRF token on every state-changing request that
// could carry browser-attached cookie credentials (AI.md PART 16)
func (s *Server) CSRFMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// CSRF is mounted logically on server-rendered pages only. APIs and
		// compatibility protocols use their own authentication contracts.
		if !csrfFrontendPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}

		// Read-only methods cannot change state (RFC 9110)
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}

		// Bearer credentials are never auto-attached by the browser, so there is
		// no cross-site forgery vector to defend against
		if _, ok := bearerTokenHeader(r.Header.Get("Authorization")); ok {
			next.ServeHTTP(w, r)
			return
		}
		// The one-time setup token is the sole credential on this pre-session form.
		if r.Method == http.MethodPost && setupIsForm(r) && s.config != nil && r.URL.Path == "/server/"+s.config.Server.AdminPath+"/setup" {
			next.ServeHTTP(w, r)
			return
		}

		// WebSocket upgrades authenticate at the connection level
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			next.ServeHTTP(w, r)
			return
		}

		if csrfExempt(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}

		// Double-submit: the submitted token must match the cookie the browser
		// sent, and the cookie must be a live token bound to this session
		cookie, err := r.Cookie(csrfCookieName)
		if err != nil || cookie.Value == "" {
			s.rejectCSRF(w, r)
			return
		}

		token := r.FormValue("csrf_token")
		if token == "" {
			token = r.Header.Get("X-CSRF-Token")
		}

		if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(token)) != 1 {
			s.rejectCSRF(w, r)
			return
		}

		if !s.csrfManager.ValidateToken(sessionID(r), token) {
			s.rejectCSRF(w, r)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func bearerTokenHeader(header string) (string, bool) {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

// rejectCSRF writes the canonical CSRF failure response
func (s *Server) rejectCSRF(w http.ResponseWriter, r *http.Request) {
	apiresponse.ErrorWithStatusKey(w, r, http.StatusForbidden, "CSRF_FAILED", "errors.csrf_invalid")
}

// GetCSRFToken retrieves or generates a CSRF token for the current session
func (s *Server) GetCSRFToken(r *http.Request) string {
	session := sessionID(r)

	// Try to get existing token from cookie
	cookie, err := r.Cookie(csrfCookieName)
	if err == nil && cookie.Value != "" {
		// Validate existing token
		if s.csrfManager.ValidateToken(session, cookie.Value) {
			return cookie.Value
		}
	}

	// Generate new token
	token, err := s.csrfManager.GenerateToken(session)
	if err != nil {
		return ""
	}

	return token
}

// SetCSRFCookie sets the CSRF token cookie
func (s *Server) SetCSRFCookie(w http.ResponseWriter, token string, requests ...*http.Request) {
	secure := s.config.Server.TLSEnabled
	if len(requests) > 0 {
		secure = s.requestCookieSecure(requests[0])
	}
	http.SetCookie(w, &http.Cookie{
		Name:  csrfCookieName,
		Value: token,
		Path:  "/",
		// 24 hours
		MaxAge: 86400,
		// The form must be able to read the token back for double-submit
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}

// CSRFPageCookieMiddleware issues the anonymous double-submit token required
// by no-JavaScript forms on server-rendered pages.
func (s *Server) CSRFPageCookieMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") {
			if cookie, err := r.Cookie(csrfCookieName); err != nil || !s.csrfManager.ValidateToken(sessionID(r), cookie.Value) {
				token, err := s.csrfManager.GenerateToken(sessionID(r))
				if err == nil {
					s.SetCSRFCookie(w, token, r)
					r = r.Clone(r.Context())
					cookies := r.Cookies()
					r.Header.Del("Cookie")
					for _, existing := range cookies {
						if existing.Name != csrfCookieName {
							r.AddCookie(existing)
						}
					}
					r.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}
