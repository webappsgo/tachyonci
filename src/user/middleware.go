package user

import (
	"context"
	"net/http"
	"strings"

	"github.com/webappsgo/tachyonci/src/apiresponse"
)

const AuthCookieName = "user_session"

type contextKey string

const (
	// UserContextKey is the key for user in context
	UserContextKey contextKey = "user"
	// ClaimsContextKey is the key for claims in context
	ClaimsContextKey contextKey = "claims"
	// APITokenScopeContextKey identifies the authorization scope of an API token.
	APITokenScopeContextKey contextKey = "api_token_scope"
)

// Middleware provides authentication middleware
type Middleware struct {
	authManager    *AuthManager
	service        *Service
	cookieReissuer func(http.ResponseWriter, *http.Request, string, int)
}

// NewMiddleware creates a new auth middleware
func NewMiddleware(authManager *AuthManager, service *Service) *Middleware {
	return &Middleware{
		authManager: authManager,
		service:     service,
	}
}

func (m *Middleware) SetCookieReissuer(reissuer func(http.ResponseWriter, *http.Request, string, int)) {
	m.cookieReissuer = reissuer
}

// ResolveBearer validates a bearer token and resolves its active account.
func (m *Middleware) ResolveBearer(ctx context.Context, token string) (*User, *Claims, error) {
	claims, err := m.authManager.ValidateToken(token)
	if err != nil {
		return nil, nil, err
	}
	user, err := m.service.GetByID(ctx, claims.UserID)
	if err != nil {
		return nil, nil, err
	}
	return user, claims, nil
}

func bearerToken(header string) (string, bool) {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

// Authenticate requires a Bearer credential on API routes.
func (m *Middleware) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if token, ok := bearerToken(authHeader); ok {
			user, claims, err := m.ResolveBearer(r.Context(), token)
			if err == nil {
				ctx := context.WithValue(r.Context(), UserContextKey, user)
				ctx = context.WithValue(ctx, ClaimsContextKey, claims)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			if user, err := m.service.GetByAPIToken(r.Context(), token); err == nil {
				ctx := context.WithValue(r.Context(), UserContextKey, user)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			if user, scope, err := m.service.ResolveAPIToken(r.Context(), token); err == nil {
				readOnly := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
				writeLimited := r.Method == http.MethodDelete || strings.Contains(r.URL.Path, "/server/")
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/users/tokens") {
					writeLimited = true
				}
				if scope == "agent" || (scope == "read" && readOnly) || (scope == "read-write" && writeLimited) {
					apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.forbidden")
					return
				}
				ctx := context.WithValue(r.Context(), UserContextKey, user)
				ctx = context.WithValue(ctx, APITokenScopeContextKey, scope)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}

		// No valid authentication found
		challenge := `Bearer realm="tachyonci"`
		if authHeader != "" {
			challenge = `Bearer realm="tachyonci", error="invalid_token"`
		}
		w.Header().Set("WWW-Authenticate", challenge)
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
	})
}

// RequireAuth is middleware that requires authentication
func (m *Middleware) RequireAuth(next http.Handler) http.Handler {
	return m.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permission := projectRoutePermission(r.URL.Path, r.Method)
		if permission != "" {
			account := GetUserFromContext(r.Context())
			if account == nil || !m.service.HasPermission(r.Context(), account.Role, permission) {
				apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.forbidden")
				return
			}
		}
		next.ServeHTTP(w, r)
	}))
}

func projectRoutePermission(path, method string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 3 && parts[0] == "api" {
		parts = parts[2:]
	}
	if len(parts) == 0 {
		return ""
	}
	switch parts[0] {
	case "projects", "builds", "infrastructure", "budgets", "security", "notifications", "credentials", "audit":
	default:
		return ""
	}
	switch method {
	case http.MethodGet, http.MethodHead:
		return "read"
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return "write"
	case http.MethodDelete:
		return "delete"
	default:
		return ""
	}
}

// ProjectRoutePermission returns the default PART 34 permission for a
// project-resource route, or an empty string for account and other routes.
func ProjectRoutePermission(path, method string) string {
	return projectRoutePermission(path, method)
}

// RequireAdmin is middleware that requires admin privileges
func (m *Middleware) RequireAdmin(next http.Handler) http.Handler {
	return m.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := GetUserFromContext(r.Context())
		if user == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
			return
		}

		if !user.IsAdmin {
			apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.forbidden")
			return
		}

		next.ServeHTTP(w, r)
	}))
}

// OptionalAuth is middleware that optionally authenticates if token is present
func (m *Middleware) OptionalAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Try to authenticate, but don't fail if not authenticated
		authHeader := r.Header.Get("Authorization")
		if authHeader != "" {
			token, ok := bearerToken(authHeader)
			if !ok {
				next.ServeHTTP(w, r)
				return
			}
			user, claims, err := m.ResolveBearer(r.Context(), token)
			if err == nil {
				ctx := context.WithValue(r.Context(), UserContextKey, user)
				ctx = context.WithValue(ctx, ClaimsContextKey, claims)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if cookie, err := r.Cookie(AuthCookieName); err == nil && cookie.Value != "" {
			claims, err := m.authManager.ValidateTokenForRequest(cookie.Value, r.Method)
			var user *User
			if err == nil {
				user, err = m.service.GetByID(r.Context(), claims.UserID)
			}
			if err == nil {
				if claims.CookieSignedWithPrevious && m.cookieReissuer != nil {
					if value, resignErr := m.authManager.ResignCookie(cookie.Value); resignErr == nil {
						m.cookieReissuer(w, r, value, m.authManager.SessionCookieMaxAge())
					}
				}
				ctx := context.WithValue(r.Context(), UserContextKey, user)
				ctx = context.WithValue(ctx, ClaimsContextKey, claims)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}

		// Continue without authentication
		next.ServeHTTP(w, r)
	})
}

// GetUserFromContext retrieves the authenticated user from context
func GetUserFromContext(ctx context.Context) *User {
	if user, ok := ctx.Value(UserContextKey).(*User); ok {
		return user
	}
	return nil
}

// GetClaimsFromContext retrieves the JWT claims from context
func GetClaimsFromContext(ctx context.Context) *Claims {
	if claims, ok := ctx.Value(ClaimsContextKey).(*Claims); ok {
		return claims
	}
	return nil
}

// IsAuthenticated checks if the request is authenticated
func IsAuthenticated(ctx context.Context) bool {
	return GetUserFromContext(ctx) != nil
}

// IsAdmin checks if the authenticated user is an admin
func IsAdmin(ctx context.Context) bool {
	user := GetUserFromContext(ctx)
	return user != nil && user.IsAdmin
}
