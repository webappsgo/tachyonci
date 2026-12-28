package server

import (
	"context"
	"net/http"
	"net/netip"
)

type allowlistContextKey struct{}

// IsAllowlisted reports whether request middleware identified the client IP as trusted.
func IsAllowlisted(ctx context.Context) bool {
	allowed, _ := ctx.Value(allowlistContextKey{}).(bool)
	return allowed
}

func (s *Server) AllowlistMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.isAllowlistedRequest(r) {
			r = r.WithContext(context.WithValue(r.Context(), allowlistContextKey{}, true))
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAllowlistedRequest(r *http.Request) bool {
	if r != nil && IsAllowlisted(r.Context()) {
		return true
	}
	if s == nil || s.ipAllowlist == nil || r == nil {
		return false
	}
	address, err := netip.ParseAddr(loginClientAddress(r))
	return err == nil && s.ipAllowlist.Lookup().Contains(address)
}
