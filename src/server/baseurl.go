package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/webappsgo/tachyonci/src/config"
)

type baseURLContextKey struct{}

type baseURLResponseWriter struct {
	http.ResponseWriter
	prefix string
}

func (w baseURLResponseWriter) WriteHeader(status int) {
	if status >= 300 && status < 400 {
		location := w.Header().Get("Location")
		if strings.HasPrefix(location, "/") {
			w.Header().Set("Location", prefixedPath(w.prefix, location))
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (s *Server) BaseURLMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := s.resolvedURLSettings().BaseURL
		forwardedPrefix := false
		if isTrustedPeer(r) {
			for _, header := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
				value := strings.TrimSpace(r.Header.Get(header))
				if value == "" {
					continue
				}
				if safe, err := config.SafeBaseURL(value); err == nil {
					prefix = safe
					forwardedPrefix = true
					break
				}
			}
		}
		if prefix == "" {
			prefix = "/"
		}
		ctx := context.WithValue(r.Context(), baseURLContextKey{}, prefix)
		r = r.Clone(ctx)
		if r.URL != nil {
			requestURL := *r.URL
			r.URL = &requestURL
		}
		if prefix != "/" {
			path := r.URL.Path
			if path == prefix {
				r.URL.Path = "/"
			} else if strings.HasPrefix(path, prefix+"/") {
				r.URL.Path = strings.TrimPrefix(path, prefix)
				if r.URL.RawPath != "" && strings.HasPrefix(r.URL.RawPath, prefix+"/") {
					r.URL.RawPath = strings.TrimPrefix(r.URL.RawPath, prefix)
				}
			} else if !forwardedPrefix {
				http.NotFound(w, r)
				return
			}
		}
		next.ServeHTTP(baseURLResponseWriter{ResponseWriter: w, prefix: prefix}, r)
	})
}

func baseURLFromRequest(r *http.Request, fallback string) string {
	if r != nil {
		if prefix, ok := r.Context().Value(baseURLContextKey{}).(string); ok {
			return prefix
		}
	}
	if prefix, err := config.SafeBaseURL(fallback); err == nil {
		return prefix
	}
	return "/"
}

func configuredBaseURL(server *Server) string {
	if server == nil || server.config == nil {
		return "/"
	}
	return server.resolvedURLSettings().BaseURL
}

func prefixedPath(prefix, requestPath string) string {
	if requestPath == "" || !strings.HasPrefix(requestPath, "/") || strings.HasPrefix(requestPath, "//") {
		return requestPath
	}
	if prefix == "" || prefix == "/" || requestPath == prefix || strings.HasPrefix(requestPath, prefix+"/") {
		return requestPath
	}
	return prefix + requestPath
}

func templatePath(prefix string, parts ...any) string {
	var path strings.Builder
	for _, part := range parts {
		fmt.Fprint(&path, part)
	}
	return prefixedPath(prefix, path.String())
}
