package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/webappsgo/tachyonci/src/common/i18n"
)

var requestIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)

func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := r.Header.Get("X-Request-ID")
		if requestID == "" {
			requestID = r.Header.Get("X-Correlation-ID")
		}
		if requestID == "" {
			requestID = r.Header.Get("X-Trace-ID")
		}
		if !requestIDPattern.MatchString(requestID) {
			if requestID != "" {
				log.Printf("Warning: invalid X-Request-ID format; generating a new request ID")
			}
			requestID = newRequestID()
		}
		r.Header.Set("X-Request-ID", requestID)
		w.Header().Set("X-Request-ID", requestID)
		ctx := context.WithValue(r.Context(), requestIDContextKey, requestID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func newRequestID() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	value := hex.EncodeToString(id[:])
	return value[:8] + "-" + value[8:12] + "-" + value[12:16] + "-" + value[16:20] + "-" + value[20:]
}

func URLNormalizeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		original := r.URL.Path
		if original == "" {
			original = "/"
		}
		canonical := collapseRepeatedSlashes(original)
		if canonical == "/" {
			r.URL.Path = canonical
			r.URL.RawPath = ""
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasSuffix(canonical, "/") && !strings.Contains(canonical[strings.LastIndex(canonical, "/"):], ".") {
			canonical = strings.TrimSuffix(canonical, "/")
			location := canonical
			if r.URL.RawQuery != "" {
				location += "?" + r.URL.RawQuery
			}
			status := http.StatusMovedPermanently
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				status = http.StatusPermanentRedirect
			}
			requestID := r.Header.Get("X-Request-ID")
			if requestID == "" {
				requestID = r.Header.Get("X-Correlation-ID")
			}
			if requestID == "" {
				requestID = r.Header.Get("X-Trace-ID")
			}
			if !requestIDPattern.MatchString(requestID) {
				requestID = newRequestID()
			}
			w.Header().Set("X-Request-ID", requestID)
			if strings.HasPrefix(r.URL.Path, "/api/") {
				w.Header().Set("X-Build", buildStamp())
				w.Header().Set("Cache-Control", "no-store")
			}
			http.Redirect(w, r, location, status)
			return
		}
		r.URL.Path = canonical
		r.URL.RawPath = ""
		next.ServeHTTP(w, r)
	})
}

func collapseRepeatedSlashes(value string) string {
	var result strings.Builder
	result.Grow(len(value))
	previousSlash := false
	for _, character := range value {
		if character == '/' {
			if previousSlash {
				continue
			}
			previousSlash = true
		} else {
			previousSlash = false
		}
		result.WriteRune(character)
	}
	if result.Len() == 0 || result.String()[0] != '/' {
		return "/" + result.String()
	}
	return result.String()
}

func PathSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		original := r.URL.Path
		rawPath := r.URL.RawPath
		if rawPath == "" {
			rawPath = original
		}
		if strings.Contains(original, "..") || strings.Contains(rawPath, "..") || strings.Contains(strings.ToLower(rawPath), "%2e") {
			http.Error(w, i18n.T(requestPageLanguage(r), "errors.bad_request"), http.StatusBadRequest)
			return
		}
		cleaned := path.Clean(original)
		if !strings.HasPrefix(cleaned, "/") {
			cleaned = "/" + cleaned
		}
		if original != "/" && strings.HasSuffix(original, "/") && !strings.HasSuffix(cleaned, "/") {
			cleaned += "/"
		}
		r.URL.Path = cleaned
		r.URL.RawPath = ""
		next.ServeHTTP(w, r)
	})
}
