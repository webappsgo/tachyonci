package server

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
)

const inFlightRetention = 5 * time.Second
const inFlightCapacity = 50_000
const inFlightBodyLimit = 32 << 20

type inFlightKey struct {
	identity [sha256.Size]byte
	method   string
	path     string
	bodyHash [sha256.Size]byte
}

type inFlightResult struct {
	done    chan struct{}
	header  http.Header
	status  int
	body    []byte
	expires time.Time
	ready   bool
}

type inFlightStore struct {
	mu      sync.Mutex
	results map[inFlightKey]*inFlightResult
}

func newInFlightStore() *inFlightStore {
	return &inFlightStore{results: make(map[inFlightKey]*inFlightResult)}
}

func (s *Server) inFlightMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s == nil || s.inFlightStore == nil || r.Method != http.MethodPost || !isFormContentType(r.Header.Get("Content-Type")) {
			next.ServeHTTP(w, r)
			return
		}
		originalBody := r.Body
		defer func() { _ = originalBody.Close() }()
		body, err := io.ReadAll(http.MaxBytesReader(w, originalBody, inFlightBodyLimit))
		if err != nil {
			http.Error(w, i18n.T(requestPageLanguage(r), "errors.request_too_large"), http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
		identity := sessionID(r)
		if identity == "" {
			identity = ownerCookieIdentity(r)
		}
		if identity == "" {
			address := loginClientAddress(r)
			if address == "" {
				next.ServeHTTP(w, r)
				return
			}
			identity = "anonymous:" + address
		}
		key := inFlightKey{identity: sha256.Sum256([]byte(identity)), method: r.Method, path: r.URL.Path, bodyHash: sha256.Sum256(body)}
		s.serveInFlight(w, r, key, next)
	})
}

func ownerCookieIdentity(r *http.Request) string {
	for _, cookie := range r.Cookies() {
		if cookie.Value != "" && isOwnerTokenCookieName(cookie.Name) {
			return "owner:" + cookie.Name + ":" + cookie.Value
		}
	}
	return ""
}

func isOwnerTokenCookieName(name string) bool {
	if name == "owner_token" {
		return true
	}
	const prefix = "owner_token_"
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	suffix := strings.TrimPrefix(name, prefix)
	if len(suffix) != 8 {
		return false
	}
	for _, character := range suffix {
		if character < 'a' || character > 'z' {
			return false
		}
	}
	return true
}

func (s *Server) serveInFlight(w http.ResponseWriter, r *http.Request, key inFlightKey, next http.Handler) {
	store := s.inFlightStore
	for {
		store.mu.Lock()
		store.prune(time.Now())
		if existing, ok := store.results[key]; ok {
			if existing.ready {
				result := cloneInFlightResult(existing)
				store.mu.Unlock()
				writeInFlightResult(w, result)
				return
			}
			done := existing.done
			store.mu.Unlock()
			select {
			case <-done:
				continue
			case <-r.Context().Done():
				return
			}
		}
		if len(store.results) >= inFlightCapacity {
			store.mu.Unlock()
			http.Error(w, i18n.T(requestPageLanguage(r), "errors.temporarily_unavailable"), http.StatusServiceUnavailable)
			return
		}
		result := &inFlightResult{done: make(chan struct{})}
		store.results[key] = result
		store.mu.Unlock()

		captured := newInFlightResponseRecorder()
		var panicValue any
		func() {
			defer func() { panicValue = recover() }()
			next.ServeHTTP(captured, r)
		}()
		status := captured.status
		if status == 0 {
			status = http.StatusOK
		}
		if panicValue != nil {
			status = http.StatusInternalServerError
		}

		store.mu.Lock()
		result.header = captured.header.Clone()
		result.status = status
		result.body = append([]byte(nil), captured.body.Bytes()...)
		result.expires = time.Now().Add(inFlightRetention)
		result.ready = true
		close(result.done)
		store.mu.Unlock()
		time.AfterFunc(inFlightRetention, func() {
			store.mu.Lock()
			if store.results[key] == result && result.ready {
				delete(store.results, key)
			}
			store.mu.Unlock()
		})
		if panicValue != nil {
			panic(panicValue)
		}
		writeInFlightResult(w, result)
		return
	}
}

func (s *inFlightStore) prune(now time.Time) {
	for key, result := range s.results {
		if result.ready && !now.Before(result.expires) {
			delete(s.results, key)
		}
	}
}

func isFormContentType(value string) bool {
	value = strings.ToLower(strings.TrimSpace(strings.SplitN(value, ";", 2)[0]))
	return value == "application/x-www-form-urlencoded" || value == "multipart/form-data"
}

func cloneInFlightResult(result *inFlightResult) *inFlightResult {
	return &inFlightResult{header: result.header.Clone(), status: result.status, body: append([]byte(nil), result.body...)}
}

func writeInFlightResult(w http.ResponseWriter, result *inFlightResult) {
	requestID := w.Header().Get("X-Request-ID")
	for key, values := range result.header {
		w.Header()[key] = append([]string(nil), values...)
	}
	if requestID != "" {
		w.Header().Set("X-Request-ID", requestID)
	}
	w.WriteHeader(result.status)
	_, _ = w.Write(result.body)
}

type inFlightResponseRecorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newInFlightResponseRecorder() *inFlightResponseRecorder {
	return &inFlightResponseRecorder{header: make(http.Header)}
}

func (r *inFlightResponseRecorder) Header() http.Header { return r.header }

func (r *inFlightResponseRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *inFlightResponseRecorder) Write(body []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(body)
}
