package server

import (
	"net/http"
	"sort"
	"sync"
)

type routeMux interface {
	http.Handler
	Handler(*http.Request) (http.Handler, string)
	Handle(string, http.Handler)
	HandleFunc(string, func(http.ResponseWriter, *http.Request))
}

type registeredPatternSource interface {
	RegisteredPatterns() []string
}

// patternMux keeps ServeMux's routing behavior and records every registered
// pattern for contract drift checks.
type patternMux struct {
	mux      *http.ServeMux
	mu       sync.RWMutex
	patterns map[string]struct{}
}

func newRouteMux() *patternMux {
	return &patternMux{mux: http.NewServeMux(), patterns: make(map[string]struct{})}
}

func (m *patternMux) Handle(pattern string, handler http.Handler) {
	m.mux.Handle(pattern, handler)
	m.record(pattern)
}

func (m *patternMux) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	m.mux.HandleFunc(pattern, handler)
	m.record(pattern)
}

func (m *patternMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mux.ServeHTTP(w, r)
}

func (m *patternMux) Handler(r *http.Request) (http.Handler, string) {
	return m.mux.Handler(r)
}

func (m *patternMux) record(pattern string) {
	m.mu.Lock()
	m.patterns[pattern] = struct{}{}
	m.mu.Unlock()
}

func (m *patternMux) RegisteredPatterns() []string {
	m.mu.RLock()
	patterns := make([]string, 0, len(m.patterns))
	for pattern := range m.patterns {
		patterns = append(patterns, pattern)
	}
	m.mu.RUnlock()
	sort.Strings(patterns)
	return patterns
}

func registeredPatterns(mux routeMux) []string {
	if source, ok := mux.(registeredPatternSource); ok {
		return source.RegisteredPatterns()
	}
	return nil
}
