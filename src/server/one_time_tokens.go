package server

import (
	"container/heap"
	"sync"
	"time"
)

type tokenExpiry struct {
	nonce     string
	expiresAt time.Time
}

type tokenExpiryHeap []tokenExpiry

func (h tokenExpiryHeap) Len() int           { return len(h) }
func (h tokenExpiryHeap) Less(i, j int) bool { return h[i].expiresAt.Before(h[j].expiresAt) }
func (h tokenExpiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *tokenExpiryHeap) Push(value any)    { *h = append(*h, value.(tokenExpiry)) }
func (h *tokenExpiryHeap) Pop() any {
	old := *h
	last := old[len(old)-1]
	*h = old[:len(old)-1]
	return last
}

// oneTimeTokenStore records consumed nonces until their signed tokens expire.
type oneTimeTokenStore struct {
	mu      sync.Mutex
	used    map[string]time.Time
	expires tokenExpiryHeap
	maximum int
}

func newOneTimeTokenStore(maximum int) *oneTimeTokenStore {
	if maximum < 1 {
		maximum = 1
	}
	return &oneTimeTokenStore{used: make(map[string]time.Time), maximum: maximum}
}

// consume atomically marks nonce as used. It refuses new entries at capacity
// rather than evicting a still-valid nonce and making its token replayable.
func (s *oneTimeTokenStore) consume(nonce string, expiresAt, now time.Time) bool {
	if s == nil || nonce == "" || !expiresAt.After(now) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.expires) > 0 && !s.expires[0].expiresAt.After(now) {
		expired := heap.Pop(&s.expires).(tokenExpiry)
		delete(s.used, expired.nonce)
	}
	if _, exists := s.used[nonce]; exists || len(s.used) >= s.maximum {
		return false
	}
	s.used[nonce] = expiresAt
	heap.Push(&s.expires, tokenExpiry{nonce: nonce, expiresAt: expiresAt})
	return true
}
