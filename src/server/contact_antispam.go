package server

import (
	"container/list"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

type contactRateDecision struct {
	Reason     string
	RetryAfter int
}

type contactDuplicateEntry struct {
	key       string
	expiresAt time.Time
}

type contactSpamStore struct {
	mu         sync.Mutex
	byIP       map[string][]time.Time
	byEmail    map[string][]time.Time
	global     []time.Time
	strikes    map[string][]time.Time
	banned     map[string]time.Time
	duplicates map[string]*list.Element
	lru        *list.List
}

func newContactSpamStore() *contactSpamStore {
	return &contactSpamStore{
		byIP: make(map[string][]time.Time), byEmail: make(map[string][]time.Time),
		strikes: make(map[string][]time.Time), banned: make(map[string]time.Time),
		duplicates: make(map[string]*list.Element), lru: list.New(),
	}
}

func (s *contactSpamStore) check(ip, email string, cfg config.ContactAntispamConfig, count, exemptIP bool, now time.Time) contactRateDecision {
	if s == nil {
		return contactRateDecision{}
	}
	window := cfg.Window
	if window <= 0 {
		window = time.Hour
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneState(now, window)
	if until := s.banned[ip]; until.After(now) && !exemptIP {
		return contactRateDecision{Reason: "banned", RetryAfter: secondsUntil(until, now)}
	}
	if !exemptIP {
		ipEvents := pruneContactEvents(s.byIP[ip], now.Add(-window))
		if len(ipEvents) > 0 {
			s.byIP[ip] = ipEvents
		}
		if cfg.PerIP > 0 && len(ipEvents) >= cfg.PerIP {
			return contactRateDecision{Reason: "rate_ip", RetryAfter: secondsUntil(ipEvents[0].Add(window), now)}
		}
	}
	email = strings.ToLower(strings.TrimSpace(email))
	emailEvents := pruneContactEvents(s.byEmail[email], now.Add(-window))
	if len(emailEvents) > 0 {
		s.byEmail[email] = emailEvents
	}
	if cfg.PerEmail > 0 && len(emailEvents) >= cfg.PerEmail {
		return contactRateDecision{Reason: "rate_email", RetryAfter: secondsUntil(emailEvents[0].Add(window), now)}
	}
	s.global = pruneContactEvents(s.global, now.Add(-window))
	if cfg.Global > 0 && len(s.global) >= cfg.Global {
		return contactRateDecision{Reason: "rate_global", RetryAfter: secondsUntil(s.global[0].Add(window), now)}
	}
	if count {
		if !exemptIP {
			s.byIP[ip] = append(s.byIP[ip], now)
		}
		s.byEmail[email] = append(s.byEmail[email], now)
		s.global = append(s.global, now)
		trimContactEventMap(s.byIP, 50_000)
		trimContactEventMap(s.byEmail, 50_000)
	}
	return contactRateDecision{}
}

func (s *contactSpamStore) strike(ip string, cfg config.ContactAntispamConfig, exemptIP bool, now time.Time) (bool, int) {
	if s == nil || exemptIP || cfg.Strikes <= 0 || ip == "" {
		return false, 0
	}
	window := cfg.Window
	if window <= 0 {
		window = time.Hour
	}
	banDuration := time.Duration(cfg.BanHours) * time.Hour
	if banDuration <= 0 {
		banDuration = 24 * time.Hour
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneState(now, window)
	if until := s.banned[ip]; until.After(now) {
		return true, secondsUntil(until, now)
	}
	events := pruneContactEvents(s.strikes[ip], now.Add(-window))
	events = append(events, now)
	if len(events) >= cfg.Strikes {
		until := now.Add(banDuration)
		s.banned[ip] = until
		delete(s.strikes, ip)
		return true, secondsUntil(until, now)
	}
	s.strikes[ip] = events
	trimContactEventMap(s.strikes, 50_000)
	return false, 0
}

func (s *contactSpamStore) pruneState(now time.Time, window time.Duration) {
	earliest := now.Add(-window)
	for key, events := range s.byIP {
		if events = pruneContactEvents(events, earliest); len(events) == 0 {
			delete(s.byIP, key)
		} else {
			s.byIP[key] = events
		}
	}
	for key, events := range s.byEmail {
		if events = pruneContactEvents(events, earliest); len(events) == 0 {
			delete(s.byEmail, key)
		} else {
			s.byEmail[key] = events
		}
	}
	for key, events := range s.strikes {
		if events = pruneContactEvents(events, earliest); len(events) == 0 {
			delete(s.strikes, key)
		} else {
			s.strikes[key] = events
		}
	}
	for key, expiry := range s.banned {
		if !expiry.After(now) {
			delete(s.banned, key)
		}
	}
}

func trimContactEventMap(values map[string][]time.Time, maximum int) {
	for len(values) > maximum {
		for key := range values {
			delete(values, key)
			break
		}
	}
}

func (s *contactSpamStore) duplicate(email, subject, message string, lifetime time.Duration, now time.Time) bool {
	if s == nil || lifetime <= 0 {
		return false
	}
	values := []string{email, subject, message}
	for index := range values {
		values[index] = strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(values[index])), " "))
	}
	digest := sha256.Sum256([]byte(strings.Join(values, "\x00")))
	key := fmt.Sprintf("%x", digest[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	for element := s.lru.Back(); element != nil; {
		previous := element.Prev()
		entry := element.Value.(contactDuplicateEntry)
		if !entry.expiresAt.After(now) {
			delete(s.duplicates, entry.key)
			s.lru.Remove(element)
		}
		element = previous
	}
	if element := s.duplicates[key]; element != nil {
		entry := element.Value.(contactDuplicateEntry)
		if entry.expiresAt.After(now) {
			s.lru.MoveToFront(element)
			return true
		}
		delete(s.duplicates, key)
		s.lru.Remove(element)
	}
	entry := contactDuplicateEntry{key: key, expiresAt: now.Add(lifetime)}
	s.duplicates[key] = s.lru.PushFront(entry)
	for s.lru.Len() > 10_000 {
		oldest := s.lru.Back()
		delete(s.duplicates, oldest.Value.(contactDuplicateEntry).key)
		s.lru.Remove(oldest)
	}
	return false
}

func pruneContactEvents(events []time.Time, earliest time.Time) []time.Time {
	first := 0
	for first < len(events) && events[first].Before(earliest) {
		first++
	}
	if first == len(events) {
		return nil
	}
	return append([]time.Time(nil), events[first:]...)
}

func secondsUntil(until, now time.Time) int {
	seconds := int(until.Sub(now).Seconds())
	if seconds < 1 {
		return 1
	}
	return seconds
}
