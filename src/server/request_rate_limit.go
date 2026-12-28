package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/cache"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

type failedBearerCountedContextKey struct{}

const (
	defaultRateWindow        = time.Minute
	requestRateMaxIDs        = 100_000
	sharedRateLimitRetention = 48 * time.Hour
	maxConfiguredRateWindow  = 24 * time.Hour
)

type requestRateWindow struct {
	count       int
	prevCount   int
	windowStart time.Time
	duration    time.Duration
}

type requestRateLimiter struct {
	mu      sync.Mutex
	clients map[string]requestRateWindow
	owned   map[string]struct{}
	key     []byte
	now     func() time.Time
}

func newRequestRateLimiter(key ...[]byte) *requestRateLimiter {
	var secret []byte
	if len(key) > 0 {
		secret = append([]byte(nil), key[0]...)
	}
	return &requestRateLimiter{clients: make(map[string]requestRateWindow), owned: make(map[string]struct{}), key: secret, now: time.Now}
}

func (l *requestRateLimiter) allow(identity, class string, limit int, duration time.Duration) (bool, time.Duration) {
	if limit < 1 || duration <= 0 {
		return false, defaultRateWindow
	}
	now := l.now()
	bucketKey := rateLimitHMAC(l.key, "request|"+identity+"|"+class)
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.clients[bucketKey]; !ok && len(l.clients) >= requestRateMaxIDs {
		for key, oldWindow := range l.clients {
			window := oldWindow.duration
			if window <= 0 {
				window = maxConfiguredRateWindow
			}
			if !now.Before(oldWindow.windowStart.Add(window * 2)) {
				delete(l.clients, key)
				delete(l.owned, key)
			}
		}
		if len(l.clients) >= requestRateMaxIDs {
			return false, defaultRateWindow
		}
	}
	window := advanceRateWindow(l.clients[bucketKey], now, duration)
	window.count++
	l.clients[bucketKey] = window
	l.owned[bucketKey] = struct{}{}
	if weightedRateCount(window, now) <= float64(limit) {
		return true, 0
	}
	return false, rateWindowRetryAfter(window, now, limit)
}

func (l *requestRateLimiter) storeExternalCounter(key string, counter cache.Counter, duration time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, exists := l.clients[key]; !exists && len(l.clients) >= requestRateMaxIDs {
		for oldKey, oldWindow := range l.clients {
			window := oldWindow.duration
			if window <= 0 {
				window = maxConfiguredRateWindow
			}
			if !l.now().Before(oldWindow.windowStart.Add(window * 2)) {
				delete(l.clients, oldKey)
				delete(l.owned, oldKey)
			}
		}
		if len(l.clients) >= requestRateMaxIDs {
			return
		}
	}
	l.clients[key] = requestRateWindow{
		count: counter.Count, prevCount: counter.Previous,
		windowStart: counter.WindowStart, duration: duration,
	}
	l.owned[key] = struct{}{}
}

func advanceRateWindow(window requestRateWindow, now time.Time, duration time.Duration) requestRateWindow {
	window.duration = duration
	if window.windowStart.IsZero() {
		window.windowStart = now.Truncate(time.Second)
		return window
	}
	if now.Before(window.windowStart) {
		return window
	}
	periods := int64(now.Sub(window.windowStart) / duration)
	if periods > 0 {
		if periods == 1 {
			window.prevCount = window.count
		} else {
			window.prevCount = 0
		}
		window.count = 0
		window.windowStart = window.windowStart.Add(time.Duration(periods) * duration)
	}
	return window
}

func weightedRateCount(window requestRateWindow, now time.Time) float64 {
	if window.duration <= 0 || window.windowStart.IsZero() || now.Before(window.windowStart) {
		return float64(window.count)
	}
	elapsed := float64(now.Sub(window.windowStart)) / float64(window.duration)
	if elapsed >= 1 {
		elapsed = 1
	}
	return float64(window.prevCount)*(1-elapsed) + float64(window.count)
}

func rateWindowRetryAfter(window requestRateWindow, now time.Time, limit int) time.Duration {
	if window.duration <= 0 || window.windowStart.IsZero() {
		return defaultRateWindow
	}
	remaining := window.windowStart.Add(window.duration).Sub(now)
	if remaining < 0 {
		remaining = 0
	}
	if window.count > limit {
		remaining += time.Duration(float64(window.duration) * (1 - float64(limit)/float64(window.count)))
	}
	if remaining <= 0 {
		return time.Second
	}
	return remaining
}

func rateCounterRetryAfter(window requestRateWindow, now time.Time, limit int, inclusive bool) time.Duration {
	if window.duration <= 0 || window.windowStart.IsZero() {
		return defaultRateWindow
	}
	remaining := window.windowStart.Add(window.duration).Sub(now)
	if remaining < 0 {
		remaining = 0
	}
	threshold := float64(limit)
	if inclusive {
		threshold -= 0.000001
	}
	if window.count >= limit && window.count > 0 {
		remaining += time.Duration(float64(window.duration) * (1 - threshold/float64(window.count)))
	}
	if remaining <= 0 {
		return time.Second
	}
	return remaining
}

func rateLimitHMAC(key []byte, value string) string {
	if len(key) == 0 {
		key = []byte("tachyonci-rate-limit-test-key")
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

func (l *requestRateLimiter) persistedCounters(now time.Time) []database.RateLimitCounter {
	l.mu.Lock()
	defer l.mu.Unlock()
	state := make([]database.RateLimitCounter, 0, len(l.owned))
	for key := range l.owned {
		window := l.clients[key]
		if window.duration <= 0 || window.windowStart.IsZero() || !now.Before(window.windowStart.Add(window.duration*2)) {
			delete(l.owned, key)
			continue
		}
		state = append(state, database.RateLimitCounter{Key: key, Count: window.count, PrevCount: window.prevCount, WindowStart: window.windowStart.Unix(), UpdatedAt: now.Unix()})
	}
	return state
}

func (l *requestRateLimiter) restoreCounters(state []database.RateLimitCounter, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, saved := range state {
		if len(saved.Key) != 64 || saved.Count < 0 || saved.PrevCount < 0 || saved.WindowStart > now.Unix() || now.Unix()-saved.WindowStart > int64(sharedRateLimitRetention.Seconds()) {
			continue
		}
		if len(l.clients) >= requestRateMaxIDs && l.clients[saved.Key].windowStart.IsZero() {
			break
		}
		l.clients[saved.Key] = requestRateWindow{count: saved.Count, prevCount: saved.PrevCount, windowStart: time.Unix(saved.WindowStart, 0)}
	}
}

func persistRateLimitCounters(ctx context.Context, db *database.Database, limiter *requestRateLimiter, loginLimiter *loginRateLimiter) error {
	if db == nil || (limiter == nil && loginLimiter == nil) {
		return nil
	}
	now := time.Now()
	state := make(map[string]database.RateLimitCounter)
	if limiter != nil {
		for _, counter := range limiter.persistedCounters(now) {
			state[counter.Key] = counter
		}
	}
	if loginLimiter != nil {
		for _, counter := range loginLimiter.persistedCounters(now) {
			state[counter.Key] = counter
		}
	}
	counters := make([]database.RateLimitCounter, 0, len(state))
	for _, counter := range state {
		counters = append(counters, counter)
	}
	if err := db.SaveRateLimitCounters(ctx, counters, now.Unix(), int64(sharedRateLimitRetention.Seconds())); err != nil {
		return fmt.Errorf("write rate-limit counters: %w", err)
	}
	return nil
}

func loadRateLimitCounters(ctx context.Context, db *database.Database, limiter *requestRateLimiter, loginLimiter *loginRateLimiter) error {
	if db == nil || (limiter == nil && loginLimiter == nil) {
		return nil
	}
	counters, err := db.LoadRateLimitCounters(ctx)
	if err != nil {
		return fmt.Errorf("read rate-limit counters: %w", err)
	}
	if limiter != nil {
		limiter.restoreCounters(counters, time.Now())
	}
	if loginLimiter != nil {
		loginLimiter.restoreCounters(counters, time.Now())
	}
	return nil
}

func (s *Server) RateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s == nil || s.requestLimiter == nil {
			next.ServeHTTP(w, r)
			return
		}
		if IsAllowlisted(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		clientIP := loginClientAddress(r)
		if s.loginLimiter != nil && s.loginLimiter.blocked(clientIP) {
			retryAfter := s.loginLimiter.retryAfter(clientIP)
			if retryAfter <= 0 {
				retryAfter = requestRateConfig(s.config).AuthFailures.Window
			}
			setRateLimitRetryAfter(w, retryAfter)
			apiresponse.ErrorWithStatusKey(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "errors.rate_limit_exceeded")
			return
		}
		authorization := strings.TrimSpace(r.Header.Get("Authorization"))
		authorizationFields := strings.Fields(authorization)
		bearerAttempt := len(authorizationFields) > 0 && strings.EqualFold(authorizationFields[0], "Bearer")
		var sessionAccount *admin.Account
		_, hasBearer := bearerTokenHeader(r.Header.Get("Authorization"))
		if !hasBearer && s.adminMiddleware != nil {
			sessionAccount, _ = s.adminMiddleware.SessionFromRequest(r)
		}
		var bearerAccount *admin.Account
		if hasBearer && s.adminMiddleware != nil {
			bearerAccount, _ = s.adminMiddleware.AccountFromRequest(r)
		}
		bearerUser := users.GetUserFromContext(r.Context())
		if hasBearer && bearerUser == nil && s.userService != nil {
			if token, ok := bearerTokenHeader(authorization); ok {
				if s.userMiddleware != nil {
					bearerUser, _, _ = s.userMiddleware.ResolveBearer(r.Context(), token)
				}
				if bearerUser == nil {
					bearerUser, _ = s.userService.GetByAPIToken(r.Context(), token)
				}
				if bearerUser == nil {
					bearerUser, _, _ = s.userService.ResolveAPIToken(r.Context(), token)
				}
			}
		}
		if bearerAttempt && bearerUser == nil && admin.FromContext(r.Context()) == nil && bearerAccount == nil && s.loginLimiter != nil {
			prefix := ""
			if token, ok := bearerTokenHeader(authorization); ok {
				if candidate := tokenRatePrefix(token); candidate != "" && s.db != nil {
					exists, err := s.db.HasTokenPrefix(r.Context(), candidate)
					if err != nil {
						setRateLimitRetryAfter(w, requestRateConfig(s.config).AuthFailures.Window)
						apiresponse.ErrorWithStatusKey(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "errors.rate_limit_exceeded")
						return
					}
					if exists {
						prefix = candidate
					}
				}
			}
			if s.loginLimiter.failureWithPrefix(clientIP, prefix) {
				s.logLoginRateLimit(r)
				retryAfter := s.loginLimiter.retryAfterFor(clientIP, prefix)
				if retryAfter <= 0 {
					retryAfter = requestRateConfig(s.config).AuthFailures.Window
				}
				setRateLimitRetryAfter(w, retryAfter)
				apiresponse.ErrorWithStatusKey(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "errors.rate_limit_exceeded")
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), failedBearerCountedContextKey{}, true))
		}
		identity := rateLimitIdentity(r, sessionAccount, bearerAccount)
		if bearerUser != nil && hasBearer {
			if token, ok := bearerTokenHeader(authorization); ok {
				identity = hashedRateIdentity("token:", token)
			}
		}
		limits := requestRateConfig(s.config)
		allowed, retryAfter := s.allowRateLimit(r.Context(), identity, "global", limits.GlobalBurst, time.Minute)
		if !allowed {
			setRateLimitRetryAfter(w, retryAfter)
			apiresponse.ErrorWithStatusKey(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "errors.rate_limit_exceeded")
			return
		}
		class, limit := requestRateClass(r)
		switch class {
		case "file_upload":
			identity = uploadRateLimitIdentity(r, sessionAccount, bearerAccount)
		case "strict":
			identity = strictRateLimitIdentity(identity, r, sessionAccount, bearerAccount)
			if bearerUser != nil && hasBearer {
				identity = "strict:user:" + strconv.Itoa(bearerUser.ID)
			}
		}
		policy := limits.Read
		switch class {
		case "write":
			policy = limits.Write
		case "health":
			policy = limits.Health
		case "strict":
			policy = limits.Strict
		case "file_upload":
			policy = limits.FileUpload
		}
		if policy.Requests > 0 {
			limit = policy.Requests
		}
		duration := policy.Window
		if duration <= 0 {
			duration = time.Minute
		}
		allowed, retryAfter = s.allowRateLimit(r.Context(), identity, class, limit, duration)
		if !allowed {
			setRateLimitRetryAfter(w, retryAfter)
			apiresponse.ErrorWithStatusKey(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "errors.rate_limit_exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func failedBearerWasCounted(r *http.Request) bool {
	counted, _ := r.Context().Value(failedBearerCountedContextKey{}).(bool)
	return counted
}

func tokenRatePrefix(token string) string {
	if len(token) != 36 || (!strings.HasPrefix(token, "adm_") && !strings.HasPrefix(token, "usr_")) {
		return ""
	}
	for _, char := range token[4:] {
		if (char < '0' || char > '9') && (char < 'A' || char > 'Z') && (char < 'a' || char > 'z') {
			return ""
		}
	}
	return token[:8]
}

func requestRateConfig(cfg *config.Config) config.RateLimitConfig {
	if cfg != nil && cfg.Server.RateLimit.GlobalBurst > 0 {
		return cfg.Server.RateLimit
	}
	return config.RateLimitConfig{
		Read:        config.RateLimitClassConfig{Requests: 120, Window: time.Minute},
		Write:       config.RateLimitClassConfig{Requests: 10, Window: time.Minute},
		Health:      config.RateLimitClassConfig{Requests: 120, Window: time.Minute},
		GlobalBurst: 240,
	}
}

func setRateLimitRetryAfter(w http.ResponseWriter, retryAfter time.Duration) {
	seconds := int(math.Ceil(retryAfter.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
}

func requestRateClass(r *http.Request) (string, int) {
	if r.URL.Path == "/healthz" || r.URL.Path == "/livez" || r.URL.Path == "/readyz" || strings.HasSuffix(r.URL.Path, "/healthz") {
		return "health", 120
	}
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch) {
		return "file_upload", 10
	}
	if (r.Method == http.MethodPost || r.Method == http.MethodDelete) &&
		(strings.Contains(r.URL.Path, "/tokens") || strings.HasSuffix(r.URL.Path, "/restore")) {
		return "strict", 10
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return "read", 120
	}
	return "write", 10
}

func rateLimitIdentity(r *http.Request, accounts ...*admin.Account) string {
	address := loginClientAddress(r)
	if authorization := strings.TrimSpace(r.Header.Get("Authorization")); authorization != "" {
		scheme, token, ok := strings.Cut(authorization, " ")
		if ok && strings.EqualFold(scheme, "Bearer") && token != "" {
			if users.GetUserFromContext(r.Context()) != nil || admin.FromContext(r.Context()) != nil || accountFromRateLimitArgs(accounts) != nil {
				return hashedRateIdentity("token:", token)
			}
		}
		return "ip:" + address
	}
	if user := users.GetUserFromContext(r.Context()); user != nil {
		return "account:user:" + strconv.Itoa(user.ID)
	}
	if account := admin.FromContext(r.Context()); account != nil {
		return "account:admin:" + strconv.Itoa(account.ID)
	}
	if account := accountFromRateLimitArgs(accounts); account != nil {
		return "account:admin:" + strconv.Itoa(account.ID)
	}
	return "ip:" + address
}

func uploadRateLimitIdentity(r *http.Request, accounts ...*admin.Account) string {
	address := loginClientAddress(r)
	if user := users.GetUserFromContext(r.Context()); user != nil {
		return "upload:user:" + strconv.Itoa(user.ID) + ":ip:" + address
	}
	if account := admin.FromContext(r.Context()); account != nil {
		return "upload:admin:" + strconv.Itoa(account.ID) + ":ip:" + address
	}
	if account := accountFromRateLimitArgs(accounts); account != nil {
		return "upload:admin:" + strconv.Itoa(account.ID) + ":ip:" + address
	}
	return "upload:ip:" + address
}

func strictRateLimitIdentity(identity string, r *http.Request, accounts ...*admin.Account) string {
	if strings.HasPrefix(identity, "ip:") {
		return identity
	}
	if account := admin.FromContext(r.Context()); account != nil {
		return "strict:admin:" + strconv.Itoa(account.ID)
	}
	if account := accountFromRateLimitArgs(accounts); account != nil {
		return "strict:admin:" + strconv.Itoa(account.ID)
	}
	if user := users.GetUserFromContext(r.Context()); user != nil {
		return "strict:user:" + strconv.Itoa(user.ID)
	}
	return identity
}

func accountFromRateLimitArgs(accounts []*admin.Account) *admin.Account {
	for _, account := range accounts {
		if account != nil {
			return account
		}
	}
	return nil
}

func hashedRateIdentity(prefix, value string) string {
	digest := sha256.Sum256([]byte(value))
	return prefix + hex.EncodeToString(digest[:])
}
