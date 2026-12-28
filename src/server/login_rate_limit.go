package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

const (
	loginAttemptLimit  = 5
	loginAttemptWindow = 15 * time.Minute
	maxLoginRateKeys   = requestRateMaxIDs
)

type loginAttemptWindowState struct {
	blockCount    int
	lastOffenseAt time.Time
}

type loginRateLimiter struct {
	mu            sync.Mutex
	counters      map[string]requestRateWindow
	offenses      map[string]loginAttemptWindowState
	owned         map[string]struct{}
	key           []byte
	now           func() time.Time
	config        config.IPBlockConfig
	failureLimit  int
	failureWindow time.Duration
	prefixLimit   int
	globalLimit   int
	sharedAllow   func(string, time.Time, int, time.Duration) (bool, time.Duration, error)
	sharedRead    func(string, time.Time, time.Duration) (requestRateWindow, error)
	onBlock       func(client string, duration time.Duration, offenseCount int)
}

func newLoginRateLimiter(settings ...config.IPBlockConfig) *loginRateLimiter {
	policy := config.IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: time.Hour, MaxDuration: 7 * 24 * time.Hour}
	if len(settings) > 0 {
		policy = settings[0]
	}
	return newLoginRateLimiterWithPolicy(policy, config.AuthFailuresRateLimitConfig{Requests: loginAttemptLimit, Window: loginAttemptWindow})
}

func newLoginRateLimiterWithPolicy(policy config.IPBlockConfig, failures config.AuthFailuresRateLimitConfig, key ...[]byte) *loginRateLimiter {
	if policy.FirstDuration <= 0 {
		policy.FirstDuration = time.Hour
	}
	if policy.MaxDuration <= 0 {
		policy.MaxDuration = 7 * 24 * time.Hour
	}
	if policy.MaxDuration < policy.FirstDuration {
		policy.MaxDuration = policy.FirstDuration
	}
	if failures.Requests <= 0 {
		failures.Requests = loginAttemptLimit
	}
	if failures.Window <= 0 {
		failures.Window = loginAttemptWindow
	}
	if failures.PrefixRequests <= 0 {
		failures.PrefixRequests = 20
	}
	if failures.GlobalRequests <= 0 {
		failures.GlobalRequests = 1000
	}
	var secret []byte
	if len(key) > 0 {
		secret = append([]byte(nil), key[0]...)
	}
	return &loginRateLimiter{
		counters: make(map[string]requestRateWindow), offenses: make(map[string]loginAttemptWindowState),
		owned: make(map[string]struct{}), key: secret, now: time.Now, config: policy,
		failureLimit: failures.Requests, failureWindow: failures.Window,
		prefixLimit: failures.PrefixRequests, globalLimit: failures.GlobalRequests,
	}
}

func (l *loginRateLimiter) updatePolicy(policy config.IPBlockConfig, failures config.AuthFailuresRateLimitConfig, onBlock func(string, time.Duration, int)) {
	if failures.Requests <= 0 {
		failures.Requests = loginAttemptLimit
	}
	if failures.Window <= 0 {
		failures.Window = loginAttemptWindow
	}
	if failures.PrefixRequests <= 0 {
		failures.PrefixRequests = 20
	}
	if failures.GlobalRequests <= 0 {
		failures.GlobalRequests = 1000
	}
	l.mu.Lock()
	l.config = policy
	l.failureLimit = failures.Requests
	l.failureWindow = failures.Window
	l.prefixLimit = failures.PrefixRequests
	l.globalLimit = failures.GlobalRequests
	l.onBlock = onBlock
	l.mu.Unlock()
}

func (l *loginRateLimiter) blocked(client string) bool {
	l.mu.Lock()
	now := l.now()
	key := rateLimitHMAC(l.key, "auth-ip|"+client)
	counter, ok := l.counters[key]
	localBlocked := false
	if ok {
		counter = advanceRateWindow(counter, now, l.failureWindow)
		l.counters[key] = counter
		localBlocked = weightedRateCount(counter, now) >= float64(l.failureLimit)
	}
	sharedRead := l.sharedRead
	window, limit := l.failureWindow, l.failureLimit
	l.mu.Unlock()
	if localBlocked || sharedRead == nil {
		return localBlocked
	}
	shared, err := sharedRead(key, now, window)
	return err == nil && weightedRateCount(shared, now) >= float64(limit)
}

func (l *loginRateLimiter) retryAfter(client string) time.Duration {
	return l.retryAfterFor(client, "")
}

func (l *loginRateLimiter) retryAfterFor(client, existingPrefix string) time.Duration {
	l.mu.Lock()
	now := l.now()
	remaining := time.Duration(0)
	ipKey := rateLimitHMAC(l.key, "auth-ip|"+client)
	if counter, ok := l.counters[ipKey]; ok && weightedRateCount(counter, now) >= float64(l.failureLimit) {
		remaining = maxDuration(remaining, rateCounterRetryAfter(counter, now, l.failureLimit, true))
	}
	globalKey := rateLimitHMAC(l.key, "auth-global")
	if counter, ok := l.counters[globalKey]; ok && weightedRateCount(counter, now) > float64(l.globalLimit) {
		remaining = maxDuration(remaining, rateCounterRetryAfter(counter, now, l.globalLimit, false))
	}
	var prefixKey string
	if existingPrefix != "" {
		prefixKey = rateLimitHMAC(l.key, "auth-prefix|"+existingPrefix)
		if counter, ok := l.counters[prefixKey]; ok && weightedRateCount(counter, now) > float64(l.prefixLimit) {
			remaining = maxDuration(remaining, rateCounterRetryAfter(counter, now, l.prefixLimit, false))
		}
	}
	sharedRead := l.sharedRead
	failureWindow, failureLimit := l.failureWindow, l.failureLimit
	prefixLimit, globalLimit := l.prefixLimit, l.globalLimit
	l.mu.Unlock()
	if sharedRead != nil {
		for _, budget := range []struct {
			key       string
			limit     int
			inclusive bool
		}{
			{key: ipKey, limit: failureLimit, inclusive: true},
			{key: globalKey, limit: globalLimit},
			{key: prefixKey, limit: prefixLimit},
		} {
			if budget.key == "" {
				continue
			}
			counter, err := sharedRead(budget.key, now, failureWindow)
			if err != nil {
				continue
			}
			count := weightedRateCount(counter, now)
			blocked := count > float64(budget.limit)
			if budget.inclusive {
				blocked = count >= float64(budget.limit)
			}
			if blocked {
				remaining = maxDuration(remaining, rateCounterRetryAfter(counter, now, budget.limit, budget.inclusive))
			}
		}
	}
	return remaining
}

func maxDuration(left, right time.Duration) time.Duration {
	if right > left {
		return right
	}
	return left
}

func (l *loginRateLimiter) attemptForLogin(client, identifier string) bool {
	if l.blocked(client) {
		return true
	}
	l.mu.Lock()
	now := l.now()
	clientKey := rateLimitHMAC(l.key, "login-ip|"+client)
	clientCounter, clientOK := l.addFailureCounterLocked(clientKey, now, loginAttemptWindow)
	key := normalizedLoginIdentifier(identifier)
	identifierCounter := requestRateWindow{}
	identifierOK := true
	identifierKey := ""
	if key != "" {
		identifierKey = rateLimitHMAC(l.key, "login-identifier|"+key)
		identifierCounter, identifierOK = l.addFailureCounterLocked(identifierKey, now, loginAttemptWindow)
	}
	localBlocked := !clientOK || !identifierOK || weightedRateCount(clientCounter, now) > loginAttemptLimit || (key != "" && weightedRateCount(identifierCounter, now) > loginAttemptLimit)
	sharedAllow := l.sharedAllow
	l.mu.Unlock()
	if localBlocked || sharedAllow == nil {
		return localBlocked
	}
	allowed, _, err := sharedAllow(clientKey, now, loginAttemptLimit, loginAttemptWindow)
	if err != nil || !allowed {
		return err == nil
	}
	if identifierKey == "" {
		return false
	}
	allowed, _, err = sharedAllow(identifierKey, now, loginAttemptLimit, loginAttemptWindow)
	return err == nil && !allowed
}

func (l *loginRateLimiter) addFailureCounterLocked(key string, now time.Time, duration time.Duration) (requestRateWindow, bool) {
	counter, exists := l.counters[key]
	if !exists && len(l.counters) >= maxLoginRateKeys {
		for oldKey, oldCounter := range l.counters {
			window := oldCounter.duration
			if window <= 0 {
				window = maxConfiguredRateWindow
			}
			if !now.Before(oldCounter.windowStart.Add(window * 2)) {
				delete(l.counters, oldKey)
				delete(l.owned, oldKey)
			}
		}
		if len(l.counters) >= maxLoginRateKeys {
			return requestRateWindow{}, false
		}
	}
	counter = advanceRateWindow(counter, now, duration)
	counter.count++
	l.counters[key] = counter
	l.owned[key] = struct{}{}
	return counter, true
}

func (l *loginRateLimiter) persistedCounters(now time.Time) []database.RateLimitCounter {
	l.mu.Lock()
	defer l.mu.Unlock()
	state := make([]database.RateLimitCounter, 0, len(l.owned))
	for key := range l.owned {
		counter := l.counters[key]
		if counter.duration <= 0 || counter.windowStart.IsZero() || !now.Before(counter.windowStart.Add(counter.duration*2)) {
			delete(l.owned, key)
			continue
		}
		state = append(state, database.RateLimitCounter{Key: key, Count: counter.count, PrevCount: counter.prevCount, WindowStart: counter.windowStart.Unix(), UpdatedAt: now.Unix()})
	}
	return state
}

func (l *loginRateLimiter) restoreCounters(state []database.RateLimitCounter, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, counter := range state {
		if len(counter.Key) != 64 || counter.Count < 0 || counter.PrevCount < 0 || counter.WindowStart > now.Unix() || now.Unix()-counter.WindowStart > int64(sharedRateLimitRetention.Seconds()) {
			continue
		}
		if len(l.counters) >= maxLoginRateKeys && l.counters[counter.Key].windowStart.IsZero() {
			break
		}
		l.counters[counter.Key] = requestRateWindow{count: counter.Count, prevCount: counter.PrevCount, windowStart: time.Unix(counter.WindowStart, 0)}
	}
}

func normalizedLoginIdentifier(identifier string) string {
	normalized := strings.ToLower(strings.TrimSpace(identifier))
	if normalized == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(digest[:])
}

func (l *loginRateLimiter) failure(client string) bool {
	return l.failureWithPrefix(client, "")
}

func (l *loginRateLimiter) failureWithPrefix(client, existingPrefix string) bool {
	l.mu.Lock()
	now := l.now()
	ipKey := rateLimitHMAC(l.key, "auth-ip|"+client)
	globalKey := rateLimitHMAC(l.key, "auth-global")
	ipBefore := weightedRateCount(advanceRateWindow(l.counters[ipKey], now, l.failureWindow), now)
	globalBefore := weightedRateCount(advanceRateWindow(l.counters[globalKey], now, l.failureWindow), now)
	globalSpent := globalBefore > float64(l.globalLimit)
	var prefixKey string
	prefixSpent := false
	if existingPrefix != "" {
		prefixKey = rateLimitHMAC(l.key, "auth-prefix|"+existingPrefix)
		prefixBefore := weightedRateCount(advanceRateWindow(l.counters[prefixKey], now, l.failureWindow), now)
		prefixSpent = prefixBefore > float64(l.prefixLimit)
	}
	ipCounter, ipOK := l.addFailureCounterLocked(ipKey, now, l.failureWindow)
	globalCounter, globalOK := l.counters[globalKey], true
	if !globalSpent {
		globalCounter, globalOK = l.addFailureCounterLocked(globalKey, now, l.failureWindow)
	}
	prefixCounter, prefixOK := requestRateWindow{}, true
	if existingPrefix != "" && !prefixSpent {
		prefixCounter, prefixOK = l.addFailureCounterLocked(prefixKey, now, l.failureWindow)
	}
	globalBlocked := globalSpent || weightedRateCount(globalCounter, now) > float64(l.globalLimit)
	prefixBlocked := prefixSpent || (existingPrefix != "" && weightedRateCount(prefixCounter, now) > float64(l.prefixLimit))
	blocked := !ipOK || !globalOK || !prefixOK || weightedRateCount(ipCounter, now) >= float64(l.failureLimit) || globalBlocked || prefixBlocked
	var duration time.Duration
	newIPLockout := ipOK && ipBefore < float64(l.failureLimit) && weightedRateCount(ipCounter, now) >= float64(l.failureLimit)
	state := l.offenses[ipKey]
	if newIPLockout {
		if !state.lastOffenseAt.IsZero() && now.Sub(state.lastOffenseAt) > 7*24*time.Hour {
			state.blockCount = 0
		}
		duration = l.config.FirstDuration
		if duration <= 0 {
			duration = time.Hour
		}
		if l.config.Escalation {
			switch state.blockCount {
			case 1:
				duration = 4 * time.Hour
			case 2:
				duration = 24 * time.Hour
			case 3:
				duration = 7 * 24 * time.Hour
			}
		}
		if duration > l.config.MaxDuration {
			duration = l.config.MaxDuration
		}
		state.blockCount++
		state.lastOffenseAt = now
	}
	if newIPLockout {
		l.offenses[ipKey] = state
	}
	callback := l.onBlock
	offenseCount := state.blockCount
	sharedAllow := l.sharedAllow
	failureLimit, failureWindow := l.failureLimit, l.failureWindow
	globalLimit, prefixLimit := l.globalLimit, l.prefixLimit
	l.mu.Unlock()
	if newIPLockout && callback != nil {
		callback(client, duration, offenseCount)
	}
	if sharedAllow != nil {
		sharedBlocked := false
		allAvailable := true
		for _, budget := range []struct {
			key   string
			limit int
		}{
			{key: ipKey, limit: failureLimit - 1},
			{key: globalKey, limit: globalLimit},
			{key: prefixKey, limit: prefixLimit},
		} {
			if budget.key == "" {
				continue
			}
			allowed, _, err := sharedAllow(budget.key, now, budget.limit, failureWindow)
			if err != nil {
				allAvailable = false
				break
			}
			if !allowed {
				sharedBlocked = true
			}
		}
		if allAvailable {
			blocked = blocked || sharedBlocked
		}
	}
	return blocked
}

type trustedProxyContextKey struct{}

type trustedProxyRequestState struct {
	config       config.TrustedProxyConfig
	originalPeer string
	clientIP     string
}

type trustedProxyDNSResult struct {
	addresses []netip.Prefix
	expiresAt time.Time
}

var trustedProxyDNSCache = struct {
	sync.Mutex
	entries map[string]trustedProxyDNSResult
}{entries: make(map[string]trustedProxyDNSResult)}

var alwaysTrustedProxyPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
}

// TrustedProxyMiddleware attaches the original TCP peer and trusted-proxy policy to the request context.
func (s *Server) TrustedProxyMiddleware(next http.Handler) http.Handler {
	var trusted config.TrustedProxyConfig
	if s != nil && s.config != nil {
		trusted = s.config.Server.TrustedProxies
	}
	warmTrustedProxyDNSCache(trusted)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, overlay := overlayRequest(r)
		if !overlay {
			if hostname := s.overlayHostname(r); hostname != "" {
				kind := overlayRequestTor
				if strings.HasSuffix(strings.ToLower(hostname), ".i2p") {
					kind = overlayRequestI2P
				}
				info, overlay = overlayRequestInfo{kind: kind, hostname: hostname}, true
			}
		}
		if overlay {
			r = r.WithContext(context.WithValue(r.Context(), overlayRequestContextKey{}, info))
		}
		state := trustedProxyRequestState{config: trusted, originalPeer: r.RemoteAddr}
		if overlay {
			state.clientIP = overlayClientIdentity(info)
		}
		r = r.WithContext(contextWithTrustedProxyState(r, state))
		if state.clientIP == "" {
			state.clientIP = resolveLoginClientAddress(r, state)
			r = r.WithContext(contextWithTrustedProxyState(r, state))
		}
		if state.clientIP != "" {
			r.RemoteAddr = state.clientIP
		}
		next.ServeHTTP(w, r)
	})
}

func contextWithTrustedProxyState(r *http.Request, state trustedProxyRequestState) context.Context {
	return context.WithValue(r.Context(), trustedProxyContextKey{}, state)
}

func trustedProxyState(r *http.Request) trustedProxyRequestState {
	if r == nil {
		return trustedProxyRequestState{}
	}
	state, _ := r.Context().Value(trustedProxyContextKey{}).(trustedProxyRequestState)
	if state.originalPeer == "" {
		state.originalPeer = r.RemoteAddr
	}
	return state
}

func isTrustedPeer(r *http.Request) bool {
	if _, overlay := overlayRequest(r); overlay {
		return false
	}
	state := trustedProxyState(r)
	peer, ok := normalizeIPValue(state.originalPeer)
	return ok && isTrustedProxyAddress(peer, state.config)
}

func loginClientAddress(r *http.Request) string {
	if r == nil {
		return ""
	}
	if info, ok := overlayRequest(r); ok {
		return overlayClientIdentity(info)
	}
	state := trustedProxyState(r)
	if state.clientIP != "" {
		return state.clientIP
	}
	return resolveLoginClientAddress(r, state)
}

func resolveLoginClientAddress(r *http.Request, state trustedProxyRequestState) string {
	peer, ok := normalizeIPValue(state.originalPeer)
	if !ok {
		return ""
	}
	if !isTrustedProxyAddress(peer, state.config) {
		return peer.String()
	}
	for _, header := range clientIPHeaders(state.config.ClientIPHeader) {
		values := r.Header.Values(header)
		if len(values) == 0 {
			continue
		}
		if header == "CF-Connecting-IP" || header == "True-Client-IP" || header == "X-Real-IP" || header == "X-Client-IP" {
			if address, ok := normalizeIPValue(strings.TrimSpace(values[0])); ok && len(values) == 1 {
				return address.String()
			}
			continue
		}
		hops, valid := clientIPChain(header, values)
		if !valid || len(hops) == 0 {
			continue
		}
		address, resolved := resolveProxyChain(peer, hops, state.config)
		if resolved {
			return address.String()
		}
	}
	return peer.String()
}

func clientIPHeaders(configured string) []string {
	switch strings.ToLower(strings.TrimSpace(configured)) {
	case "x-forwarded-for":
		return []string{"X-Forwarded-For"}
	case "forwarded":
		return []string{"Forwarded"}
	case "cf-connecting-ip":
		return []string{"CF-Connecting-IP"}
	case "true-client-ip":
		return []string{"True-Client-IP"}
	case "x-real-ip":
		return []string{"X-Real-IP"}
	case "x-client-ip":
		return []string{"X-Client-IP"}
	default:
		return []string{"X-Forwarded-For", "Forwarded", "CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Client-IP"}
	}
}

func clientIPChain(header string, values []string) ([]string, bool) {
	joined := strings.Join(values, ",")
	if header == "Forwarded" {
		elements := splitOutsideQuotes(joined, ',')
		hops := make([]string, 0, len(elements))
		for _, element := range elements {
			var value string
			found := false
			for _, parameter := range splitOutsideQuotes(element, ';') {
				key, raw, ok := strings.Cut(strings.TrimSpace(parameter), "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(key), "for") {
					continue
				}
				value = strings.TrimSpace(raw)
				if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
					value = strings.ReplaceAll(value[1:len(value)-1], `\"`, `"`)
				}
				found = true
				break
			}
			if !found {
				return nil, false
			}
			hops = append(hops, value)
		}
		return hops, len(hops) > 0
	}
	return splitOutsideQuotes(joined, ','), true
}

func splitOutsideQuotes(value string, delimiter byte) []string {
	parts := make([]string, 0, 4)
	start := 0
	quoted := false
	escaped := false
	for index := 0; index < len(value); index++ {
		char := value[index]
		if escaped {
			escaped = false
			continue
		}
		if quoted && char == '\\' {
			escaped = true
			continue
		}
		if char == '"' {
			quoted = !quoted
			continue
		}
		if char == delimiter && !quoted {
			parts = append(parts, strings.TrimSpace(value[start:index]))
			start = index + 1
		}
	}
	parts = append(parts, strings.TrimSpace(value[start:]))
	return parts
}

func resolveProxyChain(peer netip.Addr, hops []string, trusted config.TrustedProxyConfig) (netip.Addr, bool) {
	if len(hops) > 32 {
		hops = hops[len(hops)-32:]
	}
	nearest := peer
	validHop := false
	for index := len(hops) - 1; index >= 0; index-- {
		hop, ok := normalizeIPValue(hops[index])
		if !ok {
			return nearest, validHop
		}
		validHop = true
		nearest = hop
		if !isTrustedProxyAddress(hop, trusted) {
			return hop, true
		}
	}
	return nearest, validHop
}

func normalizeIPValue(value string) (netip.Addr, bool) {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "unknown") || strings.HasPrefix(value, "_") {
		return netip.Addr{}, false
	}
	if addressPort, err := netip.ParseAddrPort(value); err == nil {
		return addressPort.Addr().WithZone("").Unmap(), true
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = value[1 : len(value)-1]
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, false
	}
	return address.WithZone("").Unmap(), true
}

func isTrustedProxyAddress(address netip.Addr, trusted config.TrustedProxyConfig) bool {
	for _, prefix := range alwaysTrustedProxyPrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	if prefix, ok := listenAddressPrefix(trusted.ListenAddress, address.Is4()); ok && prefix.Contains(address) {
		return true
	}
	for _, value := range trusted.Additional {
		if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Contains(address) {
			return true
		}
		if prefix, ok := trustedProxyDNSAddresses(value); ok {
			for _, candidate := range prefix {
				if candidate.Contains(address) {
					return true
				}
			}
		}
	}
	return false
}

func listenAddressPrefix(value string, ipv4 bool) (netip.Prefix, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Prefix{}, false
	}
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = value[1 : len(value)-1]
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, false
	}
	address = address.Unmap()
	if address.IsUnspecified() || address.Is4() != ipv4 {
		return netip.Prefix{}, false
	}
	bits := 64
	if address.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(address, bits).Masked(), true
}

func trustedProxyDNSAddresses(hostname string) ([]netip.Prefix, bool) {
	now := time.Now()
	trustedProxyDNSCache.Lock()
	if cached, ok := trustedProxyDNSCache.entries[hostname]; ok && now.Before(cached.expiresAt) {
		trustedProxyDNSCache.Unlock()
		return cached.addresses, len(cached.addresses) > 0
	}
	trustedProxyDNSCache.Unlock()
	ipAddresses, err := net.LookupIP(hostname)
	addresses := make([]netip.Prefix, 0, len(ipAddresses))
	if err == nil {
		for _, ip := range ipAddresses {
			address, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			address = address.Unmap()
			bits := 128
			if address.Is4() {
				bits = 32
			}
			addresses = append(addresses, netip.PrefixFrom(address, bits))
		}
	}
	trustedProxyDNSCache.Lock()
	trustedProxyDNSCache.entries[hostname] = trustedProxyDNSResult{addresses: addresses, expiresAt: now.Add(5 * time.Minute)}
	trustedProxyDNSCache.Unlock()
	return addresses, len(addresses) > 0
}

func warmTrustedProxyDNSCache(trusted config.TrustedProxyConfig) {
	for _, value := range trusted.Additional {
		if _, err := netip.ParsePrefix(value); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(value); err == nil {
			continue
		}
		trustedProxyDNSAddresses(value)
	}
}
