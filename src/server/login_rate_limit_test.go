package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestLoginRateLimiterBlocksAfterFiveFailuresAndResets(t *testing.T) {
	limiter := newLoginRateLimiter()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }
	for attempt := 1; attempt <= loginAttemptLimit; attempt++ {
		if limiter.blocked("192.0.2.1") {
			t.Fatalf("client blocked before failure %d", attempt)
		}
		blocked := limiter.failure("192.0.2.1")
		if blocked != (attempt == loginAttemptLimit) {
			t.Errorf("failure %d blocked = %t", attempt, blocked)
		}
	}
	if !limiter.blocked("192.0.2.1") {
		t.Fatal("client was not blocked after five failures")
	}
	if !limiter.failure("192.0.2.1") || !limiter.blocked("192.0.2.1") {
		t.Fatal("rate-limited client was not kept blocked")
	}
	for attempt := 0; attempt < loginAttemptLimit; attempt++ {
		limiter.failure("192.0.2.2")
	}
	now = now.Add(limiter.config.FirstDuration)
	if limiter.blocked("192.0.2.2") {
		t.Fatal("client remained blocked after the configured block duration")
	}
}

func TestLoginRateLimiterUsesConfiguredFailureLimitAndWindow(t *testing.T) {
	limiter := newLoginRateLimiterWithPolicy(config.IPBlockConfig{Enabled: false}, config.AuthFailuresRateLimitConfig{Requests: 2, Window: time.Minute})
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }
	if limiter.failure("192.0.2.30") || !limiter.failure("192.0.2.30") {
		t.Fatal("configured two-failure limit was not enforced")
	}
	if !limiter.blocked("192.0.2.30") {
		t.Fatal("client was not blocked for the configured window")
	}
	now = now.Add(time.Minute + time.Second)
	if limiter.blocked("192.0.2.30") {
		t.Fatal("client remained blocked after the configured window")
	}
}

func TestLoginRateLimiterUsesWeightedPreviousWindow(t *testing.T) {
	limiter := newLoginRateLimiterWithPolicy(config.IPBlockConfig{Enabled: false}, config.AuthFailuresRateLimitConfig{Requests: 2, Window: time.Minute})
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }
	if limiter.failure("192.0.2.40") || !limiter.failure("192.0.2.40") {
		t.Fatal("two failures within the window did not reach the limit")
	}
	now = now.Add(30 * time.Second)
	if !limiter.blocked("192.0.2.40") {
		t.Fatal("client unlocked while both failures were still in the sliding window")
	}
	now = now.Add(30 * time.Second)
	if !limiter.blocked("192.0.2.40") {
		t.Fatal("client unlocked at the start of the new window while its previous-window weight remained at the limit")
	}
	now = now.Add(30 * time.Second)
	if limiter.blocked("192.0.2.40") {
		t.Fatal("client stayed locked after the previous-window weight fell below the limit")
	}
	if !limiter.failure("192.0.2.40") {
		t.Fatal("a new failure did not restore the lockout after bringing the weighted count to the limit")
	}
}

func TestLoginRateLimiterEnforcesPrefixAndGlobalFailedAuthBudgets(t *testing.T) {
	limiter := newLoginRateLimiterWithPolicy(config.IPBlockConfig{Enabled: false}, config.AuthFailuresRateLimitConfig{
		Requests: 100, Window: time.Minute, PrefixRequests: 2, GlobalRequests: 3,
	})
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }
	if limiter.failureWithPrefix("192.0.2.1", "usr_abcd") || limiter.failureWithPrefix("192.0.2.2", "usr_abcd") {
		t.Fatal("prefix budget blocked before reaching its configured count")
	}
	if !limiter.failureWithPrefix("192.0.2.3", "usr_abcd") {
		t.Fatal("prefix budget did not reject the next failure across client IPs")
	}
	if !limiter.failureWithPrefix("192.0.2.4", "usr_efgh") {
		t.Fatal("global budget did not reject further failed authentication")
	}
	if limiter.blocked("192.0.2.4") {
		t.Fatal("prefix/global budgets incorrectly locked the client IP")
	}
}

func TestLoginRateLimiterEnforcesPerIPAndPerIdentifierBudgets(t *testing.T) {
	limiter := newLoginRateLimiterWithPolicy(config.IPBlockConfig{Enabled: false}, config.AuthFailuresRateLimitConfig{Requests: 100, Window: time.Hour})
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }
	for _, client := range []string{"192.0.2.20", "192.0.2.21"} {
		for range loginAttemptLimit / 2 {
			if limiter.attemptForLogin(client, "Alice@example.test") {
				t.Fatalf("%s was blocked before the identifier request limit", client)
			}
		}
	}
	if limiter.attemptForLogin("192.0.2.22", "alice@example.test") {
		t.Fatal("identifier was blocked before the fifth request")
	}
	if !limiter.attemptForLogin("192.0.2.22", "alice@example.test") {
		t.Fatal("identifier was not blocked on the sixth request across client IPs")
	}
	if !limiter.attemptForLogin("192.0.2.21", "ALICE@example.test") {
		t.Fatal("case-insensitive identifier lockout was not retained")
	}
	for attempt := 0; attempt < loginAttemptLimit-2; attempt++ {
		if limiter.attemptForLogin("192.0.2.20", "bob@example.test") {
			t.Fatal("one identifier's requests blocked another identifier")
		}
	}
	if !limiter.attemptForLogin("192.0.2.20", "bob@example.test") {
		t.Fatal("per-IP login budget did not block the sixth request across identifiers")
	}
	now = now.Add(2*loginAttemptWindow + time.Second)
	if limiter.attemptForLogin("192.0.2.20", "bob@example.test") {
		t.Fatal("per-IP and per-identifier two-window budgets did not expire")
	}

	failureLimiter := newLoginRateLimiterWithPolicy(config.IPBlockConfig{Enabled: false}, config.AuthFailuresRateLimitConfig{Requests: 2, Window: time.Hour})
	failureLimiter.now = func() time.Time { return now }
	for range loginAttemptLimit {
		if failureLimiter.attemptForLogin("192.0.2.23", "valid@example.test") {
			t.Fatal("successful login request budget was blocked early")
		}
	}
	if failureLimiter.failure("192.0.2.23") || !failureLimiter.failure("192.0.2.23") {
		t.Fatal("successful requests incorrectly counted toward the failed-authentication budget")
	}
}

func TestLoginRateLimiterEscalatesAndHonorsIPBlockPolicy(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	limiter := newLoginRateLimiter(config.IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: time.Hour, MaxDuration: 7 * 24 * time.Hour})
	limiter.now = func() time.Time { return now }
	var durations []time.Duration
	limiter.onBlock = func(_ string, duration time.Duration, _ int) { durations = append(durations, duration) }
	block := func(client string) {
		for range loginAttemptLimit {
			limiter.failure(client)
		}
		if !limiter.blocked(client) {
			t.Fatalf("%s was not blocked after the failure threshold", client)
		}
	}
	block("192.0.2.11")
	if len(durations) != 1 || durations[0] != time.Hour {
		t.Fatalf("first IP-block duration = %v, want 1h", durations)
	}
	now = now.Add(loginAttemptWindow + time.Second)
	if limiter.blocked("192.0.2.11") {
		t.Fatal("authentication failure window did not expire after 15 minutes")
	}
	block("192.0.2.11")
	if len(durations) != 2 || durations[1] != 4*time.Hour {
		t.Fatalf("second IP-block duration = %v, want 4h", durations)
	}
	now = now.Add(loginAttemptWindow + time.Second)
	if limiter.blocked("192.0.2.11") {
		t.Fatal("second authentication failure window did not expire")
	}
	block("192.0.2.11")
	if len(durations) != 3 || durations[2] != 24*time.Hour {
		t.Fatalf("third IP-block duration = %v, want 24h", durations)
	}
	now = now.Add(loginAttemptWindow + time.Second)
	if limiter.blocked("192.0.2.11") {
		t.Fatal("third authentication failure window did not expire")
	}
	block("192.0.2.11")
	if len(durations) != 4 || durations[3] != 7*24*time.Hour {
		t.Fatalf("fourth IP-block duration = %v, want 7d", durations)
	}

	disabled := newLoginRateLimiter(config.IPBlockConfig{Enabled: false, FirstDuration: time.Hour, MaxDuration: time.Hour})
	disabled.now = func() time.Time { return now }
	for range loginAttemptLimit {
		disabled.failure("192.0.2.12")
	}
	if !disabled.blocked("192.0.2.12") {
		t.Fatal("disabled IP blocking disabled failed-authentication throttling")
	}
}

func TestLoginRateLimiterCallsBlockHandlerOnceWithEscalationData(t *testing.T) {
	limiter := newLoginRateLimiter()
	calls := 0
	limiter.onBlock = func(client string, duration time.Duration, count int) {
		calls++
		if client != "198.51.100.20" || duration != time.Hour || count != 1 {
			t.Errorf("block callback = (%q, %s, %d), want client, 1h, offense 1", client, duration, count)
		}
	}
	for range loginAttemptLimit {
		limiter.failure("198.51.100.20")
	}
	limiter.failure("198.51.100.20")
	if calls != 1 {
		t.Fatalf("block callback count = %d, want one", calls)
	}
}

func TestLoginClientAddressIgnoresForwardedHeadersFromUntrustedPeer(t *testing.T) {
	got, trusted := resolveRequestIP(config.TrustedProxyConfig{ClientIPHeader: "auto"}, "192.0.2.10:4321", map[string][]string{"X-Forwarded-For": {"198.51.100.99"}})
	if got != "192.0.2.10" || trusted {
		t.Fatalf("resolved IP/trust = %q/%t, want direct peer and untrusted", got, trusted)
	}
}

func TestLoginClientAddressWalksAllForwardedForHeaderValues(t *testing.T) {
	trusted := config.TrustedProxyConfig{Additional: []string{"203.0.113.0/24"}, ClientIPHeader: "auto"}
	got, isTrusted := resolveRequestIP(trusted, "203.0.113.5:8080", map[string][]string{
		"X-Forwarded-For": {"192.0.2.60", "203.0.113.6"},
	})
	if got != "192.0.2.60" || !isTrusted {
		t.Fatalf("resolved IP/trust = %q/%t, want client address and trusted peer", got, isTrusted)
	}
}

func TestLoginClientAddressParsesForwardedIPv6AndPorts(t *testing.T) {
	trusted := config.TrustedProxyConfig{Additional: []string{"203.0.113.0/24"}, ClientIPHeader: "Forwarded"}
	got, _ := resolveRequestIP(trusted, "203.0.113.5:443", map[string][]string{
		"Forwarded": {`for=192.0.2.60;proto=https, for="[203.0.113.6]:4711"`},
	})
	if got != "192.0.2.60" {
		t.Fatalf("Forwarded chain resolved to %q, want 192.0.2.60", got)
	}
	got, _ = resolveRequestIP(trusted, "203.0.113.5:443", map[string][]string{
		"Forwarded": {`for="[2001:DB8::1]:443"`},
	})
	if got != "2001:db8::1" {
		t.Fatalf("Forwarded IPv6 resolved to %q, want canonical IPv6", got)
	}
}

func TestLoginClientAddressSkipsInvalidSourcesAndUsesNextAutoHeader(t *testing.T) {
	trusted := config.TrustedProxyConfig{Additional: []string{"203.0.113.5/32"}, ClientIPHeader: "auto"}
	got, _ := resolveRequestIP(trusted, "203.0.113.5:443", map[string][]string{
		"X-Forwarded-For": {"unknown"},
		"Forwarded":       {`for="[2001:db8::4]:443"`},
	})
	if got != "2001:db8::4" {
		t.Fatalf("resolved IP = %q, want next valid header address", got)
	}
	got, _ = resolveRequestIP(trusted, "203.0.113.5:443", map[string][]string{
		"X-Forwarded-For": {"192.0.2.60, 203.0.113.6, _hidden"},
	})
	if got != "203.0.113.5" {
		t.Fatalf("invalid nearest hop resolved to %q, want TCP peer", got)
	}
	got, _ = resolveRequestIP(config.TrustedProxyConfig{Additional: trusted.Additional, ClientIPHeader: "X-Real-IP"}, "203.0.113.5:443", map[string][]string{
		"X-Forwarded-For": {"192.0.2.60"},
		"X-Real-IP":       {"unknown"},
	})
	if got != "203.0.113.5" {
		t.Fatalf("pinned invalid header used another source: %q", got)
	}
}

func TestLoginClientAddressCanonicalizesIPForms(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"192.0.2.1", "192.0.2.1"},
		{"192.0.2.1:8080", "192.0.2.1"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"[2001:DB8::1]:443", "2001:db8::1"},
		{"2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
		{"fe80::1%eth0", "fe80::1"},
	} {
		address, ok := normalizeIPValue(test.input)
		if !ok || address.String() != test.want {
			t.Errorf("normalizeIPValue(%q) = %v, %t; want %q", test.input, address, ok, test.want)
		}
	}
	if _, ok := normalizeIPValue("not-an-ip"); ok {
		t.Fatal("invalid address was accepted")
	}
}

func TestIsTrustedPeerUsesNormalizedOriginalPeer(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{TrustedProxies: config.TrustedProxyConfig{Additional: []string{"127.0.0.0/8"}}}}}
	request := httptest.NewRequest("GET", "/", nil)
	request.RemoteAddr = "[::ffff:127.0.0.1]:8080"
	var wasTrustedBeforeAndAfterRewrite bool
	server.TrustedProxyMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		before := isTrustedPeer(request)
		request.RemoteAddr = "192.0.2.50:8080"
		wasTrustedBeforeAndAfterRewrite = before && isTrustedPeer(request)
	})).ServeHTTP(httptest.NewRecorder(), request)
	if !wasTrustedBeforeAndAfterRewrite {
		t.Fatal("trust check did not use the preserved normalized TCP peer")
	}
}

func TestTrustedProxyMiddlewareRewritesClientIPAfterPreservingPeer(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{TrustedProxies: config.TrustedProxyConfig{Additional: []string{"203.0.113.0/24"}}}}}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "203.0.113.8:8080"
	request.Header.Set("X-Forwarded-For", "192.0.2.7, 203.0.113.9")
	server.TrustedProxyMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.RemoteAddr != "192.0.2.7" || loginClientAddress(r) != "192.0.2.7" {
			t.Errorf("request client IPs = RemoteAddr %q, resolved %q", r.RemoteAddr, loginClientAddress(r))
		}
		if !isTrustedPeer(r) {
			t.Error("trusted check did not retain the original TCP peer")
		}
	})).ServeHTTP(httptest.NewRecorder(), request)
}

func resolveRequestIP(trusted config.TrustedProxyConfig, peer string, headers map[string][]string) (string, bool) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{TrustedProxies: trusted}}}
	request := httptest.NewRequest("GET", "/", nil)
	request.RemoteAddr = peer
	for name, values := range headers {
		for _, value := range values {
			request.Header.Add(name, value)
		}
	}
	var address string
	var isTrusted bool
	server.TrustedProxyMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		address = loginClientAddress(request)
		isTrusted = isTrustedPeer(request)
	})).ServeHTTP(httptest.NewRecorder(), request)
	return address, isTrusted
}
