package cache

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

const counterRetention = 48 * time.Hour

const slidingCounterScript = `
local count = tonumber(redis.call('HGET', KEYS[1], 'count')) or 0
local previous = tonumber(redis.call('HGET', KEYS[1], 'prev_count')) or 0
local start = tonumber(redis.call('HGET', KEYS[1], 'window_start')) or 0
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
if start == 0 then
  start = now
elseif now >= start then
  local periods = math.floor((now - start) / window)
  if periods > 0 then
    if periods == 1 then previous = count else previous = 0 end
    count = 0
    start = start + periods * window
  end
end
count = count + 1
local elapsed = math.max(0, math.min(1, (now - start) / window))
local weighted = previous * (1 - elapsed) + count
redis.call('HSET', KEYS[1], 'count', count, 'prev_count', previous, 'window_start', start)
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[4]))
local retry = math.max(1, math.ceil(start + window - now))
if count > limit then
  retry = retry + math.ceil(window * (1 - limit / count))
end
if weighted <= limit then
  return {1, count, previous, start, 0}
end
return {0, count, previous, start, retry}
`

const readCounterScript = `
local count = tonumber(redis.call('HGET', KEYS[1], 'count')) or 0
local previous = tonumber(redis.call('HGET', KEYS[1], 'prev_count')) or 0
local start = tonumber(redis.call('HGET', KEYS[1], 'window_start')) or 0
return {count, previous, start}
`

const mergeCounterScript = `
local function normalize(count, previous, start, now, window)
  if start == 0 then return 0, 0, now, 0 end
  if now >= start then
    local periods = math.floor((now - start) / window)
    if periods > 0 then
      if periods == 1 then previous = count else previous = 0 end
      count = 0
      start = start + periods * window
    end
  end
  local elapsed = math.max(0, math.min(1, (now - start) / window))
  return count, previous, start, previous * (1 - elapsed) + count
end
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local current_count = tonumber(redis.call('HGET', KEYS[1], 'count')) or 0
local current_previous = tonumber(redis.call('HGET', KEYS[1], 'prev_count')) or 0
local current_start = tonumber(redis.call('HGET', KEYS[1], 'window_start')) or 0
local incoming_count = tonumber(ARGV[3])
local incoming_previous = tonumber(ARGV[4])
local incoming_start = tonumber(ARGV[5])
local current_weight
current_count, current_previous, current_start, current_weight = normalize(current_count, current_previous, current_start, now, window)
local incoming_weight
incoming_count, incoming_previous, incoming_start, incoming_weight = normalize(incoming_count, incoming_previous, incoming_start, now, window)
if incoming_weight > current_weight then
  current_count = incoming_count
  current_previous = incoming_previous
  current_start = incoming_start
end
if current_start ~= now or current_count ~= 0 or current_previous ~= 0 then
  redis.call('HSET', KEYS[1], 'count', current_count, 'prev_count', current_previous, 'window_start', current_start)
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[6]))
end
return 1
`

type Counter struct {
	Count       int
	Previous    int
	WindowStart time.Time
}

type CounterSeed struct {
	Key         string
	Count       int
	Previous    int
	WindowStart time.Time
	Window      time.Duration
}

type Client struct {
	client      redis.UniversalClient
	prefix      string
	localMu     sync.Mutex
	localValues map[string]time.Time
}

func New(settings config.CacheConfig) (*Client, error) {
	backend := strings.ToLower(strings.TrimSpace(settings.Type))
	if settings.URL != "" {
		var err error
		backend, err = backendFromURL(settings.URL, backend)
		if err != nil {
			return nil, fmt.Errorf("parse cache URL: %w", err)
		}
	}
	if backend == "" {
		backend = "memory"
	}
	result := &Client{prefix: normalizePrefix(settings.Prefix), localValues: make(map[string]time.Time)}
	if backend == "none" || backend == "memory" {
		return result, nil
	}
	if backend != "redis" && backend != "valkey" {
		return nil, fmt.Errorf("unsupported cache type %q", backend)
	}
	tlsConfig, err := cacheTLSConfig(settings)
	if err != nil {
		return nil, err
	}
	if settings.URL != "" {
		options, urlTLS, err := parseCacheURL(settings.URL)
		if err != nil {
			return nil, fmt.Errorf("parse cache URL: %w", err)
		}
		if settings.TLS && options.TLSConfig == nil {
			urlTLS = true
		}
		if tlsConfig != nil {
			urlTLS = true
		}
		if options.TLSConfig != nil || urlTLS {
			if tlsConfig == nil {
				tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			tlsConfig = tlsConfig.Clone()
			tlsConfig.ServerName, _, _ = net.SplitHostPort(options.Addr)
			tlsConfig.InsecureSkipVerify = settings.TLSSkipVerify
			options.TLSConfig = tlsConfig
		}
		options.PoolSize = firstPositive(settings.PoolSize, options.PoolSize)
		options.MinIdleConns = firstPositive(settings.MinIdle, options.MinIdleConns)
		options.DialTimeout = positiveDuration(settings.Timeout, options.DialTimeout)
		options.ReadTimeout = positiveDuration(settings.Timeout, options.ReadTimeout)
		options.WriteTimeout = positiveDuration(settings.Timeout, options.WriteTimeout)
		if settings.Cluster || len(settings.ClusterNodes) > 0 {
			addresses := settings.ClusterNodes
			if len(addresses) == 0 {
				addresses = []string{options.Addr}
			}
			if options.DB != 0 {
				return nil, fmt.Errorf("cache cluster URLs require database 0")
			}
			result.client = newClusterClient(settings, addresses, options.Username, options.Password, options.TLSConfig)
		} else {
			result.client = redis.NewClient(options)
		}
		return result, nil
	}
	if settings.Host == "" {
		return nil, fmt.Errorf("cache host is required for an external cache")
	}
	address := net.JoinHostPort(strings.Trim(settings.Host, "[]"), strconv.Itoa(firstPositive(settings.Port, 6379)))
	if settings.Cluster || len(settings.ClusterNodes) > 0 {
		addresses := settings.ClusterNodes
		if len(addresses) == 0 {
			addresses = []string{address}
		}
		result.client = newClusterClient(settings, addresses, settings.Username, settings.Password, tlsConfig)
	} else {
		result.client = redis.NewClient(&redis.Options{
			Addr: address, Username: settings.Username, Password: settings.Password, DB: settings.DB,
			TLSConfig: tlsConfig, PoolSize: firstPositive(settings.PoolSize, 10), MinIdleConns: firstPositive(settings.MinIdle, 2),
			DialTimeout:  positiveDuration(settings.Timeout, 5*time.Second),
			ReadTimeout:  positiveDuration(settings.Timeout, 5*time.Second),
			WriteTimeout: positiveDuration(settings.Timeout, 5*time.Second),
		})
	}
	return result, nil
}

func newClusterClient(settings config.CacheConfig, addresses []string, username, password string, tlsConfig *tls.Config) *redis.ClusterClient {
	return redis.NewClusterClient(&redis.ClusterOptions{
		Addrs: addresses, Username: username, Password: password, TLSConfig: tlsConfig,
		PoolSize: firstPositive(settings.PoolSize, 10), MinIdleConns: firstPositive(settings.MinIdle, 2),
		DialTimeout:  positiveDuration(settings.Timeout, 5*time.Second),
		ReadTimeout:  positiveDuration(settings.Timeout, 5*time.Second),
		WriteTimeout: positiveDuration(settings.Timeout, 5*time.Second),
	})
}

func parseCacheURL(raw string) (*redis.Options, bool, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, false, err
	}
	if parsed.Scheme == "unix" {
		if parsed.Path == "" || parsed.Host != "" || strings.Contains(parsed.Path, "?") {
			return nil, false, fmt.Errorf("invalid cache Unix socket URL")
		}
		options := &redis.Options{Network: "unix", Addr: parsed.Path}
		if parsed.User != nil {
			options.Username = parsed.User.Username()
			options.Password, _ = parsed.User.Password()
		}
		if value := parsed.Query().Get("db"); value != "" {
			options.DB, err = strconv.Atoi(value)
			if err != nil || options.DB < 0 {
				return nil, false, fmt.Errorf("invalid cache database index")
			}
		}
		return options, false, nil
	}
	if value := parsed.Query().Get("tls"); value != "" {
		requested, parseErr := config.ParseBool(value, false)
		if parseErr != nil {
			return nil, false, fmt.Errorf("invalid cache TLS option")
		}
		if !requested && (parsed.Scheme == "rediss" || parsed.Scheme == "valkeys") {
			return nil, false, fmt.Errorf("cache TLS URL scheme conflicts with tls=false")
		}
	}
	tlsFromQuery := false
	query := parsed.Query()
	if value := query.Get("tls"); value != "" {
		parsedTLS, err := config.ParseBool(value, false)
		if err != nil {
			return nil, false, fmt.Errorf("invalid cache TLS option")
		}
		tlsFromQuery = parsedTLS
		query.Del("tls")
		parsed.RawQuery = query.Encode()
	}
	switch parsed.Scheme {
	case "valkey":
		parsed.Scheme = "redis"
	case "valkeys":
		parsed.Scheme = "rediss"
	}
	options, err := redis.ParseURL(parsed.String())
	if err != nil {
		return nil, false, err
	}
	if tlsFromQuery && options.TLSConfig == nil {
		options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return options, tlsFromQuery, nil
}

func backendFromURL(raw, fallback string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	switch parsed.Scheme {
	case "redis", "rediss":
		return "redis", nil
	case "valkey", "valkeys":
		return "valkey", nil
	case "unix":
		if fallback == "" || fallback == "memory" || fallback == "none" {
			return "valkey", nil
		}
		return fallback, nil
	default:
		return "", fmt.Errorf("unsupported cache URL scheme %q", parsed.Scheme)
	}
}

func cacheTLSConfig(settings config.CacheConfig) (*tls.Config, error) {
	if !settings.TLS && settings.TLSCA == "" && settings.TLSCert == "" && settings.TLSKey == "" {
		return nil, nil
	}
	result := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: settings.TLSSkipVerify}
	if settings.TLSCA != "" {
		path, err := cacheTLSPath(settings.TLSCA)
		if err != nil {
			return nil, err
		}
		certificate, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read cache TLS CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(certificate) {
			return nil, fmt.Errorf("cache TLS CA contains no certificates")
		}
		result.RootCAs = pool
	}
	if (settings.TLSCert == "") != (settings.TLSKey == "") {
		return nil, fmt.Errorf("cache TLS client certificate and key must be set together")
	}
	if settings.TLSCert != "" {
		certificatePath, err := cacheTLSPath(settings.TLSCert)
		if err != nil {
			return nil, err
		}
		keyPath, err := cacheTLSPath(settings.TLSKey)
		if err != nil {
			return nil, err
		}
		certificate, err := tls.LoadX509KeyPair(certificatePath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load cache TLS client certificate: %w", err)
		}
		result.Certificates = []tls.Certificate{certificate}
	}
	return result, nil
}

func cacheTLSPath(name string) (string, error) {
	if filepath.IsAbs(name) || filepath.Clean(name) != name || name == "." || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("cache TLS files must be inside the configured SSL directory")
	}
	return filepath.Join(paths.SSLDir(), name), nil
}

func normalizePrefix(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "tachyonci:"
	}
	value = strings.ReplaceAll(value, "{project_name}", "tachyonci")
	return strings.TrimSuffix(value, ":") + ":"
}

func firstPositive(values ...int) int {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 0
}

func positiveDuration(value, fallback time.Duration) time.Duration {
	if value > 0 {
		return value
	}
	return fallback
}

func (c *Client) Enabled() bool {
	return c != nil && c.client != nil
}

func (c *Client) Close() error {
	if !c.Enabled() {
		return nil
	}
	return c.client.Close()
}

func (c *Client) Ping(ctx context.Context) error {
	if !c.Enabled() {
		return nil
	}
	return c.client.Ping(ctx).Err()
}

func (c *Client) Probe(ctx context.Context) error {
	if !c.Enabled() {
		return nil
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	key := c.prefix + "healthz:probe:" + fmt.Sprintf("%x", nonce[:])
	value := fmt.Sprintf("%x", nonce[:])
	if err := c.client.Set(ctx, key, value, 5*time.Second).Err(); err != nil {
		return err
	}
	got, err := c.client.Get(ctx, key).Result()
	if err != nil {
		return err
	}
	if err := c.client.Del(ctx, key).Err(); err != nil {
		return err
	}
	if got != value {
		return fmt.Errorf("cache probe value mismatch")
	}
	return nil
}

// SetNX stores a cache value only when its key is absent and retains it for ttl.
func (c *Client) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	if c == nil || strings.TrimSpace(key) == "" || ttl <= 0 {
		return false, fmt.Errorf("invalid cache key or expiration")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	key = c.prefix + key
	if c.Enabled() {
		return c.client.SetNX(ctx, key, value, ttl).Result()
	}
	now := time.Now()
	c.localMu.Lock()
	defer c.localMu.Unlock()
	for entry, expiry := range c.localValues {
		if !now.Before(expiry) {
			delete(c.localValues, entry)
		}
	}
	if expiry, exists := c.localValues[key]; exists && now.Before(expiry) {
		return false, nil
	}
	if len(c.localValues) >= 100000 {
		return false, fmt.Errorf("local cache capacity reached")
	}
	c.localValues[key] = now.Add(ttl)
	return true, nil
}

func (c *Client) AllowCounter(ctx context.Context, key string, now time.Time, window time.Duration, limit int) (bool, time.Duration, Counter, error) {
	if !c.Enabled() {
		return false, 0, Counter{}, fmt.Errorf("external cache is not configured")
	}
	if window <= 0 || limit < 0 {
		return false, 0, Counter{}, fmt.Errorf("invalid rate counter policy")
	}
	windowSeconds := window.Seconds()
	result, err := c.client.Eval(ctx, slidingCounterScript, []string{c.prefix + "ratelimit:" + key},
		now.Unix(), int64(windowSeconds), limit, int64(counterRetention.Seconds())).Slice()
	if err != nil {
		return false, 0, Counter{}, err
	}
	if len(result) != 5 {
		return false, 0, Counter{}, fmt.Errorf("invalid cache counter result")
	}
	allowed, err := redisInt(result[0])
	if err != nil {
		return false, 0, Counter{}, err
	}
	count, err := redisInt(result[1])
	if err != nil {
		return false, 0, Counter{}, err
	}
	previous, err := redisInt(result[2])
	if err != nil {
		return false, 0, Counter{}, err
	}
	start, err := redisInt64(result[3])
	if err != nil {
		return false, 0, Counter{}, err
	}
	retry, err := redisInt64(result[4])
	if err != nil {
		return false, 0, Counter{}, err
	}
	return allowed == 1, time.Duration(retry) * time.Second, Counter{Count: count, Previous: previous, WindowStart: time.Unix(start, 0)}, nil
}

func (c *Client) ReadCounter(ctx context.Context, key string, now time.Time, window time.Duration) (Counter, error) {
	if !c.Enabled() {
		return Counter{}, fmt.Errorf("external cache is not configured")
	}
	if window <= 0 {
		return Counter{}, fmt.Errorf("invalid rate counter window")
	}
	result, err := c.client.Eval(ctx, readCounterScript, []string{c.prefix + "ratelimit:" + key}).Slice()
	if err != nil {
		return Counter{}, err
	}
	if len(result) != 3 {
		return Counter{}, fmt.Errorf("invalid cache counter result")
	}
	count, err := redisInt(result[0])
	if err != nil {
		return Counter{}, err
	}
	previous, err := redisInt(result[1])
	if err != nil {
		return Counter{}, err
	}
	start, err := redisInt64(result[2])
	if err != nil {
		return Counter{}, err
	}
	windowStart := time.Unix(start, 0)
	if start == 0 {
		return Counter{}, nil
	}
	if !now.Before(windowStart) {
		periods := int64(now.Sub(windowStart) / window)
		if periods > 0 {
			if periods == 1 {
				previous = count
			} else {
				previous = 0
			}
			count = 0
			windowStart = windowStart.Add(time.Duration(periods) * window)
		}
	}
	return Counter{Count: count, Previous: previous, WindowStart: windowStart}, nil
}

func (c *Client) MergeCounters(ctx context.Context, seeds []CounterSeed, now time.Time) error {
	if !c.Enabled() {
		return fmt.Errorf("external cache is not configured")
	}
	for start := 0; start < len(seeds); start += 500 {
		end := start + 500
		if end > len(seeds) {
			end = len(seeds)
		}
		pipeline := c.client.Pipeline()
		for _, seed := range seeds[start:end] {
			if seed.Key == "" || seed.Window <= 0 || seed.Count < 0 || seed.Previous < 0 || seed.WindowStart.IsZero() {
				return fmt.Errorf("invalid rate counter seed")
			}
			pipeline.Eval(ctx, mergeCounterScript, []string{c.prefix + "ratelimit:" + seed.Key},
				now.Unix(), int64(seed.Window.Seconds()), seed.Count, seed.Previous,
				seed.WindowStart.Unix(), int64(counterRetention.Seconds()))
		}
		_, err := pipeline.Exec(ctx)
		if err != nil {
			return err
		}
	}
	return nil
}

func redisInt(value any) (int, error) {
	parsed, err := redisInt64(value)
	return int(parsed), err
}

func redisInt64(value any) (int64, error) {
	switch parsed := value.(type) {
	case int64:
		return parsed, nil
	case int:
		return int64(parsed), nil
	case string:
		return strconv.ParseInt(parsed, 10, 64)
	case []byte:
		return strconv.ParseInt(string(parsed), 10, 64)
	default:
		return 0, fmt.Errorf("invalid cache counter value")
	}
}
