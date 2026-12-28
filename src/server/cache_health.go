package server

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/tachyonci/src/backup"
	"github.com/webappsgo/tachyonci/src/cache"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
)

type cacheRuntime struct {
	client   *cache.Client
	fallback atomic.Bool
	warned   atomic.Bool
}

type runtimeHealthSnapshot struct {
	Database  string
	Cache     string
	Disk      string
	Scheduler string
}

type runtimeHealthState struct {
	mu       sync.RWMutex
	snapshot runtimeHealthSnapshot
}

func newRuntimeHealthState() *runtimeHealthState {
	return &runtimeHealthState{snapshot: runtimeHealthSnapshot{
		Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok",
	}}
}

func (state *runtimeHealthState) set(snapshot runtimeHealthSnapshot) {
	state.mu.Lock()
	state.snapshot = snapshot
	state.mu.Unlock()
}

func (state *runtimeHealthState) setCache(status string) {
	state.mu.Lock()
	state.snapshot.Cache = status
	state.mu.Unlock()
}

func (state *runtimeHealthState) setScheduler(status string) {
	state.mu.Lock()
	state.snapshot.Scheduler = status
	state.mu.Unlock()
}

func (state *runtimeHealthState) get() runtimeHealthSnapshot {
	state.mu.RLock()
	defer state.mu.RUnlock()
	return state.snapshot
}

func (s *Server) markCacheUnavailable() {
	if s == nil || s.cacheRuntime == nil || !s.cacheRuntime.client.Enabled() {
		return
	}
	s.cacheRuntime.fallback.Store(true)
	if s.healthState != nil {
		s.healthState.setCache("error")
	}
	if s.cacheRuntime.warned.CompareAndSwap(false, true) {
		log.Printf("WARN: configured cache is unavailable; using local rate-limit counters")
	}
}

func (s *Server) markCacheHealthy() {
	if s == nil || s.cacheRuntime == nil {
		return
	}
	s.cacheRuntime.fallback.Store(false)
	s.cacheRuntime.warned.Store(false)
	if s.healthState != nil {
		s.healthState.setCache("ok")
	}
}

func (s *Server) reconcileCacheRateLimits(ctx context.Context) error {
	if s == nil || s.cacheRuntime == nil || s.cacheRuntime.client == nil || !s.cacheRuntime.client.Enabled() {
		return nil
	}
	if s.requestLimiter != nil {
		s.requestLimiter.mu.Lock()
		defer s.requestLimiter.mu.Unlock()
	}
	if s.loginLimiter != nil {
		s.loginLimiter.mu.Lock()
		defer s.loginLimiter.mu.Unlock()
	}
	now := time.Now()
	seeds := make([]cache.CounterSeed, 0)
	appendSeeds := func(owned map[string]struct{}, counters map[string]requestRateWindow) {
		for key := range owned {
			counter := counters[key]
			if counter.duration <= 0 || counter.windowStart.IsZero() || !now.Before(counter.windowStart.Add(counter.duration*2)) {
				continue
			}
			seeds = append(seeds, cache.CounterSeed{
				Key: key, Count: counter.count, Previous: counter.prevCount,
				WindowStart: counter.windowStart, Window: counter.duration,
			})
		}
	}
	if s.requestLimiter != nil {
		appendSeeds(s.requestLimiter.owned, s.requestLimiter.clients)
	}
	if s.loginLimiter != nil {
		appendSeeds(s.loginLimiter.owned, s.loginLimiter.counters)
	}
	timeout := 5 * time.Second
	if s.config != nil && s.config.Cache.Timeout > 0 {
		timeout = s.config.Cache.Timeout
	}
	cacheCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := s.cacheRuntime.client.MergeCounters(cacheCtx, seeds, now); err != nil {
		return fmt.Errorf("reconcile rate-limit counters with cache: %w", err)
	}
	s.markCacheHealthy()
	return nil
}

func (s *Server) allowRateLimit(ctx context.Context, identity, class string, limit int, window time.Duration) (bool, time.Duration) {
	if s == nil || s.requestLimiter == nil {
		return false, defaultRateWindow
	}
	if s.cacheRuntime == nil || s.cacheRuntime.client == nil || !s.cacheRuntime.client.Enabled() || s.cacheRuntime.fallback.Load() {
		return s.requestLimiter.allow(identity, class, limit, window)
	}
	key := rateLimitHMAC(s.requestLimiter.key, "request|"+identity+"|"+class)
	now := s.requestLimiter.now()
	timeout := 5 * time.Second
	if s.config != nil && s.config.Cache.Timeout > 0 {
		timeout = s.config.Cache.Timeout
	}
	cacheCtx, cancel := context.WithTimeout(ctx, timeout)
	allowed, retry, counter, err := s.cacheRuntime.client.AllowCounter(cacheCtx, key, now, window, limit)
	cancel()
	if err != nil {
		s.markCacheUnavailable()
		return s.requestLimiter.allow(identity, class, limit, window)
	}
	s.requestLimiter.storeExternalCounter(key, counter, window)
	return allowed, retry
}

func (s *Server) allowAuthAbuseRequest(r *http.Request, class string, limit int, window time.Duration) (bool, time.Duration) {
	if s == nil || s.requestLimiter == nil {
		return true, 0
	}
	return s.allowRateLimit(r.Context(), "ip:"+loginClientAddress(r), class, limit, window)
}

func (s *Server) configureSharedLoginRateLimits() {
	if s == nil || s.loginLimiter == nil || s.cacheRuntime == nil || s.cacheRuntime.client == nil || !s.cacheRuntime.client.Enabled() {
		return
	}
	s.loginLimiter.sharedAllow = s.allowSharedRateCounter
	s.loginLimiter.sharedRead = s.readSharedRateCounter
}

func (s *Server) allowSharedRateCounter(key string, now time.Time, limit int, window time.Duration) (bool, time.Duration, error) {
	if s == nil || s.cacheRuntime == nil || s.cacheRuntime.client == nil || !s.cacheRuntime.client.Enabled() || s.cacheRuntime.fallback.Load() {
		return false, 0, fmt.Errorf("external cache is unavailable")
	}
	timeout := 5 * time.Second
	if s.config != nil && s.config.Cache.Timeout > 0 {
		timeout = s.config.Cache.Timeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	allowed, retry, _, err := s.cacheRuntime.client.AllowCounter(ctx, key, now, window, limit)
	if err != nil {
		s.markCacheUnavailable()
	}
	return allowed, retry, err
}

func (s *Server) readSharedRateCounter(key string, now time.Time, window time.Duration) (requestRateWindow, error) {
	if s == nil || s.cacheRuntime == nil || s.cacheRuntime.client == nil || !s.cacheRuntime.client.Enabled() || s.cacheRuntime.fallback.Load() {
		return requestRateWindow{}, fmt.Errorf("external cache is unavailable")
	}
	timeout := 5 * time.Second
	if s.config != nil && s.config.Cache.Timeout > 0 {
		timeout = s.config.Cache.Timeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	counter, err := s.cacheRuntime.client.ReadCounter(ctx, key, now, window)
	if err != nil {
		s.markCacheUnavailable()
		return requestRateWindow{}, err
	}
	return requestRateWindow{count: counter.Count, prevCount: counter.Previous, windowStart: counter.WindowStart, duration: window}, nil
}

// ScheduledCoreHealthProbe refreshes the cached checks consumed by health endpoints.
func (s *Server) ScheduledCoreHealthProbe(ctx context.Context) error {
	if s == nil || s.db == nil || s.cacheRuntime == nil || s.cacheRuntime.client == nil {
		return fmt.Errorf("core health probe dependencies are unavailable")
	}
	snapshot := runtimeHealthSnapshot{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok"}
	if !s.checkDatabaseHealth(ctx) {
		snapshot.Database = "error"
	}
	cacheCtx, cancel := context.WithTimeout(ctx, time.Second)
	cacheErr := s.cacheRuntime.client.Probe(cacheCtx)
	cancel()
	if cacheErr == nil && s.cacheRuntime.fallback.Load() {
		cacheErr = s.reconcileCacheRateLimits(ctx)
	}
	if cacheErr != nil {
		snapshot.Cache = "error"
		s.markCacheUnavailable()
	} else {
		s.markCacheHealthy()
	}
	if !checkDataVolumeHealth() {
		snapshot.Disk = "error"
	}
	s.schedulerMu.RLock()
	if s.scheduler == nil || !s.scheduler.IsRunning() {
		snapshot.Scheduler = "error"
	}
	s.healthState.set(snapshot)
	s.schedulerMu.RUnlock()
	return nil
}

func (s *Server) checkDatabaseHealth(ctx context.Context) bool {
	writeCtx, cancelWrite := context.WithTimeout(ctx, 2*time.Second)
	writeErr := s.db.Write(writeCtx, func(tx *sql.Tx) error {
		var value int
		return tx.QueryRowContext(writeCtx, "SELECT 1").Scan(&value)
	})
	cancelWrite()
	if writeErr != nil {
		return false
	}
	readCtx, cancelRead := context.WithTimeout(ctx, 2*time.Second)
	defer cancelRead()
	if err := s.db.Read(readCtx, func(query database.ReadQuerier) error {
		var value int
		return query.QueryRow("SELECT 1").Scan(&value)
	}); err != nil {
		return false
	}
	return true
}

func checkDataVolumeHealth() bool {
	file, err := os.CreateTemp(paths.DataDir(), ".health-probe-*")
	if err != nil {
		return false
	}
	name := file.Name()
	if _, err := file.Write([]byte("ok")); err != nil {
		_ = file.Close()
		_ = os.Remove(name)
		return false
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(name)
		return false
	}
	if err := os.Remove(name); err != nil {
		return false
	}
	_, available, err := backup.VolumeSpace(paths.DataDir())
	return err == nil && available >= 64<<20
}
