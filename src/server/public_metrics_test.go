package server

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestPublicRequestStatsExposeOnlyAggregateWindowAndConnections(t *testing.T) {
	stats := &publicRequestStats{}
	now := time.Unix(1_800_000_000, 0)
	stats.recordRequest(now.Add(-25 * time.Hour))
	stats.recordRequest(now.Add(-time.Hour))
	stats.recordRequest(now)
	finish := stats.beginRequest(now, false)

	total, recent, active := stats.snapshot(now)
	if total != 3 || recent != 2 || active != 1 {
		t.Fatalf("snapshot() = (%d, %d, %d), want (3, 2, 1)", total, recent, active)
	}
	finish()
	_, _, active = stats.snapshot(now)
	if active != 0 {
		t.Fatalf("active requests after completion = %d, want 0", active)
	}
}

func TestCountedRequestExcludesHealthAndMetrics(t *testing.T) {
	for _, path := range []string{"/server/healthz", "/healthz", "/api/v1/server/healthz", "/server/metrics", "/metrics/prometheus"} {
		if countedRequest(path) {
			t.Errorf("countedRequest(%q) = true, want false", path)
		}
	}
	for _, path := range []string{"/", "/api/v1/projects", "/assets/app.js"} {
		if !countedRequest(path) {
			t.Errorf("countedRequest(%q) = false, want true", path)
		}
	}
}

func TestAPIMetricEndpointOmitsRecordIdentifiersAndQueries(t *testing.T) {
	for _, test := range []struct {
		method string
		path   string
		want   string
	}{
		{http.MethodGet, "/api/v1/projects/923/builds?token=private", "GET /api/v1/projects"},
		{http.MethodPost, "/api/graphql", "POST /api/graphql"},
	} {
		if got := apiMetricEndpoint(test.method, test.path); got != test.want {
			t.Errorf("apiMetricEndpoint(%q, %q) = %q, want %q", test.method, test.path, got, test.want)
		}
	}
}

func TestRequestStatsFlushesClusterDeltasAndReloadsPersistedWindow(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Date(2026, 11, 26, 12, 30, 0, 0, time.UTC)
	first := &publicRequestStats{}
	second := &publicRequestStats{}
	if err := first.loadPersisted(context.Background(), db, now); err != nil {
		t.Fatalf("load first node stats: %v", err)
	}
	if err := second.loadPersisted(context.Background(), db, now); err != nil {
		t.Fatalf("load second node stats: %v", err)
	}
	first.recordRequest(now)
	second.recordRequest(now)
	if err := first.refreshAndPersist(context.Background(), db, now); err != nil {
		t.Fatalf("persist first node stats: %v", err)
	}
	if err := second.refreshAndPersist(context.Background(), db, now); err != nil {
		t.Fatalf("persist second node stats: %v", err)
	}
	third := &publicRequestStats{}
	if err := third.loadPersisted(context.Background(), db, now); err != nil {
		t.Fatalf("reload persisted stats: %v", err)
	}
	total, recent, active := third.snapshot(now)
	if total != 2 || recent != 2 || active != 0 {
		t.Fatalf("reloaded snapshot() = (%d, %d, %d), want (2, 2, 0)", total, recent, active)
	}
}
