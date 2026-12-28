package server

import (
	"testing"
	"time"
)

func TestGraphQLHealthResponseMapsRuntimeHealthChecksAndStats(t *testing.T) {
	checkedAt := time.Date(2026, time.December, 19, 12, 30, 0, 0, time.UTC)
	response := HealthResponse{
		Project: HealthProject{Name: "TachyonCI"}, Status: "degraded", Version: "1.2.3",
		GoVersion: "go1.27.5", Timestamp: checkedAt, PublicIPs: HealthPublicIPs{IPv4: "192.0.2.1", LastChecked: &checkedAt},
		Build:   HealthBuild{Commit: "abc1234", Date: "2026-12-19T00:00:00Z"},
		Cluster: HealthCluster{Enabled: true, Status: "connected", NodeCount: 2},
		Features: HealthFeatures{
			Tor: HealthTor{Enabled: true, State: "running", Status: "healthy"},
			I2P: HealthI2P{Enabled: true, Provider: "sam"}, GeoIP: "active",
			Cache: HealthFallback{Fallback: true}, Database: &HealthFallback{Fallback: true},
		},
		Checks: HealthChecks{
			Database: "degraded", Cache: "error", Disk: "ok", Scheduler: "ok", Cluster: "degraded",
			Datasets: []HealthDataset{{Key: "geoip", Status: "degraded", Label: "Dataset unavailable"}},
		},
		Stats: HealthStats{RequestsTotal: 9000000000, Requests24h: 42, ActiveConns: 3},
		Maintenance: &HealthMaintenanceInfo{
			Reason: "backup_restore", Message: "Backup restoration is in progress.", Since: checkedAt,
			SelfHealing: HealthSelfHealingInfo{Attempts: 2, Enabled: true, LastAttempt: &checkedAt},
		},
	}
	got := graphQLHealthResponse(response)
	if got.Status != "degraded" || got.Version != response.Version || got.Timestamp != checkedAt.Format(time.RFC3339Nano) {
		t.Fatalf("GraphQL health metadata = %+v", got)
	}
	if got.Features == nil || got.Features.Database == nil || !got.Features.Database.Fallback || !got.Features.Cache.Fallback {
		t.Fatalf("GraphQL health fallback features = %+v", got.Features)
	}
	if len(got.Checks) != 6 || got.Checks[0].Name != "database" || got.Checks[0].Status != "degraded" || got.Checks[5].Message != "Dataset unavailable" {
		t.Fatalf("GraphQL health checks = %+v", got.Checks)
	}
	if len(got.Stats) != 3 || got.Stats[0].Value != 9000000000 || got.Stats[2].Value != 3 {
		t.Fatalf("GraphQL health stats = %+v", got.Stats)
	}
	if got.Maintenance == nil || got.Maintenance.Reason != "backup_restore" || got.Maintenance.SelfHealing.Attempts != 2 || got.Maintenance.SelfHealing.LastAttempt == nil || *got.Maintenance.SelfHealing.LastAttempt != checkedAt.Format(time.RFC3339Nano) {
		t.Fatalf("GraphQL health maintenance = %+v", got.Maintenance)
	}
}
