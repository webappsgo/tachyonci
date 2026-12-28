package server

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/node"
	servermetrics "github.com/webappsgo/tachyonci/src/server/metrics"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestClusterHeartbeatMetricsIncludesCollectedCPUAndSystemValues(t *testing.T) {
	got := clusterHeartbeatMetrics(&servermetrics.SystemMetrics{
		CPUUsagePercent: 42.5, MemoryUsageBytes: 1024, MemoryTotalBytes: 4096,
		DiskUsageBytes: 2048, DiskTotalBytes: 8192,
	})
	for key, want := range map[string]any{
		"cpu_percent": float64(42.5), "memory_used_bytes": uint64(1024),
		"memory_total_bytes": uint64(4096), "disk_used_bytes": uint64(2048),
		"disk_total_bytes": uint64(8192),
	} {
		if got[key] != want {
			t.Errorf("heartbeat metric %q = %#v, want %#v", key, got[key], want)
		}
	}
}

func TestClusterHeartbeatMetricsKeepsUnavailableValuesNil(t *testing.T) {
	got := clusterHeartbeatMetrics(nil)
	for _, key := range []string{"cpu_percent", "memory_used_bytes", "memory_total_bytes", "disk_used_bytes", "disk_total_bytes"} {
		if got[key] != nil {
			t.Errorf("unavailable heartbeat metric %q = %#v, want nil", key, got[key])
		}
	}
}

func TestFormatNodeUptime(t *testing.T) {
	if got := formatNodeUptime(3661); got != "1h1m1s" {
		t.Fatalf("formatNodeUptime(3661) = %q, want 1h1m1s", got)
	}
	if got := formatNodeUptime(-1); got != "" {
		t.Fatalf("formatNodeUptime(-1) = %q, want empty", got)
	}
}

func TestPrimaryTracksLiveClusterSecretVersionDriftUntilNodeCatchesUp(t *testing.T) {
	now := time.Now().UTC()
	server := &Server{}
	current := map[string]int{"installation_secret": 2, "cookie_signing_key": 3, "csrf_token_secret": 4}
	lagging := &node.Node{
		ID: "lagging-node", Status: "healthy", LastHeartbeat: now,
		InstallationSecretVersion: 1, CookieSigningKeyVersion: 2, CSRFTokenSecretVersion: 3,
	}
	server.logClusterSecretVersionDrift([]*node.Node{lagging}, current, now)
	if len(server.clusterSecretDrifts) != 3 {
		t.Fatalf("active drift count = %d, want one entry for each lagging secret", len(server.clusterSecretDrifts))
	}
	server.logClusterSecretVersionDrift([]*node.Node{lagging}, current, now.Add(time.Minute))
	if len(server.clusterSecretDrifts) != 3 {
		t.Fatalf("repeated drift count = %d, want unchanged state", len(server.clusterSecretDrifts))
	}
	lagging.InstallationSecretVersion = current["installation_secret"]
	lagging.CookieSigningKeyVersion = current["cookie_signing_key"]
	lagging.CSRFTokenSecretVersion = current["csrf_token_secret"]
	server.logClusterSecretVersionDrift([]*node.Node{lagging}, current, now.Add(2*time.Minute))
	if len(server.clusterSecretDrifts) != 0 {
		t.Fatalf("resolved drift count = %d, want all drift state cleared", len(server.clusterSecretDrifts))
	}
}

func TestClusterHeartbeatRefreshesLoadedSecretStateBeforeReportingVersions(t *testing.T) {
	ctx := context.Background()
	t.Setenv("CONFIG_DIR", t.TempDir())
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	secrets, _, err := db.InitializeGeneratedAppSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := users.NewAuthManager("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	auth.SetSessionDatabase(db)
	auth.SetCookieSigningKey(secrets["cookie_signing_key"])
	adminSessions, err := admin.NewSessionManager("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	adminSessions.SetDatabase(db)
	adminSessions.SetCookieSigningKey(secrets["cookie_signing_key"])
	server := &Server{
		db: db, config: &config.Config{}, authManager: auth, adminSessions: adminSessions,
		installationSecret:    []byte("00000000000000000000000000000000"),
		clusterSecretVersions: map[string]int{"installation_secret": 0, "cookie_signing_key": 0, "csrf_token_secret": 0},
	}
	current, found, err := db.GetAppSecretRecord(ctx, "installation_secret")
	if err != nil || !found {
		t.Fatalf("GetAppSecretRecord(installation_secret) = (%t, %v)", found, err)
	}
	if _, err := db.RotateAppSecret(ctx, "installation_secret", 32, current.Version, 7*24*time.Hour, "test", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := server.refreshClusterSecretVersions(ctx); err != nil {
		t.Fatalf("refreshClusterSecretVersions() = %v", err)
	}
	loadedVersion, err := server.clusterSecretVersion("installation_secret")
	if err != nil || loadedVersion != int(current.Version+1) {
		t.Fatalf("loaded installation secret version = (%d, %v), want %d", loadedVersion, err, current.Version+1)
	}
	if got := string(server.currentInstallationSecret()); got == "00000000000000000000000000000000" {
		t.Fatal("installation secret reload left the stale key in memory")
	}
	for _, name := range []string{"cookie_signing_key", "csrf_token_secret"} {
		if _, err := server.clusterSecretVersion(name); err != nil {
			t.Errorf("loaded %s version unavailable after refresh: %v", name, err)
		}
	}
}
