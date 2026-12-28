package metrics

import (
	"context"
	"strings"
	"testing"
	"time"
)

func newMetricsTestCollector() *Collector {
	return &Collector{
		systemMetrics:   &SystemMetrics{},
		buildMetrics:    &BuildMetrics{},
		nodeMetrics:     &NodeMetrics{},
		userMetrics:     &UserMetrics{APIRequestsByUser: make(map[int]int64), ResourceUsageByUser: make(map[int]*ResourceUsage)},
		securityMetrics: &SecurityMetrics{},
		apiMetrics:      &APIMetrics{RequestsByEndpoint: make(map[string]int64), RequestsByStatus: make(map[int]int64)},
	}
}

func TestCollectorRecordsBuildNodeUserSecurityAndAPIActivity(t *testing.T) {
	c := newMetricsTestCollector()
	c.RecordBuildQueued()
	c.RecordBuildStarted()
	c.RecordBuildCompleted(true, 3*time.Second, time.Second)
	c.RecordBuildQueued()
	c.RecordBuildStarted()
	c.RecordBuildCompleted(false, 5*time.Second, 2*time.Second)
	c.RecordBuildCancelled()
	c.RecordNodeStatus(5, 3, 1, 1)
	c.RecordNodeCapacity(16, 64*1024)
	c.RecordNodeUsage(4.5, 8192)
	c.RecordUserActivity(7, 2, 12.5, 4096)
	c.RecordSecurityScan(1, 2, 3, 4, 1, 2, 5)
	c.RecordAPIRequest("/api/v1/builds", httpStatusOK, 250*time.Millisecond)
	c.RecordAPIRequest("/api/v1/builds", 500, 750*time.Millisecond)

	if got := c.GetBuildMetrics(); got.BuildsTotal != 2 || got.BuildsSuccess != 1 || got.BuildsFailed != 1 || got.BuildsCancelled != 1 || got.BuildDurationCount != 2 {
		t.Fatalf("build metrics = %+v", got)
	}
	if got := c.GetNodeMetrics(); got.NodesTotal != 5 || got.NodesOnline != 3 || got.NodeCapacityCPU != 16 || got.NodeUsageMemory != 8192 {
		t.Fatalf("node metrics = %+v", got)
	}
	users := c.GetUserMetrics()
	if usage := users.ResourceUsageByUser[7]; usage == nil || usage.BuildsTotal != 2 || usage.StorageBytes != 4096 {
		t.Fatalf("user metrics = %+v", users)
	}
	if got := c.GetSecurityMetrics(); got.ScansTotal != 1 || got.VulnerabilitiesTotal != 10 || got.SecretsFound != 1 {
		t.Fatalf("security metrics = %+v", got)
	}
	api := c.GetAPIMetrics()
	if api.RequestsTotal != 2 || api.ErrorsTotal != 1 || api.RequestsByEndpoint["/api/v1/builds"] != 2 || api.RequestsByStatus[500] != 1 {
		t.Fatalf("API metrics = %+v", api)
	}
	api.RequestsByEndpoint["mutated-copy"] = 1
	if c.GetAPIMetrics().RequestsByEndpoint["mutated-copy"] != 0 {
		t.Fatal("GetAPIMetrics() exposed its internal map")
	}
	users.ResourceUsageByUser[7].BuildsTotal = 999
	if c.GetUserMetrics().ResourceUsageByUser[7].BuildsTotal != 2 {
		t.Fatal("GetUserMetrics() exposed its internal resource records")
	}
}

const httpStatusOK = 200

func TestCollectorRuntimeSamplerStopsWithContext(t *testing.T) {
	collector := NewCollector()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); collector.Run(ctx) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("collector sampler did not stop after context cancellation")
	}
}

func TestPrometheusExporterEscapesLabelsAndExportsCurrentMetrics(t *testing.T) {
	c := newMetricsTestCollector()
	c.RecordAPIRequest("/api/\"quoted\"\nroute", 200, time.Second)
	c.RecordSecurityScan(1, 0, 0, 0, 0, 0, 0)
	c.RecordContactBlocked("honeypot")
	c.RecordContactBlocked("unbounded-client-value")
	output := NewPrometheusExporter(c).Export()
	for _, want := range []string{
		"tachyonci_system_cpu_usage_percent",
		"tachyonci_security_scans_total",
		`contact_blocked_total{reason="honeypot"} 1`,
		`endpoint="/api/\"quoted\"\nroute"`,
		"tachyonci_api_requests_by_status{status=\"200\"} 1",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("exported metrics missing %q", want)
		}
	}
	snapshot := NewPrometheusExporter(c).GetSnapshot()
	if snapshot == nil || snapshot.APIMetrics.RequestsTotal != 1 || snapshot.SecurityMetrics.ScansTotal != 1 {
		t.Fatalf("GetSnapshot() = %+v", snapshot)
	}
}
