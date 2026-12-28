package metrics

import (
	"strings"
	"testing"
	"time"
)

func TestPrometheusExporterHonorsSystemAndRuntimeOptions(t *testing.T) {
	exporter := NewPrometheusExporter(NewCollector())
	exporter.SetOptions(false, false)
	output := exporter.Export()
	if strings.Contains(output, "tachyonci_system_") || strings.Contains(output, "go_goroutines") {
		t.Fatalf("disabled system/runtime metrics were exported:\n%s", output)
	}
	if !strings.Contains(output, "tachyonci_builds_total") {
		t.Fatal("business metrics disappeared when system/runtime metrics were disabled")
	}

	exporter.SetOptions(false, true)
	output = exporter.Export()
	if strings.Contains(output, "tachyonci_system_") || !strings.Contains(output, "go_goroutines") {
		t.Fatalf("runtime-only metric selection was not applied:\n%s", output)
	}
}

func TestPrometheusExporterIncludesSQLiteWriteMetrics(t *testing.T) {
	RecordDatabaseWrite(1500*time.Millisecond, 2)
	output := NewPrometheusExporter(NewCollector()).Export()
	for _, expected := range []string{
		"tachyonci_db_busy_total 2",
		"tachyonci_db_write_wait_seconds_bucket{le=\"2.5\"} 1",
		"tachyonci_db_write_wait_seconds_bucket{le=\"+Inf\"} 1",
		"tachyonci_db_write_wait_seconds_sum 1.5",
		"tachyonci_db_write_wait_seconds_count 1",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("Prometheus export is missing %q:\n%s", expected, output)
		}
	}
}

func TestPrometheusExporterIncludesSyslogDropCounter(t *testing.T) {
	exporter := NewPrometheusExporter(NewCollector())
	exporter.SetSyslogDroppedCounter(func() uint64 { return 7 })
	if output := exporter.Export(); !strings.Contains(output, "tachyonci_syslog_dropped_events_total 7") {
		t.Fatalf("syslog drop counter missing from metrics output:\n%s", output)
	}
}

func TestPrometheusExporterOmitsUserIdentifierLabels(t *testing.T) {
	collector := NewCollector()
	collector.RecordUserActivity(42, 3, 12.5, 2048)
	exporter := NewPrometheusExporter(collector)
	output := exporter.Export()
	if strings.Contains(output, "user_id=") || strings.Contains(output, "tachyonci_user_builds_total") || strings.Contains(output, "tachyonci_user_storage_bytes") {
		t.Fatalf("high-cardinality user metrics were exposed:\n%s", output)
	}
	if strings.Count(output, "\ntachyonci_api_requests_total ") != 1 {
		t.Fatalf("API request counter should be emitted once:\n%s", output)
	}
}
