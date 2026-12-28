package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/blocklist"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestHealthChecksEmitConfiguredBlocklistDatasetsAfterCoreChecks(t *testing.T) {
	checks := HealthChecks{
		Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok",
		Datasets: []HealthDataset{{Key: "blocklist_firehol_level1", Status: "degraded"}, {Key: "blocklist_office", Status: "error"}},
	}
	data, err := json.Marshal(checks)
	if err != nil {
		t.Fatal(err)
	}
	encoded := string(data)
	for _, fragment := range []string{`"database":"ok"`, `"blocklist_firehol_level1":"degraded"`, `"blocklist_office":"error"`} {
		if !strings.Contains(encoded, fragment) {
			t.Errorf("checks JSON %s does not contain %s", encoded, fragment)
		}
	}
	if strings.Index(encoded, `"blocklist_firehol_level1"`) < strings.Index(encoded, `"scheduler"`) {
		t.Fatalf("dataset checks precede core checks: %s", encoded)
	}
}

func TestRuntimeHealthStateSetSchedulerPreservesOtherChecks(t *testing.T) {
	state := newRuntimeHealthState()
	state.setScheduler("error")
	got := state.get()
	if got.Scheduler != "error" || got.Database != "ok" || got.Cache != "ok" || got.Disk != "ok" {
		t.Fatalf("health snapshot after scheduler update = %+v", got)
	}
	state.setScheduler("ok")
	if got := state.get(); got.Scheduler != "ok" {
		t.Fatalf("scheduler health after recovery = %q", got.Scheduler)
	}
}

func TestBlocklistHealthDatasetsOmitDisabledSourcesAndFeature(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{Blocklists: config.BlocklistsConfig{Enabled: true, ExtraSources: []blocklist.Source{
		{ID: "enabled_feed", Type: "ip", URL: "https://feeds.example.test/active", Enabled: true},
		{ID: "disabled_feed", Type: "ip", URL: "https://feeds.example.test/disabled", Enabled: false},
	}}}}}
	checks := server.blocklistHealthDatasets("en")
	if len(checks) != 2 || checks[0].Key != "blocklist_firehol_level1" || checks[1].Key != "blocklist_enabled_feed" || checks[1].Status != "error" {
		t.Fatalf("enabled blocklist checks = %+v", checks)
	}
	server.config.Server.Blocklists.Enabled = false
	if checks := server.blocklistHealthDatasets("en"); checks != nil {
		t.Fatalf("disabled blocklist checks = %+v, want omitted", checks)
	}
}

func TestCVEDatasetHealthRegistersEnabledDataOnly(t *testing.T) {
	t.Setenv("DATA_DIR", t.TempDir())
	server := &Server{config: &config.Config{Server: config.ServerSettings{Data: config.DataConfig{
		Trivy: config.TrivyDataConfig{Enabled: true},
	}}}}
	checks := server.cveHealthDatasets("en")
	if len(checks) != 2 || checks[0].Key != "cve_nvd" || checks[0].Status != "error" || checks[1].Key != "trivy_db" || checks[1].Status != "error" {
		t.Fatalf("enabled CVE dataset checks = %+v", checks)
	}
	server.config.Server.Data.Trivy.Enabled = false
	checks = server.cveHealthDatasets("en")
	if len(checks) != 1 || checks[0].Key != "cve_nvd" {
		t.Fatalf("disabled Trivy dataset checks = %+v", checks)
	}
}
