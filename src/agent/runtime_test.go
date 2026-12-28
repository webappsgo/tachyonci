package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAgentRegisterOnlyPersistsIdentityAndConfiguration(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" && r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"tachyonci"}}`))
			return
		}
		if r.URL.Path != "/api/v1/server/administration/agents/register" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"agent_id":"agent-123","name":"builder-a","scope":"admin"}}`))
	}))
	defer server.Close()

	cfg := defaultAgentConfig()
	cfg.Server.Primary = server.URL
	cfg.Auth.Token = testToken
	cfg.Identity.Hostname = "builder-host"
	cfg.Identity.DisplayName = "builder-a"
	cfg.Server.Timeout = agentDuration(time.Second)
	dataDir := t.TempDir()
	configPath := filepath.Join(t.TempDir(), "agent.yml")
	agent, err := newAgent(cfg, configPath, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.run(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if agent.state.AgentID != "agent-123" || agent.state.Name != "builder-a" || agent.state.Status != "connected" {
		t.Fatalf("registered state = %+v", agent.state)
	}
	if _, err := os.Stat(configPath); err != nil {
		t.Fatalf("registered agent configuration was not saved: %v", err)
	}
	stateData, err := os.ReadFile(filepath.Join(dataDir, "agent", "status.json"))
	if err != nil {
		t.Fatal(err)
	}
	var persisted runtimeState
	if err := json.Unmarshal(stateData, &persisted); err != nil || persisted.AgentID != "agent-123" {
		t.Fatalf("persisted state = %+v, error = %v", persisted, err)
	}
}

func TestAgentRunRequiresAResolvableServer(t *testing.T) {
	agent := &Agent{config: defaultAgentConfig()}
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	if err := agent.run(context.Background(), true); err == nil || !strings.Contains(err.Error(), "no server URL resolves") {
		t.Fatalf("agent run error = %v, want missing-server guidance", err)
	}
}

func TestAgentHeartbeatPayloadContainsContractFields(t *testing.T) {
	cfg := defaultAgentConfig()
	cfg.Collection.Interval = agentDuration(45 * time.Second)
	startedAt := time.Now().UTC().Add(-time.Minute)
	agent := &Agent{
		config:                cfg,
		state:                 runtimeState{StartedAt: startedAt},
		updateAvailable:       &UpdateState{Version: "1.3.0"},
		updateRequiredVersion: "1.2.0",
	}
	payload := agent.heartbeatPayload()
	if payload.UptimeSeconds < 60 || payload.UptimeSeconds > 61 || payload.IntervalSeconds != 45 || payload.Version == "" {
		t.Fatalf("heartbeat payload has incorrect runtime fields: %+v", payload)
	}
	if payload.UpdateAvailable != "1.3.0" || payload.UpdateRequired != "1.2.0" {
		t.Fatalf("heartbeat payload has incorrect update fields: %+v", payload)
	}
}

func TestHealthBufferIsBoundedAndPersists(t *testing.T) {
	buffer := newHealthBuffer(t.TempDir(), 2)
	for i := 1; i <= 3; i++ {
		if err := buffer.append(AgentHealth{AgentID: "agent", CheckedAt: time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC)}); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := buffer.pending()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].CheckedAt.Second() != 2 || entries[1].CheckedAt.Second() != 3 {
		t.Fatalf("unexpected buffered reports: %+v", entries)
	}
	if err := buffer.removeFirst(1); err != nil {
		t.Fatal(err)
	}
	entries, err = buffer.pending()
	if err != nil || len(entries) != 1 || entries[0].CheckedAt.Second() != 3 {
		t.Fatalf("after removal got %+v, %v", entries, err)
	}
}

func TestAgentFlushBufferSendsOldestSamplesInConfiguredBatches(t *testing.T) {
	reports := make(chan AgentReport, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/agents/report") {
			http.NotFound(w, r)
			return
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var report AgentReport
		if err := decoder.Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
		}
		reports <- report
		_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
	}))
	defer server.Close()

	agent, api := runtimeAgentForServer(t, server.URL)
	agent.config.Collection.Batch = 2
	for index := 1; index <= 3; index++ {
		recordedAt := time.Date(2026, 1, 1, 0, 0, index, 0, time.UTC)
		entry := AgentHealth{CheckedAt: recordedAt, Metrics: AgentMetrics{
			CPUPercent: float64(index), CollectedAt: recordedAt,
			Custom: map[string]float64{"sequence": float64(index)},
		}}
		if err := agent.buffer.append(entry); err != nil {
			t.Fatal(err)
		}
	}
	if err := agent.flushBuffer(context.Background(), api); err != nil {
		t.Fatalf("flushBuffer() error = %v", err)
	}
	first, second := <-reports, <-reports
	if len(first.Samples) != 2 || len(second.Samples) != 1 {
		t.Fatalf("report batch sizes = (%d, %d), want (2, 1)", len(first.Samples), len(second.Samples))
	}
	if first.Samples[0].RecordedAt != "2026-01-01T00:00:01Z" || first.Samples[1].RecordedAt != "2026-01-01T00:00:02Z" || second.Samples[0].RecordedAt != "2026-01-01T00:00:03Z" {
		t.Fatalf("report samples were not sent oldest first: %#v / %#v", first.Samples, second.Samples)
	}
	if first.Samples[0].CustomMetrics["sequence"] != 1 || first.Samples[1].CustomMetrics["sequence"] != 2 || second.Samples[0].CustomMetrics["sequence"] != 3 {
		t.Fatalf("report custom metrics lost sample order: %#v / %#v", first.Samples, second.Samples)
	}
	if entries, err := agent.buffer.pending(); err != nil || len(entries) != 0 {
		t.Fatalf("pending samples after flush = %d, error = %v", len(entries), err)
	}
}

func TestAgentStateAndServerCandidateNormalization(t *testing.T) {
	dataDir := t.TempDir()
	stateDir := filepath.Join(dataDir, "agent")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(runtimeState{AgentID: "agent-1", Name: "builder", Status: "connected"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "status.json"), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := defaultAgentConfig()
	cfg.Server.Primary = "https://server.example/"
	cfg.Server.Cluster = []string{"https://node.example/", "https://server.example", "http://not-local.example"}
	agent, err := newAgent(cfg, "", dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if agent.state.AgentID != "agent-1" || agent.state.Status != "starting" {
		t.Fatalf("loaded state = %+v", agent.state)
	}
	want := []string{"https://server.example", "https://node.example"}
	got := agent.serverCandidates()
	if len(got) != len(want) {
		t.Fatalf("serverCandidates() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("serverCandidates() = %v, want %v", got, want)
		}
	}
	if err := agent.saveState(); err != nil {
		t.Fatal(err)
	}
}

func TestAgentApplyDiscoveryFiltersInvalidURLs(t *testing.T) {
	agent := &Agent{config: defaultAgentConfig()}
	discovery := Discovery{Primary: "https://primary.example/"}
	discovery.Cluster.Nodes = []string{"https://node.example/", "http://remote.example"}
	agent.applyDiscovery(discovery)
	if agent.config.Server.Primary != "https://primary.example" {
		t.Fatalf("primary = %q", agent.config.Server.Primary)
	}
	if len(agent.config.Server.Cluster) != 1 || agent.config.Server.Cluster[0] != "https://node.example" {
		t.Fatalf("cluster = %v", agent.config.Server.Cluster)
	}
}

func TestVerifyChecksumAndVersionOrdering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.update.tmp")
	content := []byte("signed release bytes")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	if err := verifyChecksum(path, hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	if err := verifyChecksum(path, "invalid"); err == nil {
		t.Fatal("checksum mismatch was accepted")
	}
	if compareVersions("1.10.0", "1.9.9") <= 0 || compareVersions("v2.0.0", "1.99.0") <= 0 || compareVersions("1.2.0", "1.2.0") != 0 {
		t.Fatal("version ordering is incorrect")
	}
}

func TestAgentBuildDate(t *testing.T) {
	if got := agentBuildDate("1700000000"); got != "2023-11-14T22:13:20Z" {
		t.Fatalf("agentBuildDate(valid) = %q", got)
	}
	for _, value := range []string{"0", "invalid"} {
		if got := agentBuildDate(value); got != "N/A" {
			t.Errorf("agentBuildDate(%q) = %q, want N/A", value, got)
		}
	}
}

func newAgentRuntimeServer(t *testing.T) (*httptest.Server, <-chan struct{}) {
	t.Helper()
	heartbeats := make(chan struct{}, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agents/register"):
			_, _ = w.Write([]byte(`{"ok":true,"data":{"agent_id":"agent-runtime","name":"runtime-agent"}}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agents/heartbeat"):
			heartbeats <- struct{}{}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agents/report"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/autodiscover":
			_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server, heartbeats
}

func runtimeAgentForServer(t *testing.T, serverURL string) (*Agent, *APIClient) {
	t.Helper()
	cfg := defaultAgentConfig()
	cfg.Server.Primary = serverURL
	cfg.Auth.Token = testToken
	cfg.Server.Timeout = agentDuration(time.Second)
	cfg.Server.Retry = 0
	cfg.Identity.DisplayName = "runtime-agent"
	dataDir := t.TempDir()
	api, err := newAPIClient(serverURL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &Agent{config: cfg, dataDir: dataDir, state: runtimeState{Status: "connected", StartedAt: time.Now().UTC()}, buffer: newHealthBuffer(dataDir, cfg.Collection.Buffer)}, api
}

func TestAgentMonitorStopsCleanlyAfterParentCancellation(t *testing.T) {
	server, heartbeats := newAgentRuntimeServer(t)
	agent, api := runtimeAgentForServer(t, server.URL)
	agent.config.Health.Enabled = false
	agent.config.Health.Interval = agentDuration(time.Hour)
	agent.config.Collection.Interval = agentDuration(time.Hour)
	agent.config.Update.CheckInterval = agentDuration(time.Hour)
	agent.config.Server.ReconnectDelay = agentDuration(time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- agent.monitor(ctx, api) }()
	select {
	case <-heartbeats:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("agent did not send its startup heartbeat")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil || agent.state.Status != "stopped" {
			t.Fatalf("monitor() = %v, status = %q", err, agent.state.Status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("monitor() did not stop after context cancellation")
	}
}

func TestAgentFlushBufferAndFailoverUseConfiguredServer(t *testing.T) {
	server, _ := newAgentRuntimeServer(t)
	agent, api := runtimeAgentForServer(t, server.URL)
	agent.config.Collection.Batch = 1
	for i := 0; i < 2; i++ {
		if err := agent.buffer.append(AgentHealth{AgentID: "agent-runtime", CheckedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := agent.flushBuffer(context.Background(), api); err != nil {
		t.Fatalf("flushBuffer() error = %v", err)
	}
	if entries, err := agent.buffer.pending(); err != nil || len(entries) != 0 {
		t.Fatalf("pending reports after flush = %d, error = %v", len(entries), err)
	}
	var active *APIClient
	if err := agent.failover(context.Background(), &active); err != nil {
		t.Fatalf("failover() error = %v", err)
	}
	if active == nil || active.baseURL != server.URL || agent.state.AgentID != "agent-runtime" || agent.state.Status != "connected" {
		t.Fatalf("failover state = %+v, active = %+v", agent.state, active)
	}
	previous, err := newAPIClient("http://127.0.0.1:9", agent.config)
	if err != nil {
		t.Fatal(err)
	}
	active = previous
	if err := agent.tryPrimary(context.Background(), &active); err != nil || active.baseURL != server.URL {
		t.Fatalf("tryPrimary() = (%v, active=%+v)", err, active)
	}
}
