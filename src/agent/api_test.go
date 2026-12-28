package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const testToken = "adm_abcdefghijklmnopqrstuvwxyz123456"

func TestAgentTokenAndRoute(t *testing.T) {
	cfg := defaultAgentConfig()
	cfg.Auth.Token = testToken
	route, err := agentRoute(cfg)
	if err != nil || route != "/server/administration/agents" {
		t.Fatalf("agentRoute() = %q, %v", route, err)
	}
	cfg.Auth.Token = "ci_abcdefghijklmnopqrstuvwxyz123456"
	if _, err := agentRoute(cfg); err == nil {
		t.Fatal("agentRoute accepted a cluster-node token")
	}
	cfg.Auth.Token = "org_abcdefghijklmnopqrstuvwxyz123456"
	if _, err := agentRoute(cfg); err == nil {
		t.Fatal("org token without an organization slug was accepted")
	}
}

func TestAPIDiscoverAndDownload(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/autodiscover":
			if r.Method != http.MethodGet {
				t.Errorf("discover method = %s", r.Method)
			}
			_, _ = w.Write([]byte(`{"ok":true,"data":{"primary":"https://primary.example","cluster":{"nodes":["https://node.example"]}}}`))
		case "/api/v1/server/administration/agents/agent/binaries/tachyonci-agent-linux-amd64":
			if r.Header.Get("Authorization") != "Bearer "+testToken {
				t.Error("download did not use bearer token")
			}
			_, _ = w.Write([]byte("binary"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	cfg := defaultAgentConfig()
	cfg.Auth.Token = testToken
	cfg.Server.Timeout = agentDuration(time.Second)
	client, err := newAPIClient(server.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	discovery, err := client.discover(context.Background())
	if err != nil || discovery.Primary != "https://primary.example" || len(discovery.Cluster.Nodes) != 1 {
		t.Fatalf("discover() = %+v, %v", discovery, err)
	}
	destination := filepath.Join(t.TempDir(), "agent")
	if err := client.download(context.Background(), "tachyonci-agent-linux-amd64", destination); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(destination)
	if err != nil || string(content) != "binary" {
		t.Fatalf("downloaded content = %q, %v", content, err)
	}
}

func TestAPIDiscoverRejectsUnsuccessfulEnvelope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":false,"data":{}}`))
	}))
	defer server.Close()
	cfg := defaultAgentConfig()
	cfg.Auth.Token = testToken
	client, err := newAPIClient(server.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.discover(context.Background()); err == nil {
		t.Fatal("discover accepted an unsuccessful envelope")
	}
}

func TestNormalizeServerURL(t *testing.T) {
	if _, err := normalizeServerURL("http://example.com"); err == nil {
		t.Fatal("non-local HTTP server was accepted")
	}
	got, err := normalizeServerURL("http://127.0.0.1:8080/")
	if err != nil || got != "http://127.0.0.1:8080" {
		t.Fatalf("normalizeServerURL() = %q, %v", got, err)
	}
}

func TestAPIRegisterHeartbeatAndReport(t *testing.T) {
	var received []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Errorf("unexpected authorization header")
		}
		received = append(received, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/api/v1/server/administration/agents/register":
			decoder := json.NewDecoder(r.Body)
			decoder.DisallowUnknownFields()
			var request AgentRegistration
			if err := decoder.Decode(&request); err != nil {
				t.Errorf("decode registration: %v", err)
			}
			if request.Hostname != "test-host" || request.DisplayName != "Test Agent" || request.IntervalSeconds != 30 {
				t.Errorf("unexpected registration payload: %+v", request)
			}
			_, _ = w.Write([]byte(`{"ok":true,"data":{"agent_id":"agent-1","name":"test-host","scope":"admin","server_time":"2026-01-01T00:00:00Z"}}`))
		case "/api/v1/server/administration/agents/heartbeat":
			decoder := json.NewDecoder(r.Body)
			decoder.DisallowUnknownFields()
			var request AgentHeartbeat
			if err := decoder.Decode(&request); err != nil {
				t.Errorf("decode heartbeat: %v", err)
			}
			if request.UptimeSeconds != 12 || request.IntervalSeconds != 30 || request.Version != "1.2.3" || request.UpdateAvailable != "1.3.0" || request.UpdateRequired != "1.2.0" {
				t.Errorf("unexpected heartbeat payload: %+v", request)
			}
			_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
		case "/api/v1/server/administration/agents/report":
			decoder := json.NewDecoder(r.Body)
			decoder.DisallowUnknownFields()
			var request AgentReport
			if err := decoder.Decode(&request); err != nil {
				t.Errorf("decode report: %v", err)
			}
			if len(request.Samples) != 1 {
				t.Errorf("report samples = %d, want 1", len(request.Samples))
			} else {
				sample := request.Samples[0]
				if sample.RecordedAt != "2026-01-01T00:00:00Z" || sample.CPUPercent != 12.5 || sample.CustomMetrics["queue_depth"] != 3 {
					t.Errorf("unexpected report sample: %+v", sample)
				}
			}
			_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
		}
	}))
	defer server.Close()
	cfg := defaultAgentConfig()
	cfg.Auth.Token = testToken
	cfg.Server.Timeout = agentDuration(time.Second)
	cfg.Collection.Interval = agentDuration(30 * time.Second)
	client, err := newAPIClient(server.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := client.register(context.Background(), IdentityConfig{Hostname: "test-host", DisplayName: "Test Agent"})
	if err != nil || identity.ID != "agent-1" {
		t.Fatalf("register() = %+v, %v", identity, err)
	}
	heartbeat := AgentHeartbeat{UptimeSeconds: 12, IntervalSeconds: 30, Version: "1.2.3", UpdateAvailable: "1.3.0", UpdateRequired: "1.2.0"}
	if err := client.heartbeat(context.Background(), heartbeat); err != nil {
		t.Fatal(err)
	}
	samples := []AgentReportSample{{
		RecordedAt: "2026-01-01T00:00:00Z", CPUPercent: 12.5,
		CustomMetrics: map[string]float64{"queue_depth": 3},
	}}
	if err := client.report(context.Background(), samples); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"POST /api/v1/server/administration/agents/register",
		"POST /api/v1/server/administration/agents/heartbeat",
		"POST /api/v1/server/administration/agents/report",
	}
	if len(received) != len(want) {
		t.Fatalf("got requests %v", received)
	}
	for i := range want {
		if received[i] != want[i] {
			t.Fatalf("request %d = %q, want %q", i, received[i], want[i])
		}
	}
}
