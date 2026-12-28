package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
)

func TestAdminStatusAPIRequiresAdminAndOmitsSensitiveHealthData(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.healthState.set(runtimeHealthSnapshot{Database: "ok", Cache: "error", Disk: "ok", Scheduler: "ok"})

	unauthorized := httptest.NewRecorder()
	srv.handleAdminStatusAPI(unauthorized, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/status", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status response = %d %s", unauthorized.Code, unauthorized.Body.String())
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/status", nil)
	request = request.WithContext(admin.WithContext(context.Background(), &admin.Account{ID: 1, Username: "operator"}))
	response := httptest.NewRecorder()
	srv.handleAdminStatusAPI(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("admin status response = %d %s", response.Code, response.Body.String())
	}
	var body struct {
		Data struct {
			Version       string             `json:"version"`
			StartedAt     time.Time          `json:"started_at"`
			UptimeSeconds int64              `json:"uptime_seconds"`
			Health        string             `json:"health"`
			Checks        []adminStatusCheck `json:"checks"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data.StartedAt.IsZero() || body.Data.Version == "" || body.Data.Health != "error" || len(body.Data.Checks) != 4 {
		t.Fatalf("status data = %+v", body.Data)
	}
	for _, check := range body.Data.Checks {
		if check.Code == "" || check.Status == "" {
			t.Fatalf("status check missing stable fields: %+v", check)
		}
	}
	for _, forbidden := range []string{"operator", "CONFIG_DIR", "127.0.0.1", "password"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Fatalf("status response exposed %q: %s", forbidden, response.Body.String())
		}
	}
}

func TestAdminStatsAPIReturnsAggregateRuntimeAndCapabilityCounts(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.requestStats.recordRequest(time.Now())
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/stats", nil)
	request = request.WithContext(admin.WithContext(context.Background(), &admin.Account{ID: 1, Username: "operator"}))
	response := httptest.NewRecorder()
	srv.handleAdminStatsAPI(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("stats response = %d %s", response.Code, response.Body.String())
	}
	var body struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"interval_timestamp", "interval_seconds", "requests_total", "requests_per_second", "active_requests", "goroutines", "memory_bytes", "database_connections", "users_total", "organizations_total", "resources_total"} {
		if _, ok := body.Data[field]; !ok {
			t.Errorf("stats response omitted %q: %s", field, response.Body.String())
		}
	}
	if body.Data["requests_total"] == nil || body.Data["users_total"] == nil {
		t.Fatalf("supported stats were null: %s", response.Body.String())
	}
	if body.Data["organizations_total"] != nil || body.Data["resources_total"] == nil {
		t.Fatalf("aggregate capability stats = %s", response.Body.String())
	}
}

func TestAdminOverviewReadsAccountCountFromOwnerStore(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	for _, definition := range adminSectionDefinitions {
		if definition.Path != "/admins" {
			continue
		}
		entries := definition.Entries(srv)
		if len(entries) == 0 || entries[0].Name != "Server administrator accounts" || entries[0].Value == "Unavailable" {
			t.Fatalf("admin overview count = %+v, want a count from the owner store", entries)
		}
		return
	}
	t.Fatal("administrator overview section is not registered")
}
