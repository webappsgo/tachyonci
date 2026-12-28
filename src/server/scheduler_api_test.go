package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/scheduler"
)

func TestAdminSchedulerAPIReadsUpdatesAndRejectsInvalidActions(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, err := scheduler.NewWithDatabase(db, scheduler.Options{
		NodeID: "scheduler-api-test",
		RecordFailureAudit: func(_ context.Context, action string, task scheduler.Task, taskErr error) error {
			t.Errorf("unexpected scheduler failure audit %s for %s: %v", action, task.Name, taskErr)
			return nil
		},
		Tasks: []scheduler.Task{{ID: "token_cleanup", Name: "Token cleanup", Schedule: "@hourly", Enabled: true, Skippable: true, Run: func(context.Context) error { return nil }}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", serverTempDir(t))
	srv := &Server{
		config:    &config.Config{Server: config.ServerSettings{AdminPath: "administration", APIVersion: "v1"}},
		db:        db,
		scheduler: jobs,
	}
	base := "/api/v1/server/administration/scheduler"
	request := func(method, suffix, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, base+suffix, strings.NewReader(body))
		rec := httptest.NewRecorder()
		srv.handleAdminSchedulerAPI(rec, req)
		return rec
	}

	if got := request(http.MethodGet, "", ""); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "token_cleanup") {
		t.Fatalf("GET scheduler = %d, body=%q", got.Code, got.Body.String())
	}
	if got := request(http.MethodGet, "/token_cleanup", ""); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "token_cleanup") || strings.Contains(got.Body.String(), "history") {
		t.Fatalf("GET scheduler task = %d, body=%q", got.Code, got.Body.String())
	}
	for _, startedAt := range []int64{1000, 2000, 3000} {
		if _, err := db.Exec(ctx, `INSERT INTO scheduler_history (task_id,started_at,status) VALUES (?,?,?)`, "token_cleanup", startedAt, "success"); err != nil {
			t.Fatal(err)
		}
	}
	history := request(http.MethodGet, "/token_cleanup/history?limit=1&offset=1", "")
	if history.Code != http.StatusOK {
		t.Fatalf("GET scheduler history = %d, body=%q", history.Code, history.Body.String())
	}
	var historyResponse struct {
		OK   bool `json:"ok"`
		Data struct {
			History []scheduler.RunHistory `json:"history"`
			Limit   int                    `json:"limit"`
			Offset  int                    `json:"offset"`
			Total   int                    `json:"total"`
		} `json:"data"`
	}
	if err := json.Unmarshal(history.Body.Bytes(), &historyResponse); err != nil {
		t.Fatal(err)
	}
	if !historyResponse.OK || len(historyResponse.Data.History) != 1 || historyResponse.Data.History[0].StartedAt.Unix() != 2000 || historyResponse.Data.Limit != 1 || historyResponse.Data.Offset != 1 || historyResponse.Data.Total != 3 {
		t.Fatalf("paginated scheduler history = %+v, body=%s", historyResponse, history.Body.String())
	}
	for _, suffix := range []string{"/token_cleanup/history?limit=0", "/token_cleanup/history?offset=-1"} {
		if got := request(http.MethodGet, suffix, ""); got.Code != http.StatusBadRequest {
			t.Errorf("GET invalid scheduler history %s = %d, body=%q", suffix, got.Code, got.Body.String())
		}
	}
	if got := request(http.MethodGet, "/missing/history", ""); got.Code != http.StatusNotFound {
		t.Errorf("GET unknown scheduler history = %d, want 404", got.Code)
	}
	if got := request(http.MethodGet, "/missing", ""); got.Code != http.StatusNotFound {
		t.Fatalf("GET unknown scheduler task = %d, want 404", got.Code)
	}
	for _, body := range []string{`{"unknown":true}`, `{"enabled":false} {}`, `not-json`} {
		if got := request(http.MethodPatch, "/token_cleanup", body); got.Code != http.StatusBadRequest {
			t.Errorf("PATCH invalid body %q = %d, body=%q", body, got.Code, got.Body.String())
		}
	}
	if got := request(http.MethodPatch, "/token_cleanup", `{"schedule":"@daily","enabled":false}`); got.Code != http.StatusOK {
		t.Fatalf("PATCH scheduler task = %d, body=%q", got.Code, got.Body.String())
	}
	if state, ok := jobs.State("token_cleanup"); !ok || state.Schedule != "@daily" || state.Enabled {
		t.Fatalf("updated task state = %+v, %v", state, ok)
	}
	if got := request(http.MethodPost, "/token_cleanup/enable", ""); got.Code != http.StatusOK {
		t.Fatalf("POST enable task = %d, body=%q", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, "/token_cleanup/disable", ""); got.Code != http.StatusOK {
		t.Fatalf("POST disable task = %d, body=%q", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, "/token_cleanup/run", ""); got.Code != http.StatusConflict {
		t.Fatalf("POST run stopped scheduler = %d, body=%q", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, "/token_cleanup/unknown", ""); got.Code != http.StatusNotFound {
		t.Fatalf("POST unknown action = %d, want 404", got.Code)
	}

	unavailable := &Server{config: srv.config}
	req := httptest.NewRequest(http.MethodGet, base, nil)
	rec := httptest.NewRecorder()
	unavailable.handleAdminSchedulerAPI(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable scheduler API = %d, want 503", rec.Code)
	}
}

func TestSchedulerAPIUsesExplicitOperatorRouteRegistryEntries(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	base := "/api/v1/server/" + srv.config.Server.AdminPath + "/scheduler"
	want := []string{
		"GET " + base,
		"GET " + base + "/{id}",
		"PATCH " + base + "/{id}",
		"POST " + base + "/{id}/run",
		"POST " + base + "/{id}/enable",
		"POST " + base + "/{id}/disable",
		"GET " + base + "/{id}/history",
	}
	registered := make(map[string]Route)
	for _, route := range srv.routeRegistry.Routes() {
		if strings.HasPrefix(route.Path, base) {
			registered[route.Method+" "+route.Path] = route
		}
	}
	if len(registered) != len(want) {
		t.Fatalf("scheduler routes = %v, want %v", registered, want)
	}
	for _, key := range want {
		route, ok := registered[key]
		if !ok || route.Auth != "operator" || route.Listed || route.Internal || route.Kind != string(RouteClassAPI) {
			t.Errorf("scheduler route %q metadata = %+v, registered=%t", key, route, ok)
		}
	}
}
