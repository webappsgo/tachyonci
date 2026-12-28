package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAdminDataRequestsPageShowsOpaqueDeletionOutcome(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	now := time.Now().UTC().Unix()
	_, err := srv.db.Exec(context.Background(), "INSERT INTO privacy_requests (id, kind, user_id, subject_ref, status, active_key, error_code, file_path, run_after, created_at, updated_at, finished_at) VALUES (?, 'delete', NULL, ?, 'processing', ?, 'cleanup_failed', ?, ?, ?, ?, NULL)", "request-opaque-id", "subject-opaque-ref", "subject-opaque-ref:delete:request-opaque-id", "/private/export.json", now, now-60, now)
	if err != nil {
		t.Fatalf("seed data request: %v", err)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/administration/compliance/data-requests", nil)
	srv.handleAdminDataRequestsPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("data requests page status = %d: %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{"request-opaque-id", "subject-opaque-ref", "processing", "cleanup_failed"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("data requests page omitted %q", expected)
		}
	}
	for _, forbidden := range []string{"/private/export.json", "user_id"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Errorf("data requests page exposed %q", forbidden)
		}
	}
	if !strings.Contains(response.Body.String(), `<meta name="robots" content="noindex,nofollow">`) {
		t.Fatal("data requests page did not render its noindex metadata")
	}
	if response.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Fatalf("data requests robots header = %q", response.Header().Get("X-Robots-Tag"))
	}
	if !strings.Contains(response.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("data requests cache policy = %q", response.Header().Get("Cache-Control"))
	}
	var registered bool
	for _, route := range srv.routeRegistry.Routes() {
		if route.Method == http.MethodGet && route.Path == "/server/administration/compliance/data-requests" {
			registered = route.Kind == string(RouteClassPage) && route.Auth == "operator"
		}
	}
	if !registered {
		t.Fatal("Data Requests route is not registered as an operator page")
	}
}
