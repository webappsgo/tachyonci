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
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
)

func TestAdminSecurityReportAPIFiltersAuditsAndUpdates(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "report-api-admin", "correct-horse-battery")
	id, _, err := srv.securityReportService.Submit(context.Background(), 20261201, securityreports.Submission{
		Name: "Researcher", Email: "researcher@example.test", Component: "auth", Severity: "high",
		Summary: "Sensitive report summary", Reproduction: "secret reproduction", Impact: "impact",
		DisclosureAgreed: true, CreditPreference: "anonymous", DisclosureDays: 90,
	}, securityreports.RequestMetadata{Timestamp: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, body string, tracking string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/server/administration/security/reports", strings.NewReader(body))
		req = req.WithContext(admin.WithContext(req.Context(), account))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if tracking != "" {
			req.SetPathValue("tracking_id", tracking)
		}
		response := httptest.NewRecorder()
		srv.handleAdminSecurityReportsAPI(response, req)
		return response
	}
	list := call(http.MethodGet, "", "")
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), "Sensitive report summary") || strings.Contains(list.Body.String(), "researcher@example.test") {
		t.Fatalf("metadata list leaked report content: %d %s", list.Code, list.Body.String())
	}
	detail := call(http.MethodGet, "", id)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "Sensitive report summary") {
		t.Fatalf("report detail = %d %s", detail.Code, detail.Body.String())
	}
	updated := call(http.MethodPatch, `{"status":"triaged","researcher_comment":"Review started"}`, id)
	if updated.Code != http.StatusOK {
		t.Fatalf("report update = %d %s", updated.Code, updated.Body.String())
	}
	var envelope struct {
		Data struct {
			Updated bool `json:"updated"`
		} `json:"data"`
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &envelope); err != nil || !envelope.Data.Updated {
		t.Fatalf("update response = %+v, %v", envelope, err)
	}
}
