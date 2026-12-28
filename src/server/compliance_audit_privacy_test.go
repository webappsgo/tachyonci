package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
)

func TestComplianceAuditAPIExcludesFreeformPersonalData(t *testing.T) {
	server := newRouterIntegrationServer(t)
	server.config.Server.Logs.Audit.Enabled = true
	server.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(server.db), &audit.Config{Enabled: true, Retention: time.Hour})
	if err := server.auditService.Log(context.Background(), &audit.AuditEvent{
		Timestamp: time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
		Username:  "operator",
		ActorType: "admin",
		ActorID:   "operator",
		Action:    "compliance.test_event",
		Category:  "compliance",
		Details:   "submitted_email=private@example.com submitted_secret=never-export-this",
		IPAddress: "192.0.2.1",
		UserAgent: "test-agent Bearer private-token private@example.com",
		Error:     "private@example.com",
		Success:   true,
	}); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/compliance/audit?event_type=compliance.test_event", nil)
	response := httptest.NewRecorder()
	server.handleComplianceAuditAPI(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("compliance audit GET = %d %s", response.Code, body)
	}
	for _, value := range []string{"operator", "compliance.test_event", "192.0.2.1", "test-agent", "timestamp", "next_cursor"} {
		if !strings.Contains(body, value) {
			t.Errorf("compliance audit response missing %q: %s", value, body)
		}
	}
	for _, value := range []string{"private@example.com", "private-token", "never-export-this", "submitted_email", "submitted_secret", "details", "error"} {
		if strings.Contains(body, value) {
			t.Errorf("compliance audit response exposed %q: %s", value, body)
		}
	}
}
