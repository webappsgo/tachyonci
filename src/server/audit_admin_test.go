package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestAdminAuditFilterAcceptsRelatedIPQuery(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/administration/logs/audit?q=192.0.2.4", nil)
	filter, err := parseAdminAuditFilter(request)
	if err != nil {
		t.Fatal(err)
	}
	if filter.IPAddress != "192.0.2.4" {
		t.Fatalf("audit IP query = %q", filter.IPAddress)
	}
}

func TestAdminAuditPageFiltersPaginatesAndExports(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	service := audit.NewService(audit.NewSQLRepositoryWithDatabase(db), &audit.Config{Enabled: true, Retention: 90 * 24 * time.Hour})
	for _, event := range []audit.AuditEvent{
		{Timestamp: time.Now(), Username: "operator", Action: "admin.login", Resource: "session", IPAddress: "192.0.2.4", Details: "interactive login token=abc123", Success: true},
		{Timestamp: time.Now(), Username: "operator", Action: "user.login", Resource: "user", IPAddress: "192.0.2.5", Details: "failed login", Success: false},
	} {
		if err := service.Log(ctx, &event); err != nil {
			t.Fatal(err)
		}
	}
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{ApplicationName: "TachyonCI test", Mode: "test", AdminPath: "administration", APIVersion: "v1"}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
		auditService:     service,
	}
	account := &admin.Account{ID: 1, Username: "operator"}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/logs/audit?category=authentication&result=success&range=30d", nil)
	request = request.WithContext(admin.WithContext(ctx, account))
	response := httptest.NewRecorder()
	srv.handleAdminAudit(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("filtered page status = %d, body=%q", response.Code, response.Body.String())
	}
	for _, expected := range []string{"Audit log", "interactive login", "token=[REDACTED]", "1 matching event", "Export all matching events", "retained for"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("filtered page omitted %q", expected)
		}
	}
	if strings.Contains(response.Body.String(), "failed login") {
		t.Fatal("category filter rendered a non-matching event")
	}
	if strings.Contains(response.Body.String(), "abc123") {
		t.Fatal("audit page exposed a credential-shaped value")
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/administration/logs/audit?category=authentication&result=success&range=30d&lang=fr", nil)
	frenchRequest = frenchRequest.WithContext(admin.WithContext(ctx, account))
	frenchResponse := httptest.NewRecorder()
	srv.handleAdminAudit(frenchResponse, frenchRequest)
	for _, translated := range []string{"Journal d’audit", "Filtres", "1 événement correspondant", "Authentification", "30 derniers jours"} {
		if frenchResponse.Code != http.StatusOK || !strings.Contains(frenchResponse.Body.String(), translated) {
			t.Fatalf("French audit page missing %q: status=%d body=%s", translated, frenchResponse.Code, frenchResponse.Body.String())
		}
	}

	export := httptest.NewRequest(http.MethodGet, "/server/administration/logs/audit?result=failure&export=csv", nil)
	export = export.WithContext(admin.WithContext(ctx, account))
	exportResponse := httptest.NewRecorder()
	srv.handleAdminAudit(exportResponse, export)
	if exportResponse.Code != http.StatusOK || !strings.Contains(exportResponse.Header().Get("Content-Disposition"), "attachment") || !strings.Contains(exportResponse.Body.String(), "failed login") {
		t.Fatalf("filtered CSV export = status %d, headers %v, body %q", exportResponse.Code, exportResponse.Header(), exportResponse.Body.String())
	}

	fullExport := httptest.NewRequest(http.MethodGet, "/server/administration/logs/audit?result=success&export=json&scope=full", nil)
	fullExport = fullExport.WithContext(admin.WithContext(ctx, account))
	fullResponse := httptest.NewRecorder()
	srv.handleAdminAudit(fullResponse, fullExport)
	if fullResponse.Code != http.StatusOK || !strings.Contains(fullResponse.Body.String(), "failed login") {
		t.Fatalf("full JSON export = status %d, body %q; want records outside the active filters", fullResponse.Code, fullResponse.Body.String())
	}
}

func TestAdminAuditPageRequiresAdminAndRejectsInvalidFilters(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{templateRenderer: renderer}
	unauthenticated := httptest.NewRecorder()
	srv.handleAdminAudit(unauthenticated, httptest.NewRequest(http.MethodGet, "/server/administration/logs/audit", nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", unauthenticated.Code)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/logs/audit?severity=bogus&lang=fr", nil)
	request = request.WithContext(admin.WithContext(context.Background(), &admin.Account{ID: 1, Username: "operator"}))
	invalid := httptest.NewRecorder()
	srv.handleAdminAudit(invalid, request)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid-filter status = %d, want 400", invalid.Code)
	}
	if !strings.Contains(invalid.Body.String(), "Le filtre du journal d’audit est invalide.") {
		t.Fatalf("invalid-filter error is not localized: %s", invalid.Body.String())
	}
}

func TestAdminLogsPageLinksToAuditViewer(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{AdminPath: "administration"}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/logs", nil)
	request = request.WithContext(admin.WithContext(context.Background(), &admin.Account{ID: 1, Username: "operator"}))
	response := httptest.NewRecorder()
	srv.handleAdminSection(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `href="/server/administration/logs/audit"`) {
		t.Fatalf("logs page = (%d, %q), want an audit viewer link", response.Code, response.Body.String())
	}
}

func TestScheduledBackupAuditEventsUseBackupCategory(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	srv := &Server{auditService: audit.NewService(audit.NewSQLRepositoryWithDatabase(db), &audit.Config{Enabled: true})}
	events := []struct {
		action   string
		details  string
		success  bool
		severity string
	}{
		{action: "backup.created", details: `filename="nightly.tar.gz" size=123 encrypted=false verification=passed created_by="scheduler"`, success: true, severity: "info"},
		{action: "backup.skipped_disk_full", details: "free_bytes=10", severity: "error"},
		{action: "backup.daily_updated", details: "filename=daily.tar.gz changes=2", success: true, severity: "info"},
		{action: "backup.retention_cleanup", details: "remaining=1", success: true, severity: "info"},
	}
	for _, expected := range events {
		if err := srv.RecordBackupAudit(ctx, expected.action, expected.details, expected.success); err != nil {
			t.Fatalf("RecordBackupAudit(%q) error = %v", expected.action, err)
		}
		got, err := srv.auditService.Query(ctx, &audit.AuditFilter{Action: expected.action, Limit: 1})
		if err != nil || len(got) != 1 {
			t.Fatalf("audit query for %q = (%d, %v), want one event", expected.action, len(got), err)
		}
		if got[0].Category != "backup" || got[0].Resource != "backup" || got[0].Details != expected.details || got[0].Severity != expected.severity || got[0].Success != expected.success {
			t.Errorf("audit event = %+v, want backup category/resource, details=%q, severity=%q, success=%t", got[0], expected.details, expected.severity, expected.success)
		}
	}
}

func TestRejectedBackupDeletionAuditIncludesDependentIncrementalsAndActor(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	srv := &Server{auditService: audit.NewService(audit.NewSQLRepositoryWithDatabase(db), &audit.Config{Enabled: true})}
	account := &admin.Account{ID: 12, Username: "backup-operator"}
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/backup/full.tar.gz", nil)
	request = request.WithContext(admin.WithContext(request.Context(), account))
	details := `backup_id="full.tar.gz" dependent_incremental_ids="daily.tar.gz,hourly.tar.gz" actor="backup-operator" reason="retained incremental depends on this base"`
	srv.auditAdminBackupDetails(request, "backup.delete_rejected", details, false)
	events, err := srv.auditService.Query(ctx, &audit.AuditFilter{Action: "backup.delete_rejected", Limit: 1})
	if err != nil || len(events) != 1 {
		t.Fatalf("rejected backup deletion audit query = (%d, %v), want one event", len(events), err)
	}
	got := events[0]
	if got.Category != "backup" || got.Resource != "backup" || got.Username != account.Username || got.Details != details || got.Success {
		t.Errorf("rejected backup deletion event = %+v, want actor and dependent archive details", got)
	}
}
