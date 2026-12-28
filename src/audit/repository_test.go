package audit

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestAuditServicePersistsFiltersAndCleansEvents(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("database.New() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO users(username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", "audit-owner", "audit@example.test", "hashed"); err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	ledger, err := NewFileLedger(auditLedgerTestDir(t))
	if err != nil {
		t.Fatalf("NewFileLedger() error = %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	service := NewService(NewSQLRepositoryWithDatabase(db), &Config{Enabled: true, Retention: 24 * time.Hour, Ledger: ledger})
	older := &AuditEvent{Timestamp: time.Now().Add(-48 * time.Hour), UserID: 1, Username: "audit-owner", Action: ActionBuildTrigger, Resource: ResourceBuild, Success: true}
	newer := &AuditEvent{Timestamp: time.Now().Add(-time.Hour), UserID: 1, Username: "audit-owner", Action: ActionUserLogin, Resource: ResourceUser, Success: false, Error: "invalid credentials", IPAddress: "192.0.2.1", UserAgent: "unit-test"}
	for _, event := range []*AuditEvent{older, newer} {
		if err := service.Log(ctx, event); err != nil {
			t.Fatalf("Log() error = %v", err)
		}
		if event.ID == 0 {
			t.Fatalf("Log() did not populate inserted event ID: %+v", event)
		}
	}
	userID := int64(1)
	success := false
	filter := &AuditFilter{UserID: &userID, Action: ActionUserLogin, Success: &success, Limit: 10}
	events, err := service.Query(ctx, filter)
	if err != nil {
		t.Fatalf("Query() error = %v", err)
	}
	if len(events) != 1 || events[0].ID != newer.ID || events[0].AuditID == "" || !strings.Contains(events[0].Details, "audit_id="+events[0].AuditID) || events[0].Error != "invalid credentials" || events[0].IPAddress != "192.0.2.1" || events[0].Category != "authentication" || events[0].Severity != "warn" {
		t.Fatalf("filtered audit events = %+v", events)
	}
	categoryFilter := &AuditFilter{Category: "build", Severity: "info"}
	buildEvents, err := service.Query(ctx, categoryFilter)
	if err != nil || len(buildEvents) != 1 || buildEvents[0].ID != older.ID {
		t.Fatalf("category/severity filter = (%+v, %v), want successful build event", buildEvents, err)
	}
	if count, err := service.Count(ctx, filter); err != nil || count != 1 {
		t.Fatalf("Count() = (%d, %v), want (1, nil)", count, err)
	}
	if removed, err := service.Cleanup(ctx); err != nil || removed != 1 {
		t.Fatalf("Cleanup() = (%d, %v), want (1, nil)", removed, err)
	}
	remaining, err := service.Query(ctx, nil)
	if err != nil || len(remaining) != 1 || remaining[0].ID != newer.ID {
		t.Fatalf("events after cleanup = (%+v, %v)", remaining, err)
	}
}

func TestAuditRepositoryUsesOwningServerStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	repository := NewSQLRepositoryWithDatabase(db)
	event := &AuditEvent{Timestamp: time.Now().UTC(), Action: ActionUserLogin, Category: "authentication", Severity: "info", ActorType: "user", Success: true}
	if err := repository.Log(ctx, event); err != nil {
		t.Fatal(err)
	}
	if event.ID == 0 {
		t.Fatal("owner store did not return the audit row ID")
	}
	rows, err := repository.Query(ctx, nil)
	if err != nil || len(rows) != 1 || rows[0].ID != event.ID {
		t.Fatalf("owner store query = (%+v, %v)", rows, err)
	}
	if count, err := repository.Count(ctx, nil); err != nil || count != 1 {
		t.Fatalf("owner store count = (%d, %v)", count, err)
	}
	if removed, err := repository.Cleanup(ctx, event.Timestamp.Add(time.Second)); err != nil || removed != 1 {
		t.Fatalf("owner store cleanup = (%d, %v)", removed, err)
	}
}

func TestDisabledAuditServiceDoesNotPersistOrQuery(t *testing.T) {
	service := NewService(nil, &Config{Enabled: false})
	if err := service.Log(context.Background(), &AuditEvent{}); err != nil {
		t.Fatalf("disabled Log() error = %v", err)
	}
	if _, err := service.Query(context.Background(), nil); err == nil {
		t.Fatal("disabled Query() did not report that logging is disabled")
	}
	if count, err := service.Count(context.Background(), nil); err == nil || count != 0 {
		t.Fatalf("disabled Count() = (%d, %v), want (0, error)", count, err)
	}
	if count, err := service.Cleanup(context.Background()); err != nil || count != 0 {
		t.Fatalf("disabled Cleanup() = (%d, %v), want (0, nil)", count, err)
	}
}

func TestRemoteAuditRepositoryUsesCanonicalTableAndPlaceholders(t *testing.T) {
	defaultRepository := &SQLRepository{dialect: "sqlite"}
	if query, err := defaultRepository.bind("DELETE FROM audit_log WHERE timestamp < ?"); err != nil || query != "DELETE FROM audit_log WHERE timestamp < ?" {
		t.Errorf("default SQLite query = (%q, %v), want unprefixed SQLite SQL", query, err)
	}
	for _, test := range []struct{ dialect, query string }{
		{"postgres", "DELETE FROM srv_audit_log WHERE timestamp < $1"},
		{"mysql", "DELETE FROM srv_audit_log WHERE timestamp < ?"},
		{"mssql", "DELETE FROM dbo.srv_audit_log WHERE timestamp < @p1"},
	} {
		repository := &SQLRepository{dialect: test.dialect}
		query, err := repository.bind("DELETE FROM audit_log WHERE timestamp < ?")
		if err != nil {
			t.Fatalf("%s bind() error = %v", test.dialect, err)
		}
		if query != test.query {
			t.Errorf("%s cleanup query = %q, want %q", test.dialect, query, test.query)
		}
	}
}
