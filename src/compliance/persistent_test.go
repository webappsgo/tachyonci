package compliance

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	_ "modernc.org/sqlite"
)

func TestPersistentReportsAndBreaches(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service := NewServiceWithStandards(nil, map[string]bool{"gdpr": true})
	if err := service.AttachOwnerDatabase(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateBreach(context.Background(), Breach{}); err == nil {
		t.Fatal("CreateBreach() accepted an incomplete breach")
	}
	report, err := service.GenerateReport(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := service.GetReport(context.Background(), report.ID)
	if err != nil || report.Status != "queued" || loaded.Status != "queued" || loaded.Snapshot != nil {
		t.Fatalf("queued report = %+v, loaded = %+v, error = %v", report, loaded, err)
	}
	recovered := NewServiceWithStandards(nil, map[string]bool{"gdpr": true})
	if err := recovered.AttachOwnerDatabase(ctx, db); err != nil {
		t.Fatal(err)
	}
	loaded, err = recovered.GetReport(context.Background(), report.ID)
	if err != nil || loaded.Status != "completed" || loaded.Snapshot.ID != report.ID || len(loaded.Snapshot.Standards) != 1 || loaded.Snapshot.Standards[0] != StandardGDPR {
		t.Fatalf("loaded report = %+v, error = %v", loaded, err)
	}
	if _, err := service.GetReport(context.Background(), "missing"); err != ErrRecordNotFound {
		t.Fatalf("unknown report error = %v", err)
	}

	breach, err := service.CreateBreach(context.Background(), Breach{OccurredAt: time.Now().UTC().Add(-time.Hour), DiscoveredAt: time.Now().UTC(), Severity: "high", Type: "data_exposure", Summary: "Incident", DetectionMethod: "manual", AffectedData: []string{"profile"}, AffectedCount: 2, Description: "Incident record", Actor: "admin"})
	if err != nil || breach.Status != BreachDetected {
		t.Fatalf("create breach = %+v, error = %v", breach, err)
	}
	if breach.Severity != "high" || breach.Type != "data_exposure" || breach.Summary != "Incident" || breach.DetectionMethod != "manual" || len(breach.AffectedData) != 1 {
		t.Fatalf("created breach lost canonical fields: %+v", breach)
	}
	containment := "Access revoked"
	rootCause, remediation := "Credential reused", "Rotate credentials"
	updated, prior, err := service.UpdateBreach(context.Background(), breach.ID, BreachContained, &containment, &rootCause, &remediation, "admin")
	if err != nil || prior != BreachDetected || updated.Status != BreachContained || updated.Containment != containment {
		t.Fatalf("updated breach = %+v prior=%s error=%v", updated, prior, err)
	}
	if updated.RootCause != rootCause || updated.Remediation != remediation {
		t.Fatalf("updated breach notes = %+v", updated)
	}
	if _, _, err := service.UpdateBreach(context.Background(), breach.ID, BreachInvestigating, nil, nil, nil, "admin"); err != ErrInvalidTransition {
		t.Fatalf("backward breach status transition error = %v, want %v", err, ErrInvalidTransition)
	}
	events, err := service.BreachTimeline(context.Background(), breach.ID)
	if err != nil || len(events) != 2 || events[0].Status != BreachDetected || events[0].Actor != "admin" || events[1].FromStatus != BreachDetected || events[1].Status != BreachContained || events[1].Actor != "admin" {
		t.Fatalf("breach timeline = %+v error=%v", events, err)
	}
	listed, err := service.ListBreaches(context.Background(), 10)
	if err != nil || len(listed) != 1 || listed[0].ID != breach.ID || listed[0].RootCause != rootCause || listed[0].Remediation != remediation {
		t.Fatalf("breach list = %+v error=%v", listed, err)
	}
}

func TestMSSQLComplianceSchemaUsesSQLServerTypesAndCanonicalNames(t *testing.T) {
	schema := strings.Join(persistenceStatements("mssql"), "\n")
	for _, required := range []string{"dbo.srv_compliance_reports", "dbo.srv_compliance_breaches", "dbo.srv_compliance_breach_events", "DATETIME2", "NVARCHAR(MAX)"} {
		if !strings.Contains(schema, required) {
			t.Errorf("SQL Server schema is missing %q", required)
		}
	}
	for _, unsupported := range []string{"CREATE TABLE IF NOT EXISTS", " TIMESTAMP", " TEXT"} {
		if strings.Contains(schema, unsupported) {
			t.Errorf("SQL Server schema contains unsupported fragment %q", unsupported)
		}
	}
	if got := alterAddColumn("mssql", "compliance_breaches", "root_cause", "NVARCHAR(MAX) NOT NULL DEFAULT ''"); got != `ALTER TABLE compliance_breaches ADD root_cause NVARCHAR(MAX) NOT NULL DEFAULT ''` {
		t.Errorf("SQL Server ALTER statement = %q", got)
	}
	store := &recordStore{dialect: "mssql"}
	if got := store.bind(`SELECT id FROM compliance_reports WHERE id = ?`); got != `SELECT id FROM dbo.srv_compliance_reports WHERE id = @p1` {
		t.Errorf("SQL Server query binding = %q", got)
	}
}

func TestOwnerDatabaseStoresComplianceRecordsInServerDatabase(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service := NewServiceWithStandards(nil, map[string]bool{"gdpr": true})
	if err := service.AttachOwnerDatabase(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := service.GenerateReport(ctx, nil); err != nil {
		t.Fatal(err)
	}
	created, err := service.CreateBreach(ctx, Breach{OccurredAt: time.Now().UTC(), DiscoveredAt: time.Now().UTC(), Severity: "medium", Type: "access", Summary: "Owner routing", DetectionMethod: "manual", AffectedData: []string{"profile"}, Description: "Owner routing regression", Actor: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.GetBreach(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	var serverTables, userTables int
	if err := db.Read(ctx, func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('compliance_reports','compliance_breaches','compliance_breach_events')`).Scan(&serverTables)
	}); err != nil {
		t.Fatal(err)
	}
	if serverTables != 3 {
		t.Fatalf("compliance tables in server.db = %d, want 3", serverTables)
	}
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM users.sqlite_master WHERE type='table' AND name LIKE 'compliance_%'`).Scan(&userTables); err != nil {
		t.Fatal(err)
	}
	if userTables != 0 {
		t.Fatalf("compliance tables in users.db = %d, want 0", userTables)
	}
}

func TestAttachMigratesLegacyBreachTables(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, statement := range []string{
		`CREATE TABLE compliance_breaches (id VARCHAR(64) PRIMARY KEY, status VARCHAR(24) NOT NULL, occurred_at TIMESTAMP NOT NULL, discovered_at TIMESTAMP NOT NULL, categories TEXT NOT NULL, affected_count BIGINT NOT NULL, description TEXT NOT NULL, containment TEXT NOT NULL, actor VARCHAR(255) NOT NULL, created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL)`,
		`CREATE TABLE compliance_breach_events (id VARCHAR(64) PRIMARY KEY, breach_id VARCHAR(64) NOT NULL, status VARCHAR(24) NOT NULL, created_at TIMESTAMP NOT NULL)`,
	} {
		if err := db.WriteForTable(ctx, "compliance_breaches", func(tx *sql.Tx) error {
			_, err := tx.Exec(statement)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	service := NewServiceWithStandards(nil, nil)
	if err := service.AttachOwnerDatabase(ctx, db); err != nil {
		t.Fatal(err)
	}
	created, err := service.CreateBreach(context.Background(), Breach{Severity: "medium", Type: "access", Summary: "Legacy schema migration", DetectionMethod: "manual", AffectedData: []string{"profile"}, OccurredAt: time.Now().UTC(), DiscoveredAt: time.Now().UTC(), Description: "Existing storage migration", Actor: "admin"})
	if err != nil || created.Severity != "medium" {
		t.Fatalf("create after legacy migration = %+v, %v", created, err)
	}
	events, err := service.BreachTimeline(context.Background(), created.ID)
	if err != nil || len(events) != 1 || events[0].Actor != "admin" {
		t.Fatalf("timeline after legacy migration = %+v, %v", events, err)
	}
}
