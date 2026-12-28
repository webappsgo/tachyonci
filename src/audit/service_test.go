package audit

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type failingMirrorRepository struct {
	events []AuditEvent
}

func (r *failingMirrorRepository) Log(_ context.Context, event *AuditEvent) error {
	r.events = append(r.events, *event)
	return errors.New("mirror unavailable")
}

func (*failingMirrorRepository) Query(context.Context, *AuditFilter) ([]AuditEvent, error) {
	return nil, nil
}

func (*failingMirrorRepository) Count(context.Context, *AuditFilter) (int64, error) {
	return 0, nil
}

func (*failingMirrorRepository) Cleanup(context.Context, time.Time) (int64, error) {
	return 0, nil
}

func TestFileLedgerRemainsAuthoritativeWhenDatabaseMirrorFails(t *testing.T) {
	ledger, err := NewFileLedger(auditLedgerTestDir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	repository := &failingMirrorRepository{}
	service := NewService(repository, &Config{Enabled: true, Retention: time.Hour, Ledger: ledger})
	event := &AuditEvent{Timestamp: time.Now().UTC(), Action: "admin.login", Category: "authentication", Severity: "info", ActorType: "admin", ActorID: "1", Details: "successful login", Success: true}
	if err := service.Log(context.Background(), event); err != nil {
		t.Fatalf("Log() returned a database mirror error: %v", err)
	}
	if event.AuditID == "" || len(repository.events) != 2 {
		t.Fatalf("audit ID = %q, mirrored events = %d; want an ID and primary plus mirror-failure attempts", event.AuditID, len(repository.events))
	}
	if repository.events[0].AuditID != event.AuditID || !strings.Contains(repository.events[0].Details, "audit_id="+event.AuditID) {
		t.Fatalf("database mirror did not carry the file ULID: %+v", repository.events[0])
	}
	if repository.events[1].Action != "audit.mirror_failed" || !strings.Contains(repository.events[1].Details, "event=admin.login") {
		t.Fatalf("mirror failure event = %+v", repository.events[1])
	}
	data, err := os.ReadFile(ledger.path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"event":"admin.login"`) || !strings.Contains(string(data), `"event":"audit.mirror_failed"`) {
		t.Fatalf("authoritative audit file is missing the original or mirror-failure event: %s", data)
	}
}
