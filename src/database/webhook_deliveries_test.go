package database

import (
	"context"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestWebhookDeliveryRecordIsIdempotentAndExpires(t *testing.T) {
	ctx := context.Background()
	db, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	inserted, err := db.RecordWebhookDelivery(ctx, "github", "delivery-1", 100)
	if err != nil || !inserted {
		t.Fatalf("first delivery insert = (%t, %v), want (true, nil)", inserted, err)
	}
	inserted, err = db.RecordWebhookDelivery(ctx, "github", "delivery-1", 101)
	if err != nil || inserted {
		t.Fatalf("duplicate delivery insert = (%t, %v), want (false, nil)", inserted, err)
	}
	if err := db.CleanupWebhookDeliveries(ctx, 101); err != nil {
		t.Fatal(err)
	}
	inserted, err = db.RecordWebhookDelivery(ctx, "github", "delivery-1", 102)
	if err != nil || !inserted {
		t.Fatalf("expired delivery insert = (%t, %v), want (true, nil)", inserted, err)
	}
	if err := db.DeleteWebhookDelivery(ctx, "github", "delivery-1"); err != nil {
		t.Fatal(err)
	}
	inserted, err = db.RecordWebhookDelivery(ctx, "github", "delivery-1", 103)
	if err != nil || !inserted {
		t.Fatalf("deleted delivery insert = (%t, %v), want (true, nil)", inserted, err)
	}
}

func TestWebhookDeliveryUsesServerTableNames(t *testing.T) {
	for _, testCase := range []struct {
		dialect string
		want    string
	}{
		{"sqlite", "webhook_deliveries"},
		{"libsql", "srv_webhook_deliveries"},
		{"postgres", "srv_webhook_deliveries"},
		{"mysql", "srv_webhook_deliveries"},
		{"mssql", "dbo.srv_webhook_deliveries"},
	} {
		got, err := ResolveTableName(testCase.dialect, "webhook_deliveries")
		if err != nil || got != testCase.want {
			t.Errorf("ResolveTableName(%q, webhook_deliveries) = (%q, %v), want %q", testCase.dialect, got, err, testCase.want)
		}
	}
}
