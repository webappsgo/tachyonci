package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSanitizeDatabaseNotificationErrorRemovesCredentialValues(t *testing.T) {
	// trufflehog:ignore
	got := SanitizeDatabaseNotificationError(errors.New("dial postgresql://alice:secret@db.example.test/app?password=secret&user=alice")) // trufflehog:ignore
	if strings.Contains(got, "secret") || strings.Contains(got, "alice") {
		t.Fatalf("database error exposes credential data: %q", got)
	}
	if !strings.Contains(got, "postgresql://xxxxx@") || !strings.Contains(got, "password=xxxxx") || !strings.Contains(got, "user=xxxxx") {
		t.Fatalf("sanitized database error = %q", got)
	}
}

func TestDatabaseNotificationTransitionsCreateAdminEvents(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "db-event-admin", "correct-horse-battery")
	since := time.Date(2026, time.December, 14, 12, 0, 0, 0, time.UTC)
	if err := srv.NotifyDatabaseDegraded(context.Background(), since, errors.New("connection refused password=secret")); err != nil {
		t.Fatalf("NotifyDatabaseDegraded() error = %v", err)
	}
	var message string
	if err := srv.db.QueryRow(context.Background(), `SELECT message FROM admin_notifications WHERE admin_id = ? AND type = 'database_error'`, account.ID).Scan(&message); err != nil {
		t.Fatalf("read database error notification: %v", err)
	}
	if strings.Contains(message, "secret") {
		t.Fatalf("database notification exposes credentials: %q", message)
	}
	if err := srv.NotifyDatabaseRecovered(context.Background(), since, time.Hour, 4, 1); err != nil {
		t.Fatalf("NotifyDatabaseRecovered() error = %v", err)
	}
	var recovered int
	if err := srv.db.QueryRow(context.Background(), `SELECT COUNT(*) FROM admin_notifications WHERE admin_id = ? AND type = 'database_recovered'`, account.ID).Scan(&recovered); err != nil || recovered != 1 {
		t.Fatalf("database recovery notifications = %d, error %v", recovered, err)
	}
}
