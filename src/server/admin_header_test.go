package server

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestAdminHeaderDataShowsActiveAdminsAndScopedNotifications(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	for _, account := range []struct {
		username string
		enabled  bool
	}{
		{username: "current-admin", enabled: true},
		{username: "online-admin", enabled: true},
		{username: "disabled-admin", enabled: false},
	} {
		if _, err := db.Exec(ctx, "INSERT INTO admins (username, password, email, role, enabled) VALUES (?, ?, ?, ?, ?)", account.username, "hash", account.username+"@example.test", "admin", account.enabled); err != nil {
			t.Fatal(err)
		}
	}
	var currentID, onlineID, disabledID int64
	for _, account := range []struct {
		username string
		id       *int64
	}{
		{username: "current-admin", id: &currentID},
		{username: "online-admin", id: &onlineID},
		{username: "disabled-admin", id: &disabledID},
	} {
		if err := db.QueryRow(ctx, "SELECT id FROM admins WHERE username = ?", account.username).Scan(account.id); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Now().UTC()
	for _, session := range []struct {
		id      string
		adminID int64
		expires time.Time
		active  time.Time
	}{
		{id: "current", adminID: currentID, expires: now.Add(time.Hour), active: now},
		{id: "online", adminID: onlineID, expires: now.Add(time.Hour), active: now},
		{id: "disabled", adminID: disabledID, expires: now.Add(time.Hour), active: now},
		{id: "expired", adminID: currentID, expires: now.Add(-time.Hour), active: now},
	} {
		if _, err := db.Exec(ctx, "INSERT INTO admin_sessions (id, token_hash, admin_id, created_at, expires_at, last_active) VALUES (?, ?, ?, ?, ?, ?)", session.id, session.id+"-hash", session.adminID, now.Unix(), session.expires.Unix(), session.active.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	for _, notice := range []struct {
		adminID int64
		title   string
	}{
		{adminID: currentID, title: "Current account notice"},
		{adminID: onlineID, title: "Other account notice"},
	} {
		if _, err := db.Exec(ctx, "INSERT INTO admin_notifications (admin_id, type, title) VALUES (?, ?, ?)", notice.adminID, "info", notice.title); err != nil {
			t.Fatal(err)
		}
	}

	provider := newAdminHeaderDataProvider(db, time.Hour)
	data, err := provider(ctx, currentID, true)
	if err != nil {
		t.Fatal(err)
	}
	if data.OnlineAdminCount != 2 || len(data.OnlineAdmins) != 2 || data.OnlineAdmins[0] != "current-admin" || data.OnlineAdmins[1] != "online-admin" {
		t.Fatalf("online administrators = %#v (count %d), want enabled accounts with active sessions only", data.OnlineAdmins, data.OnlineAdminCount)
	}
	if data.UnreadCount != 1 || len(data.Notifications) != 1 || data.Notifications[0].Title != "Current account notice" {
		t.Fatalf("notifications were not scoped to the signed-in admin: %#v", data)
	}
}

func TestAdminHeaderDataAcceptsNoOnlineAdministrators(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	result, err := db.Exec(ctx, "INSERT INTO admins (username, password, email, role, enabled) VALUES (?, ?, ?, ?, ?)", "signed-in", "hash", "signed-in@example.test", "admin", true)
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO admin_notifications (admin_id, type, title) VALUES (?, ?, ?)", adminID, "info", "Notice"); err != nil {
		t.Fatal(err)
	}
	data, err := newAdminHeaderDataProvider(db, time.Hour)(ctx, adminID, true)
	if err != nil {
		t.Fatal(err)
	}
	if data.OnlineAdminCount != 0 || len(data.OnlineAdmins) != 0 || data.UnreadCount != 1 {
		t.Fatalf("header with no other online administrators = %#v", data)
	}
}

func TestRelativeNotificationTimeUsesLocalizedDuration(t *testing.T) {
	now := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	value := now.Add(-2 * time.Minute)
	for _, lang := range []string{"en", "es", "fr", "de", "it", "ar"} {
		if got := relativeNotificationTime(value, lang, now); got == "" {
			t.Errorf("relative time for locale %q is empty", lang)
		}
	}
	if got := relativeNotificationTime(value, "en", now); got != "2 minutes ago" {
		t.Errorf("English relative time = %q, want %q", got, "2 minutes ago")
	}
	if got := relativeNotificationTime(value, "fr", now); got != "il y a 2 minutes" {
		t.Errorf("French relative time = %q, want %q", got, "il y a 2 minutes")
	}
	if got := relativeNotificationTime(now, "en", now); got != "just now" {
		t.Errorf("current notification time = %q, want %q", got, "just now")
	}
	if got := relativeNotificationTime(now.Add(-36*time.Hour), "en", now); got != "yesterday" {
		t.Errorf("yesterday notification time = %q, want %q", got, "yesterday")
	}
}
