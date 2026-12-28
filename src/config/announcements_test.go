package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestBuildWebAnnouncementsConfigValidatesMessages(t *testing.T) {
	settings := buildWebAnnouncementsConfig(fileWebAnnouncements{
		Enabled: true,
		Messages: []fileAnnouncement{
			{ID: "maintenance-2026-12", Type: "warning", Title: "Maintenance", Message: "Service restart", Start: "2026-12-01T00:00:00Z", End: "2026-12-03T00:00:00Z", Dismissible: true},
			{ID: "bad,id", Type: "warning", Title: "Invalid", Message: "Invalid ID", Start: "2026-12-01T00:00:00Z", End: "2026-12-03T00:00:00Z"},
			{ID: "invalid-window", Type: "error", Title: "Invalid", Message: "Invalid dates", Start: "2026-12-03T00:00:00Z", End: "2026-12-01T00:00:00Z"},
			{ID: "invalid-zone", Type: "info", Title: "Invalid", Message: "Non-UTC dates", Start: "2026-12-01T00:00:00-05:00", End: "2026-12-03T00:00:00-05:00"},
		},
	})
	if !settings.Enabled || len(settings.Messages) != 1 {
		t.Fatalf("announcement settings = %+v, want one valid message", settings)
	}
	message := settings.Messages[0]
	_, offset := message.Start.Zone()
	if message.ID != "maintenance-2026-12" || message.Type != "warning" || !message.Dismissible || offset != 0 {
		t.Fatalf("announcement = %+v", message)
	}

	disabled := buildWebAnnouncementsConfig(fileWebAnnouncements{Messages: []fileAnnouncement{{ID: "active", Type: "info", Title: "Title", Message: "Body", Start: "2026-12-01T00:00:00Z", End: "2026-12-03T00:00:00Z"}}})
	if disabled.Enabled || len(disabled.Messages) != 0 {
		t.Fatalf("disabled announcements = %+v, want no rendered messages", disabled)
	}
}

func TestSetWebAnnouncementsConfigPersistsAndPreservesWebSettings(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.d", "web.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("web:\n  cors: https://client.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := WebAnnouncementsConfig{Enabled: true, Messages: []WebAnnouncement{{
		ID: "maintenance-1", Type: "warning", Title: "Maintenance", Message: "Restart",
		Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), Dismissible: true,
	}}}
	if err := SetWebAnnouncementsConfig(settings); err != nil {
		t.Fatalf("SetWebAnnouncementsConfig() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved fileConfig
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatalf("decode web.yml: %v", err)
	}
	if saved.Web.CORS != "https://client.example.test" || !saved.Web.Announcements.Enabled || len(saved.Web.Announcements.Messages) != 1 || saved.Web.Announcements.Messages[0].ID != "maintenance-1" {
		t.Fatalf("saved web settings = %+v", saved.Web)
	}
	if saved.Web.Announcements.Messages[0].Start != "2026-12-01T00:00:00Z" {
		t.Fatalf("UTC start was not serialized canonically: %q", saved.Web.Announcements.Messages[0].Start)
	}
	if err := SetWebAnnouncementsConfig(WebAnnouncementsConfig{Messages: []WebAnnouncement{{ID: "bad,id"}}}); err == nil {
		t.Fatal("SetWebAnnouncementsConfig() accepted an invalid ID")
	}
}
