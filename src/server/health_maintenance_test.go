package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
)

func TestHealthEndpointIncludesPublicMaintenanceDetails(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.startedAt = time.Now().Add(-time.Minute)
	since := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	server.maintenance.Store(true)
	server.setMaintenanceInfo("backup_restore", since)

	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	server.handleHealthzHTML(response, request)
	var health HealthResponse
	if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode maintenance health response: %v; body=%s", err, response.Body.String())
	}
	if response.Code != http.StatusServiceUnavailable || health.Status != "maintenance" || health.Maintenance == nil {
		t.Fatalf("maintenance health response = %d %+v", response.Code, health)
	}
	if health.Maintenance.Reason != "backup_restore" || health.Maintenance.Message == "" || !health.Maintenance.Since.Equal(since) || health.Maintenance.SelfHealing.Enabled || health.Maintenance.SelfHealing.Exhausted || health.Maintenance.SelfHealing.Attempts != 0 || health.Maintenance.SelfHealing.LastAttempt != nil || health.Maintenance.SelfHealing.NextAttempt != nil {
		t.Fatalf("maintenance health metadata = %+v", health.Maintenance)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "text/plain")
	response = httptest.NewRecorder()
	server.handleHealthzHTML(response, request)
	for _, field := range []string{"maintenance.reason: backup_restore", "maintenance.message:", "maintenance.since: 2026-12-19T12:00:00Z", "maintenance.self_healing.enabled: false", "maintenance.self_healing.last_attempt: null"} {
		if !strings.Contains(response.Body.String(), field) {
			t.Errorf("API maintenance text omitted %q: %s", field, response.Body.String())
		}
	}

	request = httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept", "text/html")
	response = httptest.NewRecorder()
	server.handleHealthzHTML(response, request)
	for _, text := range []string{"Backup restoration is in progress.", "health-maintenance", "Recovery attempts"} {
		if !strings.Contains(response.Body.String(), text) {
			t.Errorf("HTML maintenance health omitted %q: %s", text, response.Body.String())
		}
	}
}

func TestHealthMaintenanceTranslationsAreComplete(t *testing.T) {
	keys := []string{
		"health_page.maintenance", "health_page.maintenance_reason", "health_page.maintenance_message",
		"health_page.maintenance_since", "health_page.self_healing", "health_page.self_healing_enabled",
		"health_page.self_healing_exhausted", "health_page.self_healing_attempts",
		"health_page.self_healing_last_attempt", "health_page.self_healing_next_attempt",
		"health_page.maintenance_backup_restore",
	}
	for _, locale := range i18n.SupportedLocales() {
		for _, key := range keys {
			if value := i18n.T(locale.Language, key); value == "" || value == key {
				t.Errorf("locale %s is missing %s", locale.Language, key)
			}
			if locale.Language != "en" && i18n.T(locale.Language, key) == i18n.T("en", key) {
				t.Errorf("locale %s uses the English fallback for %s", locale.Language, key)
			}
		}
	}
}
