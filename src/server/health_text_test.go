package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/mode"
	"github.com/webappsgo/tachyonci/src/server/metrics"
)

func TestHealthResponseUsesApplicationModeString(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.config.Server.Mode = "configuration-value"
	server.metricsCollector = metrics.NewCollector()
	health := server.healthResponse(httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	if health.Mode != mode.GetAppModeString() {
		t.Fatalf("health mode = %q, want application mode %q", health.Mode, mode.GetAppModeString())
	}
}

func TestHealthTextUsesOneLinePerOverlayFeature(t *testing.T) {
	response := HealthResponse{
		Project: HealthProject{Name: "TachyonCI", Tagline: "CI/CD"}, Status: "healthy",
		DegradedReasons: []string{"config_conflict"},
		Version:         "1.2.3", GoVersion: "go1.25", Build: HealthBuild{Commit: "abc1234", Date: "2026-01-02T03:04:05Z"},
		Uptime: "2d 5h 30m", Mode: "production", Timestamp: time.Date(2026, 1, 3, 4, 5, 6, 0, time.UTC),
		Features: HealthFeatures{
			Tor:   HealthTor{Enabled: true, Running: true, State: "running", Status: "healthy", Hostname: "site.onion"},
			I2P:   HealthI2P{Enabled: true, Running: true, State: "running", Status: "healthy", Hostname: "site.b32.i2p", Provider: "i2pd"},
			GeoIP: "active", Cache: HealthFallback{Fallback: true}, Database: &HealthFallback{Fallback: false},
		},
		PublicIPs: HealthPublicIPs{
			IPv4: "8.8.8.8", IPv6: "2001:4860:4860::8888",
			LastChecked: timePtr(time.Date(2026, 1, 3, 4, 5, 6, 0, time.UTC)),
		},
		Stats: HealthStats{RequestsTotal: 1234567, Requests24h: 45678, ActiveConns: 42},
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	var jsonResponse map[string]any
	if err := json.Unmarshal(encoded, &jsonResponse); err != nil {
		t.Fatal(err)
	}
	publicIPs, ok := jsonResponse["public_ips"].(map[string]any)
	if !ok || publicIPs["ipv4"] != "8.8.8.8" || publicIPs["ipv6"] != "2001:4860:4860::8888" || publicIPs["last_checked"] != "2026-01-03T04:05:06Z" {
		t.Fatalf("JSON public_ips = %#v", jsonResponse["public_ips"])
	}
	degradedReasons, ok := jsonResponse["degraded_reasons"].([]any)
	if !ok || len(degradedReasons) != 1 || degradedReasons[0] != "config_conflict" {
		t.Fatalf("JSON degraded_reasons = %#v", jsonResponse["degraded_reasons"])
	}

	api := httptest.NewRecorder()
	writeAPIHealthText(api, response)
	apiBody := api.Body.String()
	for _, want := range []string{"degraded_reasons: config_conflict", "features.tor: healthy site.onion", "features.i2p: healthy site.b32.i2p provider=i2pd state=running", "features.geoip: active", "features.cache.fallback: true", "features.database.fallback: false", "public_ips.ipv4: 8.8.8.8", "public_ips.ipv6: 2001:4860:4860::8888", "public_ips.last_checked: 2026-01-03T04:05:06Z", "stats.requests_total: 1234567"} {
		if !strings.Contains(apiBody, want) {
			t.Errorf("API health text missing %q", want)
		}
	}
	if strings.Index(apiBody, "status: healthy") > strings.Index(apiBody, "degraded_reasons: config_conflict") {
		t.Error("API degraded reasons did not follow the status line")
	}
	for _, forbidden := range []string{"features.tor.enabled:", "features.i2p.running:", "features.i2p.state:"} {
		if strings.Contains(apiBody, forbidden) {
			t.Errorf("API health text contains separate subfield %q", forbidden)
		}
	}

	frontend := httptest.NewRecorder()
	writeFrontendHealthText(frontend, response)
	frontendBody := frontend.Body.String()
	for _, want := range []string{"degraded_reasons: config_conflict", "Tor:              healthy - site.onion", "I2P:              healthy - site.b32.i2p", "GeoIP:            active", "Cache fallback:   enabled", "Public IPs: IPv4 8.8.8.8, IPv6 2001:4860:4860::8888", "public_ips.last_checked: 2026-01-03T04:05:06Z", "Database fallback: disabled", "January 02, 2026 at 03:04:05 UTC", "1,234,567", "2 days 5 hours"} {
		if !strings.Contains(frontendBody, want) {
			t.Errorf("frontend health text missing %q", want)
		}
	}
	if strings.Contains(frontendBody, "project.name:") {
		t.Error("frontend health text used API dotted fields")
	}
}

func TestHealthFallbackFieldsMatchDatabaseMode(t *testing.T) {
	for _, test := range []struct {
		databaseType string
		wantField    bool
	}{
		{databaseType: "sqlite", wantField: false},
		{databaseType: "", wantField: false},
		{databaseType: "postgres", wantField: true},
		{databaseType: "mariadb", wantField: true},
		{databaseType: "libsql", wantField: true},
	} {
		t.Run(test.databaseType, func(t *testing.T) {
			health := HealthResponse{Features: HealthFeatures{
				GeoIP: "active", Cache: HealthFallback{}, Database: healthDatabaseFallback(test.databaseType),
			}}
			encoded, err := json.Marshal(health)
			if err != nil {
				t.Fatalf("marshal health response: %v", err)
			}
			var body map[string]any
			if err := json.Unmarshal(encoded, &body); err != nil {
				t.Fatalf("unmarshal health response: %v", err)
			}
			features := body["features"].(map[string]any)
			if features["geoip"] != "active" {
				t.Fatalf("features.geoip = %v, want active", features["geoip"])
			}
			cache := features["cache"].(map[string]any)
			if cache["fallback"] != false {
				t.Fatalf("features.cache.fallback = %v, want false", cache["fallback"])
			}
			_, gotField := features["database"]
			if gotField != test.wantField {
				t.Fatalf("features.database presence = %t, want %t", gotField, test.wantField)
			}
			if gotField && features["database"].(map[string]any)["fallback"] != false {
				t.Fatalf("features.database.fallback = %v, want false", features["database"])
			}
		})
	}
}
