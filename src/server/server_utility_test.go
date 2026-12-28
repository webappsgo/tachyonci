package server

import (
	"context"
	"encoding/base64"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/geoip"
)

func TestServerUtilityContracts(t *testing.T) {
	pageURL, err := url.Parse(logPageURL("ops", adminLogPageData{
		LogType: "access", Limit: 25, Search: "bad request", Since: "2026-12-18T10:00:00Z", Until: "2026-12-18T10:03:00Z", Refresh: true,
	}, 3))
	if err != nil || pageURL.Path != "/server/ops/logs" || pageURL.Query().Get("type") != "access" || pageURL.Query().Get("limit") != "25" || pageURL.Query().Get("page") != "3" || pageURL.Query().Get("q") != "bad request" || pageURL.Query().Get("since") != "2026-12-18T10:00:00Z" || pageURL.Query().Get("until") != "2026-12-18T10:03:00Z" || pageURL.Query().Get("refresh") != "1" {
		t.Fatalf("logPageURL() = (%v, %v)", pageURL, err)
	}
	if got := logPageURL("ops", adminLogPageData{LogType: "error", Limit: 10}, 1); strings.Contains(got, "q=") || strings.Contains(got, "since=") || strings.Contains(got, "until=") || strings.Contains(got, "refresh=") {
		t.Fatalf("logPageURL() added empty optional filters: %q", got)
	}

	imageURI := totpQRCodeDataURI("otpauth://totp/TachyonCI:test?secret=JBSWY3DPEHPK3PXP")
	encoded, ok := strings.CutPrefix(imageURI, "data:image/png;base64,")
	image, decodeErr := base64.StdEncoding.DecodeString(encoded)
	if !ok || decodeErr != nil || len(image) < 8 || string(image[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("TOTP QR data URI is not a PNG: prefix=%t decode=%v bytes=%d", ok, decodeErr, len(image))
	}
	if got := nullableJSON(map[string]any{"enabled": true}); got != `{"enabled":true}` {
		t.Fatalf("nullableJSON() = %v", got)
	}
	if nullableJSON(nil) != nil || nullableJSON(make(chan int)) != nil {
		t.Fatal("nullableJSON() did not preserve nil and marshal failure")
	}

	request := httptest.NewRequest("GET", "/", nil)
	request = request.WithContext(context.WithValue(request.Context(), geoIPRequestContextKey{}, geoip.Record{CountryCode: "US", ASN: 64512}))
	if country, asn := geoIPLogFields(request); country != "US" || asn != "64512" {
		t.Fatalf("geoIPLogFields() = (%q, %q)", country, asn)
	}
	if country, asn := geoIPLogFields(nil); country != "" || asn != "" {
		t.Fatalf("geoIPLogFields(nil) = (%q, %q)", country, asn)
	}

	srv := newRouterIntegrationServer(t)
	query := "SELECT * FROM items WHERE owner = ? AND id = ?"
	if got, err := srv.agentSQL(query); err != nil || got != query {
		t.Fatalf("SQLite agentSQL() = %q", got)
	}
	status := UpdateStatus{CurrentVersion: "1.0.0", AvailableVersion: "1.1.0", Channel: "stable", PublishedAt: time.Now().UTC(), State: "available"}
	if err := srv.StoreUpdateStatus(context.Background(), status); err != nil {
		t.Fatalf("store update status: %v", err)
	}
	stored, found, err := srv.loadUpdateStatus(context.Background())
	if err != nil || !found || stored.AvailableVersion != status.AvailableVersion || stored.State != status.State {
		t.Fatalf("load update status = (%+v, %t, %v)", stored, found, err)
	}
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), &audit.Config{Enabled: true})
	if err := srv.RecordUpdateAudit(context.Background(), "update.checked", "1.1.0", true, "scheduled=false"); err != nil {
		t.Fatalf("record update audit: %v", err)
	}
	events, err := srv.auditService.Query(context.Background(), &audit.AuditFilter{Action: "update.checked", Limit: 1})
	if err != nil || len(events) != 1 || !strings.Contains(events[0].Details, "version=1.1.0") {
		t.Fatalf("update audit events = (%+v, %v)", events, err)
	}
}
