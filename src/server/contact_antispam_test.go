package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestContactSpamStoreRateLimitsStrikeBanAndOverlayExemption(t *testing.T) {
	store := newContactSpamStore()
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	cfg := config.ContactAntispamConfig{PerIP: 5, PerEmail: 1, Window: time.Hour, Strikes: 3, BanHours: 2}
	if got := store.check("192.0.2.1", "first@example.test", cfg, true, false, now); got.Reason != "" {
		t.Fatalf("first submission decision = %+v", got)
	}
	for attempt := 2; attempt <= 5; attempt++ {
		if got := store.check("192.0.2.1", fmt.Sprintf("person%d@example.test", attempt), cfg, true, false, now.Add(time.Duration(attempt)*time.Second)); got.Reason != "" {
			t.Fatalf("submission %d was rejected before the per-IP limit: %+v", attempt, got)
		}
	}
	if got := store.check("192.0.2.1", "sixth@example.test", cfg, false, false, now.Add(time.Minute)); got.Reason != "rate_ip" || got.RetryAfter <= 0 {
		t.Fatalf("sixth per-IP submission decision = %+v", got)
	}
	if got := store.check("192.0.2.2", "first@example.test", cfg, false, false, now.Add(time.Minute)); got.Reason != "rate_email" {
		t.Fatalf("per-email limit decision = %+v", got)
	}
	for strike := 0; strike < 2; strike++ {
		if banned, _ := store.strike("192.0.2.9", cfg, false, now.Add(time.Duration(strike)*time.Second)); banned {
			t.Fatalf("IP banned after only %d strikes", strike+1)
		}
	}
	if banned, retry := store.strike("192.0.2.9", cfg, false, now.Add(2*time.Second)); !banned || retry < 7000 {
		t.Fatalf("third strike ban = (%t, %d seconds)", banned, retry)
	}
	if got := store.check("192.0.2.9", "new@example.test", cfg, false, false, now.Add(3*time.Second)); got.Reason != "banned" {
		t.Fatalf("banned IP decision = %+v", got)
	}
	if got := store.check("127.0.0.1", "overlay@example.test", cfg, true, true, now.Add(time.Minute)); got.Reason != "" {
		t.Fatalf("overlay request was subject to the per-IP capacity: %+v", got)
	}
}

func TestContactSpamStoreGlobalLimitAndDuplicateNormalization(t *testing.T) {
	store := newContactSpamStore()
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	cfg := config.ContactAntispamConfig{PerIP: 0, PerEmail: 0, Global: 1, Window: time.Hour}
	if got := store.check("192.0.2.1", "first@example.test", cfg, true, false, now); got.Reason != "" {
		t.Fatalf("first submission decision = %+v", got)
	}
	if got := store.check("192.0.2.2", "second@example.test", cfg, false, false, now.Add(time.Second)); got.Reason != "rate_global" {
		t.Fatalf("global limit decision = %+v", got)
	}
	if store.duplicate(" User@Example.test ", " A subject ", "First  message\nline two", 24*time.Hour, now) {
		t.Fatal("first contact submission unexpectedly duplicated")
	}
	if !store.duplicate("user@example.test", "a SUBJECT", "first message line two", 24*time.Hour, now.Add(time.Minute)) {
		t.Fatal("normalized duplicate contact submission was not detected")
	}
}

func TestPublicContactContentRulesAndReportedRoute(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.config.Server.Domain = "example.com"
	server.config.Server.URLDomains = []string{"example.com"}
	server.config.Server.ContactPage.Antispam.RejectMarkup = true
	server.router = newRouteMux()
	server.router.HandleFunc("GET /server/projects/{project}", func(http.ResponseWriter, *http.Request) {})
	r := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	r.Host = "example.com"
	submission := publicContactSubmission{
		Type: "abuse", Name: "Researcher", Email: "researcher@example.test", Subject: "Report",
		Message: "Details", ReportedURL: "https://example.com/server/projects/demo", Reason: "other",
	}
	if reason := server.validatePublicContactContent(r, submission); reason != "" {
		t.Fatalf("same-site report with a real route rejected as %q", reason)
	}
	submission.Message = "<a href=\"https://example.test\">Details</a>"
	if reason := server.validatePublicContactContent(r, submission); reason != "markup" {
		t.Fatalf("markup rejection reason = %q, want markup", reason)
	}
	submission.Message = "Details"
	submission.ReportedURL = "https://example.com/server/missing"
	if reason := server.validatePublicContactContent(r, submission); reason != "content" {
		t.Fatalf("unmatched reported URL rejection reason = %q, want content", reason)
	}
	submission.Type = "security"
	submission.Message = "A vulnerability is described at https://research.example/vulnerability"
	if reason := server.validatePublicContactContent(r, submission); reason != "" {
		t.Fatalf("security report external link was rejected as %q", reason)
	}
}
