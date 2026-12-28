package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	commonformat "github.com/webappsgo/tachyonci/src/common/format"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

var adminAgentTokenPattern = regexp.MustCompile(`adm_[A-Za-z0-9]{32}`)

func TestAdminAgentPageCreatesRotatesAndRemovesScopedToken(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{ApplicationName: "TachyonCI agents", AdminPath: "administration", APIVersion: "v1"}},
		db:               db,
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	account := &admin.Account{ID: 1, Username: "operator", Email: "operator@example.test"}
	post := func(action string, values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		token, err := srv.csrfManager.GenerateToken("")
		if err != nil {
			t.Fatal(err)
		}
		values.Set("csrf_token", token)
		values.Set("action", action)
		path := "/server/administration/agents"
		if action == "select_remove" || action == "delete" {
			path += "/remove"
		}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(admin.WithContext(ctx, account))
		rec := httptest.NewRecorder()
		srv.handleAdminAgentsPage(rec, req)
		return rec
	}

	created := post("create", url.Values{"name": {"builder-one"}, "tags": {"linux, amd64,linux, ,"}, "expiration": {"24h"}})
	if created.Code != http.StatusOK {
		t.Fatalf("create page status = %d, body=%q", created.Code, created.Body.String())
	}
	pendingRequest := httptest.NewRequest(http.MethodGet, "/server/administration/agents", nil)
	pendingRequest = pendingRequest.WithContext(admin.WithContext(ctx, account))
	pendingPage := httptest.NewRecorder()
	srv.handleAdminAgentsPage(pendingPage, pendingRequest)
	for _, fragment := range []string{"<th scope=\"col\">Health</th>", "Warn", "Summary: 0 online, 0 offline, 1 pending."} {
		if pendingPage.Code != http.StatusOK || !strings.Contains(pendingPage.Body.String(), fragment) {
			t.Fatalf("pending agents dashboard missing %q: %d %s", fragment, pendingPage.Code, pendingPage.Body.String())
		}
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/administration/agents?lang=fr", nil)
	frenchRequest = frenchRequest.WithContext(admin.WithContext(ctx, account))
	frenchPage := httptest.NewRecorder()
	srv.handleAdminAgentsPage(frenchPage, frenchRequest)
	for _, fragment := range []string{"Enregistrez des agents de surveillance", "État de santé", "Avertissement", "Résumé : 0 en ligne, 0 hors ligne, 1 en attente."} {
		if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), fragment) {
			t.Fatalf("French agent dashboard missing %q: %d %s", fragment, frenchPage.Code, frenchPage.Body.String())
		}
	}
	firstToken := adminAgentTokenPattern.FindString(created.Body.String())
	if firstToken == "" || !strings.Contains(created.Body.String(), "Copy the command now") || !strings.Contains(created.Body.String(), "printf &#39;%s\\n&#39;") || !strings.Contains(created.Body.String(), "--token-file -") || strings.Contains(created.Body.String(), "--token "+firstToken) {
		t.Fatalf("create page did not show the one-time scoped token: %q", created.Body.String())
	}
	var agentID, tags string
	if err := db.QueryRow(ctx, "SELECT id, tags FROM managed_agents WHERE owner_type = ? AND owner_id = ?", "admin", account.ID).Scan(&agentID, &tags); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(tags) != `["linux","amd64"]` {
		t.Fatalf("stored tags = %q, want unique trimmed tags", tags)
	}
	firstHash := sha256.Sum256([]byte(firstToken))
	var storedHash, storedPrefix string
	if err := db.QueryRow(ctx, "SELECT token_hash, token_prefix FROM tokens WHERE agent_id = ? AND scope = 'agent'", agentID).Scan(&storedHash, &storedPrefix); err != nil {
		t.Fatal(err)
	}
	if storedHash != hex.EncodeToString(firstHash[:]) || storedPrefix != firstToken[:8] || storedHash == firstToken {
		t.Fatal("agent token was not persisted as a hash with its expected prefix")
	}
	health := `{"status":"healthy","hostname":"builder-one","os":"linux","arch":"amd64","version":"1.2.3","uptime_seconds":2700,"interval_seconds":60,"metrics":{"cpu_percent":42,"memory_percent":72,"memory_used_bytes":5800000000,"memory_total_bytes":8000000000,"disk_percent":62,"disk_used_bytes":124000000000,"disk_total_bytes":200000000000,"network_rx_bytes":1200000,"network_tx_bytes":450000,"load_1":2.45,"load_5":4.12,"load_15":3.87}}`
	if _, err := db.Exec(ctx, "UPDATE managed_agents SET hostname = ?, os = ?, arch = ?, version = ?, health_json = ?, status = ?, ip_address = ?, uptime_seconds = ?, interval_seconds = ?, connected_at = ?, last_seen = ? WHERE id = ?", "builder-one", "linux", "amd64", "1.2.3", health, "online", "192.0.2.18", 2700, 60, time.Now().Add(-2*time.Hour).Unix(), time.Now().Unix(), agentID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO managed_agent_metrics (agent_id, collected_at, metrics_json) VALUES (?, ?, ?)", agentID, time.Now().Unix(), `{"cpu_percent":42,"memory_percent":72,"memory_used_bytes":5800000000,"memory_total_bytes":8000000000,"disk_percent":62,"disk_used_bytes":124000000000,"disk_total_bytes":200000000000,"network_rx_bytes":1200000,"network_tx_bytes":450000,"load_1":2.45,"load_5":4.12,"load_15":3.87}`); err != nil {
		t.Fatal(err)
	}
	onlineRequest := httptest.NewRequest(http.MethodGet, "/server/administration/agents", nil)
	onlineRequest = onlineRequest.WithContext(admin.WithContext(ctx, account))
	onlinePage := httptest.NewRecorder()
	srv.handleAdminAgentsPage(onlinePage, onlineRequest)
	for _, fragment := range []string{"Summary: 1 online, 0 offline, 0 pending.", "Good"} {
		if onlinePage.Code != http.StatusOK || !strings.Contains(onlinePage.Body.String(), fragment) {
			t.Fatalf("online agents dashboard missing %q: %d %s", fragment, onlinePage.Code, onlinePage.Body.String())
		}
	}
	detailRequest := httptest.NewRequest(http.MethodGet, "/server/administration/agents/builder-one", nil)
	detailRequest = detailRequest.WithContext(admin.WithContext(ctx, account))
	detailResponse := httptest.NewRecorder()
	srv.handleAdminAgentsPage(detailResponse, detailRequest)
	for _, text := range []string{"Agent details", "System information", "builder-one", "1.2.3", "45 minutes", "Connected", " ago", "System metrics", "42.0%", "192.0.2.18", "Good", "Regenerate token", "Remove agent"} {
		if detailResponse.Code != http.StatusOK || !strings.Contains(detailResponse.Body.String(), text) {
			t.Fatalf("agent detail page = %d; missing %q: %s", detailResponse.Code, text, detailResponse.Body.String())
		}
	}
	for _, lang := range []string{"fr", "ar"} {
		localizedRequest := httptest.NewRequest(http.MethodGet, "/server/administration/agents/builder-one?lang="+lang, nil)
		localizedRequest = localizedRequest.WithContext(admin.WithContext(ctx, account))
		localizedResponse := httptest.NewRecorder()
		srv.handleAdminAgentsPage(localizedResponse, localizedRequest)
		body := localizedResponse.Body.String()
		for _, fragment := range []string{
			`class="badge">` + i18n.T(lang, "agent_page.status_online") + `</span>`,
			commonformat.Percent(42, lang),
			commonformat.Size(5800000000, lang),
			commonformat.Size(8000000000, lang),
			commonformat.Duration(45*time.Minute, lang),
		} {
			if localizedResponse.Code != http.StatusOK || !strings.Contains(body, fragment) {
				t.Errorf("localized %s agent detail missing %q: %d", lang, fragment, localizedResponse.Code)
			}
		}
	}
	updateToken, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	updateValues := url.Values{"csrf_token": {updateToken}, "action": {"update"}, "agent_id": {agentID}, "tags": {"production, web-tier"}}
	updateRequest := httptest.NewRequest(http.MethodPost, "/server/administration/agents/builder-one", strings.NewReader(updateValues.Encode()))
	updateRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	updateRequest = updateRequest.WithContext(admin.WithContext(ctx, account))
	updateResponse := httptest.NewRecorder()
	srv.handleAdminAgentsPage(updateResponse, updateRequest)
	if updateResponse.Code != http.StatusOK || !strings.Contains(updateResponse.Body.String(), "Agent settings saved") {
		t.Fatalf("update tags response = %d: %s", updateResponse.Code, updateResponse.Body.String())
	}
	if err := db.QueryRow(ctx, "SELECT tags FROM managed_agents WHERE id = ?", agentID).Scan(&tags); err != nil || strings.TrimSpace(tags) != `["production","web-tier"]` {
		t.Fatalf("updated agent tags = %q, %v", tags, err)
	}

	rotated := post("rotate", url.Values{"agent_id": {agentID}, "expiration": {"7d"}})
	if rotated.Code != http.StatusOK {
		t.Fatalf("rotate page status = %d, body=%q", rotated.Code, rotated.Body.String())
	}
	secondToken := adminAgentTokenPattern.FindString(rotated.Body.String())
	if secondToken == "" || secondToken == firstToken || !strings.Contains(rotated.Body.String(), "--token-file -") || strings.Contains(rotated.Body.String(), "--token "+secondToken) {
		t.Fatal("rotation did not produce a new one-time token")
	}
	var tokenCount int
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM tokens WHERE agent_id = ? AND scope = 'agent'", agentID).Scan(&tokenCount); err != nil || tokenCount != 1 {
		t.Fatalf("token count after rotation = %d, %v; want 1", tokenCount, err)
	}

	selection := post("select_remove", url.Values{"agent_id": {agentID}})
	if selection.Code != http.StatusOK || !strings.Contains(selection.Body.String(), "Delete all historical metrics") || !strings.Contains(selection.Body.String(), "tachyonci-agent --service --uninstall") {
		t.Fatalf("remove confirmation page = %d, body=%q", selection.Code, selection.Body.String())
	}
	missingConfirmation := post("delete", url.Values{"agent_id": {agentID}})
	if missingConfirmation.Code != http.StatusBadRequest || !strings.Contains(missingConfirmation.Body.String(), "Choose a supported agent action") {
		t.Fatalf("removal without confirmation = %d, body=%q", missingConfirmation.Code, missingConfirmation.Body.String())
	}
	removed := post("delete", url.Values{"agent_id": {agentID}, "confirm": {"yes"}})
	if removed.Code != http.StatusOK || !strings.Contains(removed.Body.String(), "Agent removed") {
		t.Fatalf("remove page = %d, body=%q", removed.Code, removed.Body.String())
	}
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM managed_agents WHERE id = ?", agentID).Scan(&tokenCount); err != nil || tokenCount != 0 {
		t.Fatalf("managed agent count after removal = %d, %v; want 0", tokenCount, err)
	}
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM managed_agent_metrics WHERE agent_id = ?", agentID).Scan(&tokenCount); err != nil || tokenCount != 0 {
		t.Fatalf("agent metric count after removal = %d, %v; want 0", tokenCount, err)
	}
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM tokens WHERE agent_id = ? AND scope = 'agent'", agentID).Scan(&tokenCount); err != nil || tokenCount != 0 {
		t.Fatalf("agent token count after removal = %d, %v; want 0", tokenCount, err)
	}
}

func TestAgentPageHealthLevelWarnsForStaleMetrics(t *testing.T) {
	if got := agentPageHealthLevel("online", true, agentPageMetrics{}, true); got != "Warn" {
		t.Fatalf("stale metrics health = %q, want Warn", got)
	}
	if got := agentPageHealthLevel("offline", true, agentPageMetrics{}, true); got != "Error" {
		t.Fatalf("offline health = %q, want Error", got)
	}
}

func TestFormatAgentDuration(t *testing.T) {
	for _, test := range []struct {
		duration time.Duration
		want     string
	}{
		{duration: 20 * time.Second, want: "20 seconds"},
		{duration: 5 * time.Minute, want: "5 minutes"},
		{duration: time.Hour + 15*time.Minute, want: "1 hour 15 minutes"},
		{duration: 48 * time.Hour, want: "2 days"},
	} {
		if got := formatAgentDuration(test.duration); got != test.want {
			t.Errorf("formatAgentDuration(%s) = %q, want %q", test.duration, got, test.want)
		}
	}
}

func TestUserAgentPageRequiresAuthenticationAndExpirationIsBounded(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{config: &config.Config{Server: config.ServerSettings{AdminPath: "administration"}}, templateRenderer: renderer, csrfManager: NewCSRFManager()}
	rec := httptest.NewRecorder()
	srv.handleUserAgentsPage(rec, httptest.NewRequest(http.MethodGet, "/users/agents", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated user-agent page = %d, redirect %q", rec.Code, rec.Header().Get("Location"))
	}
	for _, expiration := range []string{"", "1h", "24h", "7d", "never"} {
		if !validAgentExpiration(expiration) {
			t.Errorf("validAgentExpiration(%q) = false", expiration)
		}
	}
	for _, expiration := range []string{"30d", "0", "forever"} {
		if validAgentExpiration(expiration) {
			t.Errorf("validAgentExpiration(%q) = true", expiration)
		}
	}
}
