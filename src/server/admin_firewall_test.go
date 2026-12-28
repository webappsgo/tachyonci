package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/ipblocklist"
)

func TestAdminFirewallRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]struct{}{
		"GET /api/v1/server/administration/security/blocked-ips":            {},
		"POST /api/v1/server/administration/security/blocked-ips":           {},
		"DELETE /api/v1/server/administration/security/blocked-ips/expired": {},
		"POST /api/v1/server/administration/security/blocked-ips/bulk":      {},
		"GET /api/v1/server/administration/security/blocked-ips/export":     {},
		"GET /api/v1/server/administration/security/blocked-ips/{ip}":       {},
		"DELETE /api/v1/server/administration/security/blocked-ips/{ip}":    {},
		"PATCH /api/v1/server/administration/security/blocked-ips/{ip}":     {},
	}
	for _, route := range srv.routeRegistry.MountedRoutes() {
		key := route.Method + " " + route.Path
		if _, ok := want[key]; !ok {
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "operator" || route.Listed || route.OperationID == "" {
			t.Errorf("route %q metadata = (kind=%q, auth=%q, listed=%t, operationID=%q)", key, route.Kind, route.Auth, route.Listed, route.OperationID)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("admin firewall routes missing from RouteRegistry: %v", want)
	}
	patterns := registeredPatterns(srv.router)
	for key := range map[string]struct{}{
		"GET /api/v1/server/administration/security/blocked-ips":            {},
		"POST /api/v1/server/administration/security/blocked-ips":           {},
		"DELETE /api/v1/server/administration/security/blocked-ips/expired": {},
		"POST /api/v1/server/administration/security/blocked-ips/bulk":      {},
		"GET /api/v1/server/administration/security/blocked-ips/export":     {},
		"GET /api/v1/server/administration/security/blocked-ips/{ip}":       {},
		"DELETE /api/v1/server/administration/security/blocked-ips/{ip}":    {},
		"PATCH /api/v1/server/administration/security/blocked-ips/{ip}":     {},
	} {
		found := false
		for _, pattern := range patterns {
			if pattern == key {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("route registry did not mount %q on the production router", key)
		}
	}
}

func TestAdminFirewallPageAddsRulesWithCSRFAndBlocksMatchingRequests(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	repository, err := ipblocklist.New(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		config: &config.Config{Server: config.ServerSettings{
			ApplicationName: "TachyonCI firewall", Mode: "test", AdminPath: "administration", APIVersion: "v1",
			IPBlock: config.IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: time.Hour, MaxDuration: 7 * 24 * time.Hour},
		}},
		db: db, ipBlocklist: repository, templateRenderer: renderer, csrfManager: NewCSRFManager(),
		auditService: audit.NewService(audit.NewSQLRepositoryWithDatabase(db), nil),
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/blocked-ips", nil)
	request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "session-fixture"})
	response := httptest.NewRecorder()
	server.handleAdminFirewall(response, request, &UserContext{ID: 1, Username: "operator", IsAdmin: true})
	if response.Code != http.StatusOK {
		t.Fatalf("GET firewall status = %d, body=%s", response.Code, response.Body.String())
	}
	for _, text := range []string{"Active blocks", "Block an IP address or network", "Block history", `name="ip"`, `name="duration"`, "csrf_token"} {
		if !strings.Contains(response.Body.String(), text) {
			t.Errorf("firewall page omitted %q", text)
		}
	}

	form := url.Values{"action": {"add"}, "ip": {"192.0.2.17/24"}, "reason": {"abuse"}}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/security/blocked-ips", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "session-fixture"})
	withoutCSRF := httptest.NewRecorder()
	server.handleAdminFirewall(withoutCSRF, post, &UserContext{ID: 1, Username: "operator", IsAdmin: true})
	if withoutCSRF.Code != http.StatusBadRequest {
		t.Fatalf("POST firewall without CSRF status = %d, want %d", withoutCSRF.Code, http.StatusBadRequest)
	}
	if entries, err := repository.List(ctx); err != nil || len(entries) != 0 {
		t.Fatalf("rules after CSRF rejection = (%d, %v), want none", len(entries), err)
	}
	csrf, err := server.csrfManager.GenerateToken(sessionID(post))
	if err != nil {
		t.Fatal(err)
	}
	form.Set("csrf_token", csrf)
	post = httptest.NewRequest(http.MethodPost, "/server/administration/security/blocked-ips", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "session-fixture"})
	added := httptest.NewRecorder()
	server.handleAdminFirewall(added, post, &UserContext{ID: 1, Username: "operator", IsAdmin: true})
	if added.Code != http.StatusSeeOther || added.Header().Get("Location") != "/server/administration/security/blocked-ips?saved=1" {
		t.Fatalf("POST firewall add status/location = %d/%q, body=%s", added.Code, added.Header().Get("Location"), added.Body.String())
	}
	if entry, err := repository.Check(ctx, "192.0.2.200"); err != nil || entry == nil || entry.CIDR != "192.0.2.0/24" {
		t.Fatalf("manual block lookup = (%+v, %v), want canonical rule", entry, err)
	}
	populatedPage := httptest.NewRecorder()
	server.handleAdminFirewall(populatedPage, httptest.NewRequest(http.MethodGet, "/server/administration/security/blocked-ips", nil), &UserContext{ID: 1, Username: "operator", IsAdmin: true})
	if populatedPage.Code != http.StatusOK || !strings.Contains(populatedPage.Body.String(), "Unblock selected") {
		t.Fatalf("populated firewall page omitted bulk unblock control: status=%d", populatedPage.Code)
	}
	for _, route := range []string{"/security/blocked-ips/bulk", "/security/blocked-ips/192.0.2.0_24/delete"} {
		if !strings.Contains(populatedPage.Body.String(), route) {
			t.Errorf("firewall page omitted registered blocked-IP action %q", route)
		}
	}
	postAction := func(path string, values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "session-fixture"})
		token, err := server.csrfManager.GenerateToken(sessionID(req))
		if err != nil {
			t.Fatal(err)
		}
		values.Set("csrf_token", token)
		req.Body = io.NopCloser(strings.NewReader(values.Encode()))
		response := httptest.NewRecorder()
		server.handleAdminFirewall(response, req, &UserContext{ID: 1, Username: "operator", IsAdmin: true})
		return response
	}
	entries, err := repository.List(ctx)
	if err != nil || len(entries) != 1 {
		t.Fatalf("list manual firewall entry = (%d, %v)", len(entries), err)
	}
	_, err = repository.Add(ctx, ipblocklist.Entry{CIDR: "198.51.100.8", Type: ipblocklist.BlockTypeTemporary, Reason: "test", ExpiresAt: timePtr(time.Now().Add(time.Hour))})
	if err != nil {
		t.Fatalf("add temporary firewall rule: %v", err)
	}
	if response := postAction("/server/administration/security/blocked-ips/198.51.100.8/extend", url.Values{"duration": {"24h"}}); response.Code != http.StatusSeeOther {
		t.Fatalf("extend firewall rule = %d %s", response.Code, response.Body.String())
	}
	if response := postAction("/server/administration/security/blocked-ips/198.51.100.8/permanent", url.Values{}); response.Code != http.StatusSeeOther {
		t.Fatalf("make firewall rule permanent = %d %s", response.Code, response.Body.String())
	}
	if response := postAction("/server/administration/security/blocked-ips/198.51.100.8/delete", url.Values{}); response.Code != http.StatusSeeOther {
		t.Fatalf("remove firewall rule = %d %s", response.Code, response.Body.String())
	}
	for _, test := range []struct {
		path   string
		values url.Values
	}{{
		"/server/administration/security/blocked-ips", url.Values{"ip": {"invalid"}, "reason": {"bad input"}},
	}, {
		"/server/administration/security/blocked-ips/invalid/delete", url.Values{},
	}, {
		"/server/administration/security/blocked-ips/bulk", url.Values{},
	}, {
		"/server/administration/security/blocked-ips/bulk", url.Values{"ip": {"invalid"}},
	}, {
		"/server/administration/security/blocked-ips/198.51.100.8/extend", url.Values{"duration": {"1s"}},
	}} {
		if response := postAction(test.path, test.values); response.Code != http.StatusBadRequest {
			t.Errorf("invalid firewall action %s %v = %d %s, want 400", test.path, test.values, response.Code, response.Body.String())
		}
	}
	if err := server.ScheduledIPBlockExpiry(ctx); err != nil {
		t.Fatalf("scheduled IP block refresh: %v", err)
	}
	export := httptest.NewRecorder()
	exportRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/blocked-ips/export", nil)
	server.handleAdminFirewall(export, exportRequest, &UserContext{ID: 1, Username: "operator", IsAdmin: true})
	if export.Code != http.StatusOK || !strings.Contains(export.Body.String(), "blocked_at") {
		t.Fatalf("firewall CSV export = %d %s", export.Code, export.Body.String())
	}

	called := false
	handler := server.BlocklistMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	blockedRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	blockedRequest.RemoteAddr = "192.0.2.200:1234"
	blockedResponse := httptest.NewRecorder()
	handler.ServeHTTP(blockedResponse, blockedRequest)
	if blockedResponse.Code != http.StatusForbidden || called {
		t.Fatalf("blocked request status/called = %d/%t, want 403/false", blockedResponse.Code, called)
	}
	if events, err := server.auditService.Query(ctx, &audit.AuditFilter{Action: "security.ip_blocked", Limit: 5}); err != nil || len(events) != 2 {
		t.Fatalf("manual-rule and blocked-request audit events = (%d, %v), want two events", len(events), err)
	}
	deleteRequest := httptest.NewRequest(http.MethodPost, "/server/administration/security/blocked-ips/192.0.2.0_24/delete", strings.NewReader(""))
	deleteRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	deleteRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "session-fixture"})
	deleteToken, err := server.csrfManager.GenerateToken(sessionID(deleteRequest))
	if err != nil {
		t.Fatal(err)
	}
	deleteRequest.Body = io.NopCloser(strings.NewReader(url.Values{"csrf_token": {deleteToken}}.Encode()))
	deleted := httptest.NewRecorder()
	server.handleAdminFirewall(deleted, deleteRequest, &UserContext{ID: 1, Username: "operator", IsAdmin: true})
	if deleted.Code != http.StatusSeeOther || deleted.Header().Get("Location") != "/server/administration/security/blocked-ips?saved=1" {
		t.Fatalf("POST exact blocked-IP delete route = %d/%q, body=%s", deleted.Code, deleted.Header().Get("Location"), deleted.Body.String())
	}
}

func TestScheduledIPBlockExpiryRequiresRepository(t *testing.T) {
	server := &Server{}
	if err := server.ScheduledIPBlockExpiry(context.Background()); err == nil || err.Error() != "IP block repository is unavailable" {
		t.Fatalf("scheduled IP block expiry without repository = %v, want unavailable error", err)
	}
}

func TestAdminBlockedIPsAPICoversListDetailsUnblockAndExpiredPurge(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	repository, err := ipblocklist.New(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		config: &config.Config{Server: config.ServerSettings{
			AdminPath: "administration", APIVersion: "v1",
			IPBlock: config.IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: time.Hour, MaxDuration: 7 * 24 * time.Hour},
		}},
		db: db, ipBlocklist: repository,
	}
	actor := &admin.Account{ID: 7, Username: "operator", Role: "admin"}
	base := "/api/v1/server/administration/security/blocked-ips"
	apiRequest := func(method, path, body string) (*httptest.ResponseRecorder, *http.Request) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if suffix := strings.TrimPrefix(strings.SplitN(path, "?", 2)[0], base+"/"); suffix != path && suffix != "expired" && suffix != "bulk" && suffix != "export" && !strings.Contains(suffix, "/") {
			r.SetPathValue("ip", suffix)
		}
		r = r.WithContext(admin.WithContext(r.Context(), actor))
		w := httptest.NewRecorder()
		server.handleAdminFirewallAPI(w, r)
		return w, r
	}
	created, _ := apiRequest(http.MethodPost, base, `{"ip":"192.0.2.0/24"}`)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"blocked_by":"operator"`) || !strings.Contains(created.Body.String(), `"reason":"manual"`) || !strings.Contains(created.Body.String(), `"type":"permanent"`) {
		t.Fatalf("POST blocked IP status/body = %d/%s", created.Code, created.Body.String())
	}
	if duplicate, _ := apiRequest(http.MethodPost, base, `{"ip":"192.0.2.0/24"}`); duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate blocked IP = %d, want 409", duplicate.Code)
	}
	temporary, _ := apiRequest(http.MethodPost, base, `{"ip":"203.0.113.7","reason":"review","duration":"2h"}`)
	if temporary.Code != http.StatusCreated || !strings.Contains(temporary.Body.String(), `"type":"temporary"`) || !strings.Contains(temporary.Body.String(), `"reason":"review"`) {
		t.Fatalf("temporary blocked IP status/body = %d/%s", temporary.Code, temporary.Body.String())
	}
	invalidCIDR := httptest.NewRequest(http.MethodPost, base, strings.NewReader(`{"ip":"not-an-ip"}`))
	invalidCIDR.Header.Set("Content-Type", "application/json")
	invalidCIDR.Header.Set("Accept-Language", "fr")
	invalidCIDR = invalidCIDR.WithContext(admin.WithContext(invalidCIDR.Context(), actor))
	invalidCIDRResponse := httptest.NewRecorder()
	server.handleAdminFirewallAPI(invalidCIDRResponse, invalidCIDR)
	if invalidCIDRResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(invalidCIDRResponse.Body.String(), "Saisissez une adresse IP ou un CIDR valide.") {
		t.Fatalf("localized invalid blocked IP = %d %s", invalidCIDRResponse.Code, invalidCIDRResponse.Body.String())
	}
	listed, _ := apiRequest(http.MethodGet, base, "")
	var response apiresponse.APIResponse
	if err := json.Unmarshal(listed.Body.Bytes(), &response); err != nil || listed.Code != http.StatusOK || !response.OK || !strings.Contains(listed.Body.String(), `"offense_count":0`) {
		t.Fatalf("GET blocked IPs response = (%d, %s, %v)", listed.Code, listed.Body.String(), err)
	}
	details := httptest.NewRequest(http.MethodGet, base+"/192.0.2.0_24", nil)
	details.SetPathValue("ip", "192.0.2.0_24")
	details = details.WithContext(admin.WithContext(details.Context(), actor))
	detailsResponse := httptest.NewRecorder()
	server.handleAdminFirewallAPI(detailsResponse, details)
	if detailsResponse.Code != http.StatusOK || !strings.Contains(detailsResponse.Body.String(), `"reason":"manual"`) {
		t.Fatalf("GET blocked IP details = (%d, %s)", detailsResponse.Code, detailsResponse.Body.String())
	}
	unblockRequest := httptest.NewRequest(http.MethodDelete, base+"/192.0.2.0_24", nil)
	unblockRequest.SetPathValue("ip", "192.0.2.0_24")
	unblockRequest = unblockRequest.WithContext(admin.WithContext(unblockRequest.Context(), actor))
	unblocked := httptest.NewRecorder()
	server.handleAdminFirewallAPI(unblocked, unblockRequest)
	if unblocked.Code != http.StatusOK {
		t.Fatalf("DELETE blocked IP status/body = %d/%s", unblocked.Code, unblocked.Body.String())
	}
	patched, _ := apiRequest(http.MethodPost, base, `{"ip":"198.51.100.0/24","reason":"extend me","duration":"1h"}`)
	if patched.Code != http.StatusCreated {
		t.Fatalf("POST temporary block status/body = %d/%s", patched.Code, patched.Body.String())
	}
	for _, test := range []struct {
		body string
		want int
	}{{`{"extend":"24h"}`, http.StatusOK}, {`{"permanent":true}`, http.StatusOK}, {`{"extend":"1s"}`, http.StatusUnprocessableEntity}, {`{"extend":"24h","permanent":true}`, http.StatusUnprocessableEntity}} {
		response, _ := apiRequest(http.MethodPatch, base+"/198.51.100.0_24", test.body)
		if response.Code != test.want {
			t.Errorf("PATCH blocked IP %s status/body = %d/%s, want %d", test.body, response.Code, response.Body.String(), test.want)
		}
	}
	bulk, _ := apiRequest(http.MethodPost, base+"/bulk", `{"action":"unblock","ips":["198.51.100.0/24","203.0.113.99"]}`)
	if bulk.Code != http.StatusOK || !strings.Contains(bulk.Body.String(), `"unblocked":1`) || !strings.Contains(bulk.Body.String(), `"203.0.113.99"`) {
		t.Fatalf("POST bulk unblock = %d %s", bulk.Code, bulk.Body.String())
	}
	exportJSON, _ := apiRequest(http.MethodGet, base+"/export?format=json", "")
	if exportJSON.Code != http.StatusOK || exportJSON.Header().Get("Content-Disposition") != "attachment; filename=blocked-ips.json" {
		t.Fatalf("GET JSON export = %d %s headers=%v", exportJSON.Code, exportJSON.Body.String(), exportJSON.Header())
	}
	exportCSV, _ := apiRequest(http.MethodGet, base+"/export", "")
	if exportCSV.Code != http.StatusOK || !strings.Contains(exportCSV.Body.String(), "offense_count") || exportCSV.Header().Get("Content-Disposition") != "attachment; filename=blocked-ips.csv" {
		t.Fatalf("GET CSV export = %d %s headers=%v", exportCSV.Code, exportCSV.Body.String(), exportCSV.Header())
	}
	expired, err := repository.Add(ctx, ipblocklist.Entry{CIDR: "198.51.100.9", Type: ipblocklist.BlockTypeTemporary, Reason: "test", ExpiresAt: timePtr(time.Now().Add(time.Hour))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "UPDATE ip_blocklist SET expires_at = ? WHERE id = ?", time.Now().Add(-time.Hour).Unix(), expired.ID); err != nil {
		t.Fatal(err)
	}
	purged, _ := apiRequest(http.MethodDelete, base+"/expired", "")
	if purged.Code != http.StatusOK || !strings.Contains(purged.Body.String(), `"purged":1`) {
		t.Fatalf("DELETE expired blocks = (%d, %s)", purged.Code, purged.Body.String())
	}
	server.persistAutomaticIPBlock("203.0.113.20", time.Hour, 1)
	automatic, err := repository.Check(ctx, "203.0.113.20")
	if err != nil || automatic == nil || !automatic.AutoBlocked || automatic.OffenseCount != 1 || automatic.Reason != "brute_force" {
		t.Fatalf("automatic block lookup = (%+v, %v), want persisted brute-force block", automatic, err)
	}
	server.persistAutomaticIPBlock("203.0.113.20", time.Hour, 1)
	automatic, err = repository.Check(ctx, "203.0.113.20")
	if err != nil || automatic == nil || automatic.OffenseCount != 2 || automatic.Type != ipblocklist.BlockTypeExtended || automatic.ExpiresAt == nil || time.Until(*automatic.ExpiresAt) < 3*time.Hour {
		t.Fatalf("repeat automatic block = (%+v, %v), want persisted four-hour escalation", automatic, err)
	}
}

func timePtr(value time.Time) *time.Time { return &value }

func TestWriteBlockedIPCSVIncludesExpiryAndBlockMetadata(t *testing.T) {
	blockedAt := time.Date(2026, 12, 19, 12, 0, 0, 0, time.FixedZone("east", -5*60*60))
	expiresAt := blockedAt.Add(time.Hour)
	var output bytes.Buffer
	writeBlockedIPCSV(&output, []ipblocklist.Entry{
		{IP: "192.0.2.10", CIDR: "192.0.2.10/32", Type: ipblocklist.BlockTypeTemporary, Reason: "manual", BlockedAt: blockedAt, OffenseCount: 2, BlockedBy: "operator"},
		{IP: "198.51.100.0", CIDR: "198.51.100.0/24", Type: ipblocklist.BlockTypeTemporary, Reason: "abuse", BlockedAt: blockedAt, ExpiresAt: &expiresAt, OffenseCount: 3, AutoBlocked: true, BlockedBy: "system"},
	})
	for _, expected := range []string{"ip,cidr,type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by", "192.0.2.10/32", "", "2,false,operator", "2026-12-19T18:00:00Z", "3,true,system"} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("CSV export omitted %q: %s", expected, output.String())
		}
	}
}
