package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/ipallowlist"
)

func TestAdminSecurityRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]struct{}{
		"GET /api/v1/server/administration/security/reports":                        {},
		"GET /api/v1/server/administration/security/reports/{tracking_id}":          {},
		"PATCH /api/v1/server/administration/security/reports/{tracking_id}":        {},
		"GET /api/v1/server/administration/security/policy":                         {},
		"PUT /api/v1/server/administration/security/policy":                         {},
		"DELETE /api/v1/server/administration/security/policy":                      {},
		"GET /api/v1/server/administration/security/settings":                       {},
		"PATCH /api/v1/server/administration/security/settings":                     {},
		"GET /api/v1/server/administration/security/ratelimit":                      {},
		"PATCH /api/v1/server/administration/security/ratelimit":                    {},
		"GET /api/v1/server/administration/security/allowlist":                      {},
		"POST /api/v1/server/administration/security/allowlist":                     {},
		"DELETE /api/v1/server/administration/security/allowlist/{id}":              {},
		"GET /api/v1/server/administration/security/allowlist/check/{ip}":           {},
		"GET /api/v1/server/administration/security/locked-accounts":                {},
		"DELETE /api/v1/server/administration/security/locked-accounts/{kind}/{id}": {},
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
		t.Errorf("admin security routes missing from RouteRegistry: %v", want)
	}
	patterns := registeredPatterns(srv.router)
	for key := range map[string]struct{}{
		"GET /api/v1/server/administration/security/reports":                        {},
		"GET /api/v1/server/administration/security/reports/{tracking_id}":          {},
		"PATCH /api/v1/server/administration/security/reports/{tracking_id}":        {},
		"GET /api/v1/server/administration/security/policy":                         {},
		"PUT /api/v1/server/administration/security/policy":                         {},
		"DELETE /api/v1/server/administration/security/policy":                      {},
		"GET /api/v1/server/administration/security/settings":                       {},
		"PATCH /api/v1/server/administration/security/settings":                     {},
		"GET /api/v1/server/administration/security/ratelimit":                      {},
		"PATCH /api/v1/server/administration/security/ratelimit":                    {},
		"GET /api/v1/server/administration/security/allowlist":                      {},
		"POST /api/v1/server/administration/security/allowlist":                     {},
		"DELETE /api/v1/server/administration/security/allowlist/{id}":              {},
		"GET /api/v1/server/administration/security/allowlist/check/{ip}":           {},
		"GET /api/v1/server/administration/security/locked-accounts":                {},
		"DELETE /api/v1/server/administration/security/locked-accounts/{kind}/{id}": {},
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

func TestAllowlistAPICRUDCheckAndAudit(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	allowlist, err := ipallowlist.New(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{ipAllowlist: allowlist, auditService: audit.NewService(audit.NewSQLRepositoryWithDatabase(db), nil)}
	adminCtx := admin.WithContext(ctx, &admin.Account{ID: 7, Username: "operator"})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/allowlist", strings.NewReader(`{"cidr":"192.0.2.10","note":""}`)).WithContext(adminCtx)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	srv.handleAllowlistAPI(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"cidr":"192.0.2.10/32"`) || !strings.Contains(response.Body.String(), `"description":"(no description)"`) {
		t.Fatalf("add status/body = %d %s", response.Code, response.Body.String())
	}
	duplicate := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/allowlist", strings.NewReader(`{"cidr":"192.0.2.10/32"}`)).WithContext(adminCtx)
	duplicateResponse := httptest.NewRecorder()
	srv.handleAllowlistAPI(duplicateResponse, duplicate)
	if duplicateResponse.Code != http.StatusConflict {
		t.Fatalf("duplicate add status = %d, want %d", duplicateResponse.Code, http.StatusConflict)
	}
	legacyDescription := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/allowlist", strings.NewReader(`{"cidr":"192.0.2.11","description":"legacy"}`)).WithContext(adminCtx)
	legacyDescription.Header.Set("Content-Type", "application/json")
	legacyResponse := httptest.NewRecorder()
	srv.handleAllowlistAPI(legacyResponse, legacyDescription)
	if legacyResponse.Code != http.StatusBadRequest {
		t.Fatalf("unsupported allowlist description field status = %d, want 400", legacyResponse.Code)
	}
	invalidCIDR := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/allowlist", strings.NewReader(`{"cidr":"not-an-ip"}`)).WithContext(adminCtx)
	invalidCIDR.Header.Set("Content-Type", "application/json")
	invalidCIDR.Header.Set("Accept-Language", "fr")
	invalidCIDRResponse := httptest.NewRecorder()
	srv.handleAllowlistAPI(invalidCIDRResponse, invalidCIDR)
	if invalidCIDRResponse.Code != http.StatusBadRequest || !strings.Contains(invalidCIDRResponse.Body.String(), "Saisissez une adresse IP ou un CIDR valide.") {
		t.Fatalf("localized invalid CIDR response = %d %s", invalidCIDRResponse.Code, invalidCIDRResponse.Body.String())
	}
	entries, err := allowlist.List(ctx)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries = %+v, %v", entries, err)
	}
	checkRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/allowlist/check/192.0.2.10", nil).WithContext(adminCtx)
	checkRequest.SetPathValue("ip", "192.0.2.10")
	checkResponse := httptest.NewRecorder()
	srv.handleAllowlistCheckAPI(checkResponse, checkRequest)
	if checkResponse.Code != http.StatusOK || !strings.Contains(checkResponse.Body.String(), `"allowlisted":true`) {
		t.Fatalf("check status/body = %d %s", checkResponse.Code, checkResponse.Body.String())
	}
	id := entries[0].ID
	deleteRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/security/allowlist/"+id, nil).WithContext(adminCtx)
	deleteRequest.SetPathValue("id", id)
	deleteResponse := httptest.NewRecorder()
	srv.handleAllowlistEntryAPI(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusOK {
		t.Fatalf("delete status/body = %d %s", deleteResponse.Code, deleteResponse.Body.String())
	}
	missingRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/security/allowlist/"+id, nil).WithContext(adminCtx)
	missingRequest.SetPathValue("id", id)
	missingResponse := httptest.NewRecorder()
	srv.handleAllowlistEntryAPI(missingResponse, missingRequest)
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("missing delete status = %d, want %d", missingResponse.Code, http.StatusNotFound)
	}
	for _, action := range []string{"security.ip_allowlisted", "security.ip_allowlist_removed"} {
		events, err := srv.auditService.Query(ctx, &audit.AuditFilter{Action: action, Limit: 5})
		if err != nil || len(events) != 1 {
			t.Errorf("audit events %q = %+v, %v", action, events, err)
		}
	}
}
