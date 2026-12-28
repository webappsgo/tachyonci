package audit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestAuditHandlersQueryStatusConfigurationAndCleanup(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	service := NewService(NewSQLRepositoryWithDatabase(db), &Config{Enabled: true, Retention: time.Hour})
	handlers := NewHandlers(service)
	if err := service.Log(ctx, &AuditEvent{Timestamp: time.Now().Add(-2 * time.Hour), Action: ActionBuildTrigger, Resource: ResourceBuild, Success: true}); err != nil {
		t.Fatal(err)
	}
	if err := service.Log(ctx, &AuditEvent{Timestamp: time.Now(), UserID: 17, Action: ActionUserLogin, Resource: ResourceUser, Success: false}); err != nil {
		t.Fatal(err)
	}
	if err := service.Log(ctx, &AuditEvent{Timestamp: time.Now(), UserID: 18, Username: "other-user", Action: ActionUserLogin, Resource: ResourceUser, Success: false}); err != nil {
		t.Fatal(err)
	}

	query := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/audit/events?action=user.login&success=false&limit=1&offset=0", nil)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, &users.User{ID: 17}))
	handlers.ListEvents(query, request)
	if query.Code != http.StatusOK || !strings.Contains(query.Body.String(), `"ok":true`) || !strings.Contains(query.Body.String(), `"total":1`) {
		t.Fatalf("ListEvents() = %d %s", query.Code, query.Body.String())
	}

	adminUserQuery := httptest.NewRecorder()
	adminUserRequest := httptest.NewRequest(http.MethodGet, "/api/v1/audit/events?user_id=18", nil)
	adminUserRequest = adminUserRequest.WithContext(context.WithValue(adminUserRequest.Context(), users.UserContextKey, &users.User{ID: 17, IsAdmin: true}))
	handlers.ListEvents(adminUserQuery, adminUserRequest)
	if adminUserQuery.Code != http.StatusOK || !strings.Contains(adminUserQuery.Body.String(), `"total":1`) || !strings.Contains(adminUserQuery.Body.String(), `"user_id":17`) || strings.Contains(adminUserQuery.Body.String(), `"user_id":18`) {
		t.Fatalf("ListEvents(regular-user admin override) = %d %s", adminUserQuery.Code, adminUserQuery.Body.String())
	}

	status := httptest.NewRecorder()
	handlers.GetStatus(status, httptest.NewRequest(http.MethodGet, "/api/v1/audit/status", nil))
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"enabled":true`) {
		t.Fatalf("GetStatus() = %d %s", status.Code, status.Body.String())
	}
	badConfig := httptest.NewRecorder()
	handlers.UpdateConfig(badConfig, httptest.NewRequest(http.MethodPut, "/api/v1/audit/config", strings.NewReader("{")))
	if badConfig.Code != http.StatusBadRequest {
		t.Fatalf("UpdateConfig(malformed) status = %d", badConfig.Code)
	}
	update := httptest.NewRecorder()
	handlers.UpdateConfig(update, httptest.NewRequest(http.MethodPut, "/api/v1/audit/config", strings.NewReader(`{"enabled":false,"retention":"2h"}`)))
	if update.Code != http.StatusOK || service.IsEnabled() || service.GetRetention() != 2*time.Hour {
		t.Fatalf("UpdateConfig() = %d, enabled=%t retention=%s", update.Code, service.IsEnabled(), service.GetRetention())
	}
	cleanup := httptest.NewRecorder()
	handlers.TriggerCleanup(cleanup, httptest.NewRequest(http.MethodPost, "/api/v1/audit/cleanup", nil))
	if cleanup.Code != http.StatusOK || !strings.Contains(cleanup.Body.String(), `"deleted":0`) {
		t.Fatalf("TriggerCleanup(disabled) = %d %s", cleanup.Code, cleanup.Body.String())
	}
}
