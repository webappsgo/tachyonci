package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/user"
)

func TestNotificationWebSocketHandlersRejectMissingIdentityAndForeignOrigin(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	t.Run("admin requires a session", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/operator/notifications/ws", nil)
		request.SetPathValue("admin_username", "operator")
		response := httptest.NewRecorder()
		srv.handleAdminNotificationsWebSocket(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated admin WebSocket = %d, want 401", response.Code)
		}
	})
	t.Run("admin requires its own origin", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodGet, "/server/administration/operator/notifications/ws", nil)
		request.SetPathValue("admin_username", "operator")
		request.Header.Set("Origin", "https://attacker.example")
		account := &admin.Account{ID: 7, Username: "operator"}
		request = request.WithContext(admin.WithContext(request.Context(), account))
		response := httptest.NewRecorder()
		srv.handleAdminNotificationsWebSocket(response, request)
		if response.Code != http.StatusForbidden {
			t.Fatalf("foreign-origin admin WebSocket = %d, want 403", response.Code)
		}
	})
	t.Run("user requires a regular account", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/users/notifications/ws", nil)
		response := httptest.NewRecorder()
		srv.handleUserNotificationsWebSocket(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated user WebSocket = %d, want 401", response.Code)
		}
		adminUser := &user.User{ID: 3, Username: "operator", IsAdmin: true}
		request = request.WithContext(context.WithValue(request.Context(), user.UserContextKey, adminUser))
		response = httptest.NewRecorder()
		srv.handleUserNotificationsWebSocket(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("admin account on user WebSocket = %d, want 401", response.Code)
		}
	})
	t.Run("user requires its own origin", func(t *testing.T) {
		regularUser := &user.User{ID: 11, Username: "regular"}
		request := httptest.NewRequest(http.MethodGet, "/users/notifications/ws", nil)
		request.Header.Set("Origin", "https://attacker.example")
		request = request.WithContext(context.WithValue(request.Context(), user.UserContextKey, regularUser))
		response := httptest.NewRecorder()
		srv.handleUserNotificationsWebSocket(response, request)
		if response.Code != http.StatusForbidden {
			t.Fatalf("foreign-origin user WebSocket = %d, want 403", response.Code)
		}
	})
}
