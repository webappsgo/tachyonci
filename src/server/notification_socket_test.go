package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestAdminNotificationWebSocketStreamsAndUpdatesOwnerEvents(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "notification-socket-admin", "correct-horse-battery")
	ctx := context.Background()
	insert := func(title string) int64 {
		t.Helper()
		result, err := srv.db.Exec(ctx, "INSERT INTO admin_notifications (admin_id, type, title, message, url) VALUES (?, ?, ?, ?, ?)", account.ID, "info", title, title+" body", "/server/administration/notifications")
		if err != nil {
			t.Fatalf("insert notification: %v", err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			t.Fatalf("read notification ID: %v", err)
		}
		return id
	}
	firstID := insert("Existing notice")
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.serveNotificationWebSocket(w, r, account.ID, true)
	}))
	defer httpServer.Close()
	endpoint := "ws" + strings.TrimPrefix(httpServer.URL, "http") + "/api/v1/server/administration/notifications/ws"
	connection, _, err := websocket.DefaultDialer.Dial(endpoint, nil)
	if err != nil {
		t.Fatalf("connect notification WebSocket: %v", err)
	}
	defer func() {
		if err := connection.Close(); err != nil {
			t.Errorf("close notification WebSocket: %v", err)
		}
	}()
	_ = connection.SetReadDeadline(time.Now().Add(8 * time.Second))
	var message struct {
		Type  string `json:"type"`
		ID    int64  `json:"id"`
		Count int    `json:"count"`
		Title string `json:"title"`
	}
	if err := connection.ReadJSON(&message); err != nil || message.Type != "unread_count" || message.Count != 1 {
		t.Fatalf("initial unread message = (%+v, %v), want one unread notification", message, err)
	}
	if err := connection.WriteJSON(map[string]any{"type": "read", "id": firstID}); err != nil {
		t.Fatalf("send read frame: %v", err)
	}
	if err := connection.ReadJSON(&message); err != nil || message.Type != "unread_count" || message.Count != 0 {
		t.Fatalf("read-frame count = (%+v, %v), want zero", message, err)
	}
	secondID := insert("Live notice")
	if err := connection.ReadJSON(&message); err != nil || message.Type != "notification" || message.ID != secondID || message.Title != "Live notice" {
		t.Fatalf("live notification = (%+v, %v), want notification %d", message, err, secondID)
	}
	if err := connection.ReadJSON(&message); err != nil || message.Type != "unread_count" || message.Count != 1 {
		t.Fatalf("updated unread count = (%+v, %v), want one", message, err)
	}
	if err := connection.WriteJSON(map[string]string{"type": "pong"}); err != nil {
		t.Fatalf("send pong frame: %v", err)
	}
	if err := connection.WriteJSON(map[string]string{"type": "read_all"}); err != nil {
		t.Fatalf("send read_all frame: %v", err)
	}
	if err := connection.ReadJSON(&message); err != nil || message.Type != "unread_count" || message.Count != 0 {
		t.Fatalf("read_all count = (%+v, %v), want zero", message, err)
	}
	if err := connection.WriteJSON(map[string]string{"type": "subscribe"}); err != nil {
		t.Fatalf("send unsupported frame: %v", err)
	}
	if _, _, err := connection.ReadMessage(); err == nil {
		t.Fatal("unsupported WebSocket frame did not close the connection")
	} else {
		var closeErr *websocket.CloseError
		if !errors.As(err, &closeErr) || closeErr.Code != websocket.ClosePolicyViolation {
			t.Fatalf("unsupported frame close = %v, want code %d", err, websocket.ClosePolicyViolation)
		}
	}
	var unread int
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM admin_notifications WHERE admin_id = ? AND read_at IS NULL", account.ID).Scan(&unread); err != nil || unread != 0 {
		t.Fatalf("unread notifications after read_all = %d, error %v", unread, err)
	}
}
