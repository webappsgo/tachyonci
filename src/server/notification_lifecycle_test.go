package server

import (
	"context"
	"net/http/httptest"
	"testing"

	users "github.com/webappsgo/tachyonci/src/user"
)

func TestRequiredUserSecurityNotificationsAreStored(t *testing.T) {
	server := newRouterIntegrationServer(t)
	account, err := server.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "notification-security-user", Email: "notification-security-user@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	request := httptest.NewRequest("POST", "/users/security", nil)
	server.notifyUserPasswordChanged(request, account.ID)
	server.notifyRecoveryKeyUsed(context.Background(), request, account.ID, false, 5)
	server.notifyRecoveryKeyUsed(context.Background(), request, account.ID, false, 3)
	var count int
	if err := server.db.QueryRow(context.Background(), "SELECT COUNT(*) FROM user_notifications WHERE user_id = ?", account.ID).Scan(&count); err != nil {
		t.Fatalf("count user security notifications: %v", err)
	}
	if count != 4 {
		t.Fatalf("required security notifications = %d, want password change, two key-use confirmations, and one low-key alert", count)
	}
}
