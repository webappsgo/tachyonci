package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserNotificationPreferencesKeepSecurityEventsLocked(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "notification-owner", Email: "notification-owner@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), users.UserContextKey, user)
	request := func(body string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/users/notifications/preferences", strings.NewReader(body)).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		srv.handleUserNotificationPreferencesAPI(recorder, req, user)
		return recorder
	}
	locked := request(`{"notifications":{"webui":{"password_changed":false},"email":{}}}`)
	if locked.Code != http.StatusBadRequest {
		t.Fatalf("disable required security notice = %d %s", locked.Code, locked.Body.String())
	}
	updated := request(`{"notifications":{"webui":{"api_token_created":false},"email":{"login_alert":true}}}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"password_changed":true`) || !strings.Contains(updated.Body.String(), `"api_token_created":false`) {
		t.Fatalf("save notification preferences = %d %s", updated.Code, updated.Body.String())
	}
	for _, requiredEmail := range []string{"two_factor_changed", "recovery_key_used", "recovery_keys_low"} {
		if !strings.Contains(updated.Body.String(), `"`+requiredEmail+`":true`) {
			t.Errorf("required notification email %q is not enabled by default: %s", requiredEmail, updated.Body.String())
		}
	}
	partial := request(`{"notifications":{"webui":{"profile_updated":false}}}`)
	if partial.Code != http.StatusOK || !strings.Contains(partial.Body.String(), `"api_token_created":false`) || !strings.Contains(partial.Body.String(), `"login_alert":true`) || !strings.Contains(partial.Body.String(), `"profile_updated":false`) {
		t.Fatalf("partial preference update did not preserve other settings: %d %s", partial.Code, partial.Body.String())
	}
	var stored string
	if err := srv.db.QueryRow(context.Background(), "SELECT notifications FROM user_preferences WHERE user_id = ?", user.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "password_changed") || strings.Contains(stored, "login_alert") {
		t.Fatalf("required security preferences were persisted: %s", stored)
	}
}
