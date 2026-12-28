package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserConsentsPageUsesRequestedLanguage(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "consent-localization",
		Email:    "consent-localization@example.test",
		Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/users/consents?lang=fr", nil)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, user))
	response := httptest.NewRecorder()
	srv.handleUserConsents(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "Préférences de consentement") || !strings.Contains(body, "Autoriser les cookies de préférences") || !strings.Contains(body, "Enregistrer les choix de consentement") || !strings.Contains(body, "Historique du consentement du compte") {
		t.Fatalf("French consent page = %d %s", response.Code, body)
	}
}
