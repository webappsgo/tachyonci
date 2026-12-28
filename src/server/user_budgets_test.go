package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserBudgetsPageUsesRequestedLanguage(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "budget-localization",
		Email:    "budget-localization@example.test",
		Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/users/budgets?lang=fr", nil)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, user))
	response := httptest.NewRecorder()
	srv.handleUserBudgetsPage(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "Budgets de dépenses") || !strings.Contains(body, "Ressources du compte") || !strings.Contains(body, "Enregistrer les budgets") || !strings.Contains(body, "Instances horaires") {
		t.Fatalf("French budgets page = %d %s", response.Code, body)
	}
}

func TestUserInfrastructurePageUsesRequestedLanguage(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "infrastructure-localization",
		Email:    "infrastructure-localization@example.test",
		Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/users/infrastructure?lang=fr", nil)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, user))
	response := httptest.NewRecorder()
	srv.handleUserInfrastructurePage(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "Connexions d’infrastructure") || !strings.Contains(body, "Ajouter une connexion") || !strings.Contains(body, "Enregistrer la connexion") || !strings.Contains(body, "Google Cloud Storage") {
		t.Fatalf("French infrastructure page = %d %s", response.Code, body)
	}
}
