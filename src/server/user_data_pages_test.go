package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserDataPagesUseRequestedLanguage(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "data-localization",
		Email:    "data-localization@example.test",
		Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	userContext := context.WithValue(ctx, users.UserContextKey, user)
	request := func(path string, handler http.HandlerFunc) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(userContext)
		response := httptest.NewRecorder()
		handler(response, req)
		return response
	}
	deletion := request("/users/data/delete?lang=fr", srv.handleUserDataDelete)
	if deletion.Code != http.StatusOK || !strings.Contains(deletion.Body.String(), "Supprimer votre compte") || !strings.Contains(deletion.Body.String(), "Demander la suppression du compte") {
		t.Fatalf("French deletion page = %d %s", deletion.Code, deletion.Body.String())
	}
	export := request("/users/data/export?lang=fr", srv.handleUserDataExportPage)
	if export.Code != http.StatusOK || !strings.Contains(export.Body.String(), "Exportation de vos données") || !strings.Contains(export.Body.String(), "Demander une exportation") {
		t.Fatalf("French export page = %d %s", export.Code, export.Body.String())
	}
	status := httptest.NewRecorder()
	statusRequest := httptest.NewRequest(http.MethodGet, "/users/data/requests/test/status?lang=fr", nil).WithContext(userContext)
	statusRequest.SetPathValue("request_id", "test")
	srv.handleUserDataRequestStatusCapability(status, statusRequest)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), "Statut de la demande de suppression") || !strings.Contains(status.Body.String(), "Vérifier le statut une fois") {
		t.Fatalf("French deletion status page = %d %s", status.Code, status.Body.String())
	}
}
