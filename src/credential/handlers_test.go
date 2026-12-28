package credential

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	users "github.com/webappsgo/tachyonci/src/user"
)

func TestCredentialHandlersUseAuthenticatedUserContext(t *testing.T) {
	service, ctx := newCredentialServiceTest(t)
	handler := NewHandler(service)
	request := httptest.NewRequest(http.MethodGet, "/api/v7/credentials/user", nil)
	request = request.WithContext(context.WithValue(ctx, users.UserContextKey, &users.User{ID: 1}))
	response := httptest.NewRecorder()
	handler.ListUserCredentials(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("ListUserCredentials() status = %d, body %q", response.Code, response.Body.String())
	}
}

func TestCredentialHandlersRejectSpoofedUserIDHeader(t *testing.T) {
	service, _ := newCredentialServiceTest(t)
	handler := NewHandler(service)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/credentials/user", nil)
	request.Header.Set("X-User-ID", "1")
	response := httptest.NewRecorder()
	handler.ListUserCredentials(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("ListUserCredentials(X-User-ID) status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
}
