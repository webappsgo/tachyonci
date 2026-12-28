package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserAPITokenRotationReturnsNewSecretOnlyOnce(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{Username: "rotate-api-user", Email: "rotate-api@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.userService.CreateAPIToken(context.Background(), account.ID, users.CreateAPITokenRequest{Name: "automation", Scope: "read"})
	if err != nil {
		t.Fatal(err)
	}
	tokenID := strconv.FormatInt(token.ID, 10)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens/"+tokenID+"/rotate", nil)
	request.SetPathValue("token_id", tokenID)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, account))
	response := httptest.NewRecorder()
	srv.handleUserAPITokenRotation(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("token rotation = %d %s", response.Code, response.Body.String())
	}
	var payload struct {
		OK   bool `json:"ok"`
		Data struct {
			ID    int64  `json:"id"`
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.OK || payload.Data.ID != token.ID || payload.Data.Token == "" || payload.Data.Token == token.Token {
		t.Fatalf("rotation response = %+v", payload)
	}
	if _, _, err := srv.userService.ResolveAPIToken(context.Background(), token.Token); err == nil {
		t.Fatal("old token still authenticates after rotation")
	}
}

func TestUserTokenDeleteFormRevokesOnlyTheOwnerToken(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{Username: "delete-token-user", Email: "delete-token@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	otherAccount, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{Username: "other-delete-token-user", Email: "other-delete-token@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.userService.CreateAPIToken(context.Background(), account.ID, users.CreateAPITokenRequest{Name: "automation", Scope: "read"})
	if err != nil {
		t.Fatal(err)
	}
	tokenID := strconv.FormatInt(token.ID, 10)
	csrfRequest := httptest.NewRequest(http.MethodPost, "/users/tokens/"+tokenID+"/delete", nil)
	csrfToken, err := srv.csrfManager.GenerateToken(sessionID(csrfRequest))
	if err != nil {
		t.Fatal(err)
	}
	foreignRequest := httptest.NewRequest(http.MethodPost, "/users/tokens/"+tokenID+"/delete", strings.NewReader(url.Values{"csrf_token": {csrfToken}}.Encode()))
	foreignRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	foreignRequest.SetPathValue("token_id", tokenID)
	foreignRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	foreignRequest = foreignRequest.WithContext(context.WithValue(foreignRequest.Context(), users.UserContextKey, otherAccount))
	foreignResponse := httptest.NewRecorder()
	srv.handleUserTokenDeleteForm(foreignResponse, foreignRequest)
	if foreignResponse.Code != http.StatusSeeOther || foreignResponse.Header().Get("Location") != "/users/tokens?revoke=failed" {
		t.Fatalf("foreign token deletion = %d location=%q", foreignResponse.Code, foreignResponse.Header().Get("Location"))
	}
	if _, _, err := srv.userService.ResolveAPIToken(context.Background(), token.Token); err != nil {
		t.Fatal("foreign user revoked the token")
	}
	request := httptest.NewRequest(http.MethodPost, "/users/tokens/"+tokenID+"/delete", strings.NewReader(url.Values{"csrf_token": {csrfToken}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetPathValue("token_id", tokenID)
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, account))
	response := httptest.NewRecorder()
	srv.handleUserTokenDeleteForm(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/tokens?revoked=1" {
		t.Fatalf("token deletion = %d location=%q body=%q", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if _, _, err := srv.userService.ResolveAPIToken(context.Background(), token.Token); err == nil {
		t.Fatal("revoked token still authenticates")
	}
}
