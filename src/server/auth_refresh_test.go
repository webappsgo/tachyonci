package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestCookieSessionRefreshRouteContract(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "refresh-route-user", Email: "refresh-route@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	userToken, err := srv.authManager.GenerateToken(user)
	if err != nil {
		t.Fatal(err)
	}
	setupToken := srv.TakeSetupTokenForConsole()
	adminAccount, err := srv.adminService.CreatePrimary(ctx, setupToken, admin.CreateRequest{
		Username: "refresh-route-admin", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	adminToken, err := srv.adminSessions.Generate(adminAccount)
	if err != nil {
		t.Fatal(err)
	}
	originalUserClaims, err := srv.authManager.ValidateToken(userToken)
	if err != nil {
		t.Fatal(err)
	}

	bearerRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	bearerRequest.Header.Set("Authorization", "Bearer "+userToken)
	bearerResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(bearerResponse, bearerRequest)
	if bearerResponse.Code != http.StatusBadRequest {
		t.Fatalf("bearer refresh = %d, want 400: %s", bearerResponse.Code, bearerResponse.Body.String())
	}

	ambiguousRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	ambiguousRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: adminToken})
	ambiguousRequest.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: userToken})
	ambiguousResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(ambiguousResponse, ambiguousRequest)
	if ambiguousResponse.Code != http.StatusBadRequest || !strings.Contains(ambiguousResponse.Body.String(), "AMBIGUOUS_SESSION") {
		t.Fatalf("ambiguous refresh = %d %s, want 400 AMBIGUOUS_SESSION", ambiguousResponse.Code, ambiguousResponse.Body.String())
	}
	if _, err := srv.authManager.ValidateToken(userToken); err != nil {
		t.Fatalf("ambiguous refresh rotated user session: %v", err)
	}
	if _, err := srv.adminSessions.Validate(adminToken); err != nil {
		t.Fatalf("ambiguous refresh rotated admin session: %v", err)
	}

	refreshRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	refreshRequest.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: userToken})
	refreshRequest.Header.Set("Origin", "https://cross-site.example.test")
	refreshRequest.Header.Set("Sec-Fetch-Site", "cross-site")
	refreshResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(refreshResponse, refreshRequest)
	if refreshResponse.Code != http.StatusOK {
		t.Fatalf("cookie refresh = %d %s, want 200", refreshResponse.Code, refreshResponse.Body.String())
	}
	var payload struct {
		Data struct {
			ExpiresAt string `json:"expires_at"`
		} `json:"data"`
	}
	if err := json.Unmarshal(refreshResponse.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	expiresAt, err := time.Parse(time.RFC3339, payload.Data.ExpiresAt)
	if err != nil || !expiresAt.After(time.Now()) || !expiresAt.Before(originalUserClaims.ExpiresAt.Time) {
		t.Fatalf("refresh expires_at = %q, original absolute expiry = %v, error = %v", payload.Data.ExpiresAt, originalUserClaims.ExpiresAt.Time, err)
	}
	var rotatedToken string
	for _, cookie := range refreshResponse.Result().Cookies() {
		if cookie.Name == users.AuthCookieName {
			rotatedToken = cookie.Value
		}
	}
	if rotatedToken == "" || rotatedToken == userToken {
		t.Fatalf("refresh session cookie was not rotated: old=%q new=%q", userToken, rotatedToken)
	}
	if _, err := srv.authManager.ValidateToken(userToken); err == nil {
		t.Fatal("old user session remained valid after refresh")
	}
	if _, err := srv.authManager.ValidateToken(rotatedToken); err != nil {
		t.Fatalf("rotated user session is invalid: %v", err)
	}
	rotatedClaims, err := srv.authManager.ValidateToken(rotatedToken)
	if err != nil {
		t.Fatal(err)
	}
	if !rotatedClaims.ExpiresAt.Equal(originalUserClaims.ExpiresAt.Time) {
		t.Fatalf("refresh reset absolute user session expiry: got %v, want %v", rotatedClaims.ExpiresAt, originalUserClaims.ExpiresAt)
	}

	replayResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(replayResponse, refreshRequest)
	if replayResponse.Code != http.StatusUnauthorized {
		t.Fatalf("replayed refresh = %d, want 401: %s", replayResponse.Code, replayResponse.Body.String())
	}

	adminRefreshRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	adminRefreshRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: adminToken})
	adminRefreshResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(adminRefreshResponse, adminRefreshRequest)
	if adminRefreshResponse.Code != http.StatusOK {
		t.Fatalf("admin cookie refresh = %d %s, want 200", adminRefreshResponse.Code, adminRefreshResponse.Body.String())
	}
	var rotatedAdminToken string
	for _, cookie := range adminRefreshResponse.Result().Cookies() {
		if cookie.Name == admin.AdminCookieName {
			rotatedAdminToken = cookie.Value
		}
	}
	if rotatedAdminToken == "" || rotatedAdminToken == adminToken {
		t.Fatalf("admin session cookie was not rotated: old=%q new=%q", adminToken, rotatedAdminToken)
	}
	if _, err := srv.adminSessions.Validate(adminToken); err == nil {
		t.Fatal("old admin session remained valid after refresh")
	}
	if _, err := srv.adminSessions.Validate(rotatedAdminToken); err != nil {
		t.Fatalf("rotated admin session is invalid: %v", err)
	}
}
