package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	users "github.com/webappsgo/tachyonci/src/user"
)

func TestPendingAccountEmailChangeSwitchesOnlyAfterVerification(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	account, err := srv.userService.Register(ctx, &users.CreateUserRequest{Username: "email-change", Email: "email-change@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	const token = "single-use-account-email-token"
	digest := sha256.Sum256([]byte(token))
	now := time.Now().UTC().Unix()
	if _, err := srv.db.Exec(ctx, `INSERT INTO user_email_change_tokens (token_hash, user_id, kind, email, created_at, expires_at, used_at) VALUES (?, ?, 'account', ?, ?, ?, NULL)`, hex.EncodeToString(digest[:]), account.ID, "new-email@example.test", now, now+3600); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/server/auth/verify/"+token, nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Confirm email address") {
		t.Fatalf("account email confirmation GET = %d: %s", response.Code, response.Body.String())
	}
	pending, err := srv.validatePendingUserEmailChange(request, token)
	if err != nil || !pending {
		t.Fatalf("account email confirmation GET consumed token = (%t, %v)", pending, err)
	}
	unchanged, err := srv.userService.GetByID(ctx, account.ID)
	if err != nil || unchanged.Email != account.Email {
		t.Fatalf("account email changed during confirmation GET = (%+v, %v)", unchanged, err)
	}
	var csrf *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			csrf = cookie
			break
		}
	}
	if csrf == nil {
		t.Fatal("account email confirmation form GET did not set its CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf.Value}}
	postRequest := httptest.NewRequest(http.MethodPost, "/server/auth/verify/"+token, strings.NewReader(form.Encode()))
	postRequest.Header.Set("Accept", "text/html")
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRequest.AddCookie(csrf)
	postResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(postResponse, postRequest)
	if postResponse.Code != http.StatusOK || !strings.Contains(postResponse.Body.String(), "Your email address has been verified.") {
		t.Fatalf("account email confirmation POST = %d: %s", postResponse.Code, postResponse.Body.String())
	}
	updated, err := srv.userService.GetByID(ctx, account.ID)
	if err != nil || updated.Email != "new-email@example.test" {
		t.Fatalf("updated account email = (%+v, %v)", updated, err)
	}
	verified, err := srv.authLifecycle.IsEmailVerified(ctx, account.ID)
	if err != nil || !verified {
		t.Fatalf("new account email verified = (%t, %v)", verified, err)
	}
	if handled, _, err := srv.verifyPendingUserEmailChange(request, token); handled || err != nil {
		t.Fatalf("replayed verification result = (%t, %v), want unhandled expired token", handled, err)
	}
}

func TestEmailVerificationPageGETDoesNotConsumeToken(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	account, err := srv.userService.Register(ctx, &users.CreateUserRequest{Username: "verification-page", Email: "verification-page@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.authLifecycle.CreateEmailVerificationToken(ctx, account.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/server/auth/verify/"+token, nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Confirm email address") {
		t.Fatalf("verification confirmation GET = %d: %s", response.Code, response.Body.String())
	}
	if err := srv.authLifecycle.ValidateEmail(ctx, token); err != nil {
		t.Fatalf("verification page GET consumed the token: %v", err)
	}
	verified, err := srv.authLifecycle.IsEmailVerified(ctx, account.ID)
	if err != nil || verified {
		t.Fatalf("GET verified email = (%t, %v), want false", verified, err)
	}
	var csrf *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			csrf = cookie
			break
		}
	}
	if csrf == nil {
		t.Fatal("verification form GET did not set its CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf.Value}}
	postRequest := httptest.NewRequest(http.MethodPost, "/server/auth/verify/"+token, strings.NewReader(form.Encode()))
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRequest.Header.Set("Accept", "text/html")
	postRequest.AddCookie(csrf)
	postResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(postResponse, postRequest)
	if postResponse.Code != http.StatusOK || !strings.Contains(postResponse.Body.String(), "Your email address has been verified.") {
		t.Fatalf("verification confirmation POST = %d: %s", postResponse.Code, postResponse.Body.String())
	}
	verified, err = srv.authLifecycle.IsEmailVerified(ctx, account.ID)
	if err != nil || !verified {
		t.Fatalf("POST verified email = (%t, %v), want true", verified, err)
	}
	if err := srv.authLifecycle.ValidateEmail(ctx, token); !errors.Is(err, users.ErrInvalidLifecycleToken) {
		t.Fatalf("POST token validation error = %v, want consumed token", err)
	}
}

func TestPendingNotificationEmailChangeDoesNotChangeAccountAddress(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	account, err := srv.userService.Register(ctx, &users.CreateUserRequest{Username: "notification-change", Email: "notification-change@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.loadUserEmailSettings(httptest.NewRequest("GET", "/users/settings/email", nil), account); err != nil {
		t.Fatal(err)
	}
	const token = "single-use-notification-email-token"
	digest := sha256.Sum256([]byte(token))
	now := time.Now().UTC().Unix()
	if _, err := srv.db.Exec(ctx, `INSERT INTO user_email_change_tokens (token_hash, user_id, kind, email, created_at, expires_at, used_at) VALUES (?, ?, 'notification', ?, ?, ?, NULL)`, hex.EncodeToString(digest[:]), account.ID, "notify@example.test", now, now+3600); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/server/auth/verify/"+token, nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Confirm email address") {
		t.Fatalf("notification email confirmation GET = %d: %s", response.Code, response.Body.String())
	}
	pending, err := srv.validatePendingUserEmailChange(request, token)
	if err != nil || !pending {
		t.Fatalf("notification email confirmation GET consumed token = (%t, %v)", pending, err)
	}
	updated, err := srv.userService.GetByID(ctx, account.ID)
	if err != nil || updated.Email != account.Email {
		t.Fatalf("account address changed during notification confirmation GET = (%+v, %v)", updated, err)
	}
	var csrf *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			csrf = cookie
			break
		}
	}
	if csrf == nil {
		t.Fatal("notification email confirmation form GET did not set its CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf.Value}}
	postRequest := httptest.NewRequest(http.MethodPost, "/server/auth/verify/"+token, strings.NewReader(form.Encode()))
	postRequest.Header.Set("Accept", "text/html")
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRequest.AddCookie(csrf)
	postResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(postResponse, postRequest)
	if postResponse.Code != http.StatusOK || !strings.Contains(postResponse.Body.String(), "Your email address has been verified.") {
		t.Fatalf("notification email confirmation POST = %d: %s", postResponse.Code, postResponse.Body.String())
	}
	data, err := srv.loadUserEmailSettings(httptest.NewRequest("GET", "/users/settings/email", nil), updated)
	if err != nil || data.NotificationEmail != "notify@example.test" || !data.NotificationVerified {
		t.Fatalf("notification email setting = (%+v, %v)", data, err)
	}
}
