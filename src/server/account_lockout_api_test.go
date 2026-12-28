package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestLockedAccountsAPIListsAndUnlocksUser(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{Username: "locked-api", Email: "locked-api@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 4; attempt++ {
		if _, err := srv.userService.Login(ctx, &users.LoginRequest{Username: user.Username, Password: "wrong-password"}); !errors.Is(err, users.ErrInvalidCredentials) {
			t.Fatalf("login attempt %d error = %v", attempt+1, err)
		}
	}
	if _, err := srv.userService.Login(ctx, &users.LoginRequest{Username: user.Username, Password: "wrong-password"}); !errors.Is(err, users.ErrLoginLocked) {
		t.Fatalf("fifth login error = %v", err)
	}
	response := httptest.NewRecorder()
	srv.handleLockedAccountsAPI(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET locked accounts status = %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		Data []users.LockedAccount `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Data) != 1 || body.Data[0].Kind != "user" || body.Data[0].ID != user.ID || body.Data[0].LockedUntil.IsZero() {
		t.Fatalf("GET locked accounts data = %+v", body.Data)
	}
	request := httptest.NewRequest(http.MethodDelete, "/", nil)
	request.SetPathValue("kind", "user")
	request.SetPathValue("id", strconv.Itoa(user.ID))
	unlockResponse := httptest.NewRecorder()
	srv.handleUnlockAccountAPI(unlockResponse, request)
	if unlockResponse.Code != http.StatusOK {
		t.Fatalf("DELETE locked account status = %d: %s", unlockResponse.Code, unlockResponse.Body.String())
	}
	if _, err := srv.userService.Login(ctx, &users.LoginRequest{Username: user.Username, Password: "correct-horse-battery"}); err != nil {
		t.Fatalf("login after API unlock: %v", err)
	}
}

func TestLockedAccountsPageListsAndUnlocksUser(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{Username: "locked-page", Email: "locked-page@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 5; attempt++ {
		_, _ = srv.userService.Login(ctx, &users.LoginRequest{Username: user.Username, Password: "wrong-password"})
	}
	account := &admin.Account{ID: 1, Username: "operator", Email: "operator@example.test"}
	getRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/locked-accounts?lang=fr", nil)
	getRequest = getRequest.WithContext(admin.WithContext(getRequest.Context(), account))
	locked, err := srv.userService.ListLockedAccounts(ctx)
	if err != nil || len(locked) != 1 {
		t.Fatalf("list locked user before rendering: count=%d error=%v", len(locked), err)
	}
	wantTime := i18n.FormatTimeWithPreferences(locked[0].LockedUntil, "fr", srv.requestTimeZone(getRequest), "auto", "auto")
	wantDateTime := locked[0].LockedUntil.UTC().Format("2006-01-02T15:04:05Z07:00")
	wantHeading := i18n.T("fr", "admin_locked_accounts.heading")
	getResponse := httptest.NewRecorder()
	srv.handleAdminLockedAccountsPage(getResponse, getRequest)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), wantHeading) || !strings.Contains(getResponse.Body.String(), "/user/"+strconv.Itoa(user.ID)+"/unlock") || !strings.Contains(getResponse.Body.String(), `<time datetime="`+wantDateTime+`">`+wantTime+`</time>`) {
		t.Fatalf("GET locked accounts page status=%d body=%q", getResponse.Code, getResponse.Body.String())
	}

	postPath := "/server/administration/security/locked-accounts/user/" + strconv.Itoa(user.ID) + "/unlock"
	postRequest := httptest.NewRequest(http.MethodPost, postPath, strings.NewReader(url.Values{"csrf_token": {getResponse.Result().Cookies()[0].Value}}.Encode()))
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRequest.AddCookie(getResponse.Result().Cookies()[0])
	postRequest = postRequest.WithContext(admin.WithContext(postRequest.Context(), account))
	postResponse := httptest.NewRecorder()
	srv.handleAdminLockedAccountsPage(postResponse, postRequest)
	if postResponse.Code != http.StatusSeeOther {
		t.Fatalf("POST unlock status=%d body=%q", postResponse.Code, postResponse.Body.String())
	}
	if _, err := srv.userService.Login(ctx, &users.LoginRequest{Username: user.Username, Password: "correct-horse-battery"}); err != nil {
		t.Fatalf("login after page unlock: %v", err)
	}
}
