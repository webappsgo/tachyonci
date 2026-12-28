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

	"github.com/webappsgo/tachyonci/src/admin"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestAdminRoleAPIAndTransactionalReplacement(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	setupToken := srv.TakeSetupTokenForConsole()
	owner, err := srv.adminService.CreatePrimary(ctx, setupToken, admin.CreateRequest{Username: "role-api-owner", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	adminToken, err := srv.adminService.CreateLoginAPIToken(ctx, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+adminToken.Token)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		return response
	}
	base := "/api/v1/server/administration/roles"
	listed := call(http.MethodGet, base, "")
	if listed.Code != http.StatusOK {
		t.Fatalf("list roles = %d: %s", listed.Code, listed.Body.String())
	}
	var listEnvelope struct {
		Data []users.Role `json:"data"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &listEnvelope); err != nil {
		t.Fatal(err)
	}
	if len(listEnvelope.Data) != 3 {
		t.Fatalf("built-in roles = %+v, want three", listEnvelope.Data)
	}

	created := call(http.MethodPost, base, `{"name":"read-only","permissions":["read"]}`)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"name":"read-only"`) {
		t.Fatalf("create custom role = %d: %s", created.Code, created.Body.String())
	}
	var createEnvelope struct {
		Data users.Role `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createEnvelope); err != nil {
		t.Fatal(err)
	}
	customRole := createEnvelope.Data
	if customRole.ID < 1 || customRole.Builtin || len(customRole.Permissions) != 1 || customRole.Permissions[0] != "read" {
		t.Fatalf("created custom role = %+v", customRole)
	}
	if duplicate := call(http.MethodPost, base, `{"name":"READ-ONLY","permissions":["read"]}`); duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate normalized role = %d, want 409: %s", duplicate.Code, duplicate.Body.String())
	}
	if invalid := call(http.MethodPost, base, `{"name":"invalid-role","permissions":["unknown"]}`); invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown permission = %d, want 422: %s", invalid.Code, invalid.Body.String())
	}
	if builtin := call(http.MethodPatch, base+"/1", `{"name":"changed","permissions":["read"]}`); builtin.Code != http.StatusForbidden {
		t.Fatalf("built-in role update = %d, want 403: %s", builtin.Code, builtin.Body.String())
	}

	account, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "role-replacement-user", Email: "role-replacement@example.test", Password: "correct-horse-battery", Role: customRole.Name,
	})
	if err != nil {
		t.Fatalf("create user assigned custom role: %v", err)
	}
	rolePath := base + "/" + strconv.FormatInt(customRole.ID, 10)
	if missing := call(http.MethodDelete, rolePath, `{}`); missing.Code != http.StatusUnprocessableEntity {
		t.Fatalf("delete without replacement role = %d, want 422: %s", missing.Code, missing.Body.String())
	}
	if invalid := call(http.MethodDelete, rolePath, `{"replacement_role_id":"3"}`); invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("string replacement_role_id = %d, want 422: %s", invalid.Code, invalid.Body.String())
	}
	if builtin := call(http.MethodDelete, base+"/3", `{"replacement_role_id":2}`); builtin.Code != http.StatusForbidden {
		t.Fatalf("built-in role delete = %d, want 403: %s", builtin.Code, builtin.Body.String())
	}
	if stale := call(http.MethodGet, base+"/9999", ""); stale.Code != http.StatusUnprocessableEntity {
		t.Fatalf("stale role ID = %d, want 422: %s", stale.Code, stale.Body.String())
	}
	deleted := call(http.MethodDelete, rolePath, `{"replacement_role_id":3}`)
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("delete custom role = %d, want 204: %s", deleted.Code, deleted.Body.String())
	}
	if account.Role != customRole.Name {
		t.Fatalf("in-memory account role changed during delete: %q", account.Role)
	}
	reloaded, err := srv.userService.GetByUsername(ctx, account.Username)
	if err != nil || reloaded.Role != "user" {
		t.Fatalf("user role after transactional replacement = %+v, %v; want user", reloaded, err)
	}
}

func TestAdminRolePageRendersAndCreatesCustomRole(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	setupToken := srv.TakeSetupTokenForConsole()
	owner, err := srv.adminService.CreatePrimary(ctx, setupToken, admin.CreateRequest{Username: "role-page-owner", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	session, err := srv.adminSessions.Generate(owner)
	if err != nil {
		t.Fatal(err)
	}
	path := "/server/administration/users/roles"
	get := httptest.NewRequest(http.MethodGet, path, nil)
	get.Header.Set("Accept", "text/html")
	get.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	page := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(page, get)
	if page.Code != http.StatusOK {
		t.Fatalf("GET roles page = %d: %s", page.Code, page.Body.String())
	}
	for _, expected := range []string{"Create role", "admin", "moderator", "user"} {
		if !strings.Contains(page.Body.String(), expected) {
			t.Errorf("roles page omitted %q", expected)
		}
	}
	builtinRequest := httptest.NewRequest(http.MethodGet, path+"/1", nil)
	builtinRequest.Header.Set("Accept", "text/html")
	builtinRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	builtinPage := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(builtinPage, builtinRequest)
	if builtinPage.Code != http.StatusOK || !strings.Contains(builtinPage.Body.String(), "disabled") {
		t.Fatalf("built-in role edit page must show immutable permissions: %d %s", builtinPage.Code, builtinPage.Body.String())
	}
	csrfToken := ""
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			csrfToken = cookie.Value
		}
	}
	if csrfToken == "" {
		t.Fatal("roles page did not issue a CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrfToken}, "name": {"page-reader"}, "permissions": {"read"}}
	post := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	created := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(created, post)
	if created.Code != http.StatusSeeOther || created.Header().Get("Location") != path+"?saved=1" {
		t.Fatalf("POST role create = %d Location=%q: %s", created.Code, created.Header().Get("Location"), created.Body.String())
	}
	if _, err := users.NewRepository(srv.db).GetRoleByName(ctx, "page-reader"); err != nil {
		t.Fatalf("page-created role was not persisted: %v", err)
	}
}
