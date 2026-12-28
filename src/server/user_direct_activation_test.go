package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestDirectActivationOriginUsesOnlyTrustedProxySchemeAndConfiguredHost(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{
		BaseURL: "/edge", URLDomains: []string{"tachyonci.example.com"},
		TrustedProxies: config.TrustedProxyConfig{Additional: []string{"127.0.0.0/8"}},
	}}}
	request := httptest.NewRequest(http.MethodPost, "http://internal/users", nil)
	request.Host = "attacker.example"
	request.Header.Set("X-Forwarded-Proto", "http")
	if got := srv.directActivationBaseURL(request); got != "https://tachyonci.example.com/edge" {
		t.Fatalf("untrusted activation origin = %q", got)
	}
	request.RemoteAddr = "127.0.0.1:8080"
	srv.TrustedProxyMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if got := srv.directActivationBaseURL(r); got != "http://tachyonci.example.com/edge" {
			t.Errorf("trusted proxy activation origin = %q", got)
		}
	})).ServeHTTP(httptest.NewRecorder(), request)

	srv.config.Server.PublicOrigin = "https://canonical.example.net"
	request.Header.Set("X-Forwarded-Proto", "http")
	srv.TrustedProxyMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if got := srv.directActivationBaseURL(r); got != "https://canonical.example.net/edge" {
			t.Errorf("configured activation origin = %q", got)
		}
	})).ServeHTTP(httptest.NewRecorder(), request)
}

func TestAdminDirectUserCreationCreatesPendingRecordAndActivatesIt(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.URLDomains = []string{"tachyonci.com"}
	srv.config.Server.PublicOrigin = ""
	srv.refreshURLResolver()
	setupToken := srv.TakeSetupTokenForConsole()
	operator, err := srv.adminService.CreatePrimary(context.Background(), setupToken, admin.CreateRequest{
		Username: "direct-operator", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/users", strings.NewReader(`{"username":"direct-user","email":"direct@example.test","role":"moderator"}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(admin.WithContext(request.Context(), operator))
	response := httptest.NewRecorder()
	srv.handleAdminUserCreateAPI(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("direct create = %d %s", response.Code, response.Body.String())
	}
	var created struct {
		Data struct {
			ID            int     `json:"id"`
			Email         string  `json:"email"`
			Status        string  `json:"status"`
			ActivationURL *string `json:"activation_url"`
			Delivery      string  `json:"delivery"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil || created.Data.ID < 1 || created.Data.ActivationURL == nil || created.Data.Status != "pending_activation" || created.Data.Delivery != "unavailable" || created.Data.Email != "d*****@example.test" {
		t.Fatalf("direct create response = %s (%v)", response.Body.String(), err)
	}
	user, err := srv.userService.GetByUsername(context.Background(), "direct-user")
	if err != nil || user.ID != created.Data.ID {
		t.Fatalf("pending account = (%+v, %v)", user, err)
	}
	if user.PasswordHash != "" {
		t.Fatal("pending account stored a password hash before activation")
	}
	if user.Role != "moderator" {
		t.Fatalf("pending account role = %q, want moderator", user.Role)
	}
	if _, err := srv.userService.Login(context.Background(), &users.LoginRequest{Username: "direct-user", Password: "correct-horse-battery"}); err == nil {
		t.Fatal("pending account accepted a password before activation")
	}
	activationURL := *created.Data.ActivationURL
	token := strings.TrimPrefix(activationURL, "https://tachyonci.com/server/auth/activate/")
	validate := httptest.NewRequest(http.MethodGet, activationURL, nil)
	validate.SetPathValue("token", token)
	validation := httptest.NewRecorder()
	srv.handleAuthActivationAPI(validation, validate)
	if validation.Code != http.StatusOK {
		t.Fatalf("validate activation = %d %s", validation.Code, validation.Body.String())
	}
	if _, err := srv.authLifecycle.ValidateActivation(context.Background(), token); err != nil {
		t.Fatalf("GET consumed activation token: %v", err)
	}
	activate := httptest.NewRequest(http.MethodPost, activationURL, strings.NewReader(`{"password":"correct-horse-battery"}`))
	activate.Header.Set("Content-Type", "application/json")
	activate.SetPathValue("token", token)
	activated := httptest.NewRecorder()
	srv.handleAuthActivationAPI(activated, activate)
	if activated.Code != http.StatusOK {
		t.Fatalf("activate direct account = %d %s", activated.Code, activated.Body.String())
	}
	replayRequest := httptest.NewRequest(http.MethodPost, activationURL, strings.NewReader(`{"password":"correct-horse-battery"}`))
	replayRequest.Header.Set("Content-Type", "application/json")
	replayRequest.SetPathValue("token", token)
	replayed := httptest.NewRecorder()
	srv.handleAuthActivationAPI(replayed, replayRequest)
	if replayed.Code != http.StatusNotFound {
		t.Fatalf("activation replay = %d %s, want generic 404", replayed.Code, replayed.Body.String())
	}
	if _, err := srv.userService.Login(context.Background(), &users.LoginRequest{Username: "direct-user", Password: "correct-horse-battery"}); err != nil {
		t.Fatalf("activated account login: %v", err)
	}
}

func TestAdminDirectUserCreationRequiresConfiguredPublicOriginBeforeCreatingAccount(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.URLDomains = nil
	srv.config.Server.PublicOrigin = ""
	srv.refreshURLResolver()
	setupToken := srv.TakeSetupTokenForConsole()
	operator, err := srv.adminService.CreatePrimary(context.Background(), setupToken, admin.CreateRequest{
		Username: "origin-operator", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/users", strings.NewReader(`{"username":"no-origin-user","email":"no-origin@example.test"}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(admin.WithContext(request.Context(), operator))
	response := httptest.NewRecorder()
	srv.handleAdminUserCreateAPI(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "PUBLIC_ORIGIN_REQUIRED") {
		t.Fatalf("creation without public origin = %d %s", response.Code, response.Body.String())
	}
	if _, err := srv.userService.GetByUsername(context.Background(), "no-origin-user"); err == nil {
		t.Fatal("account was created without an activation-link origin")
	}
}

func TestAdminUsersPageCreatesAccountAndShowsActivationLinkWithoutJavaScript(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.URLDomains = []string{"tachyonci.com"}
	srv.config.Server.PublicOrigin = ""
	srv.refreshURLResolver()
	setupToken := srv.TakeSetupTokenForConsole()
	operator, err := srv.adminService.CreatePrimary(context.Background(), setupToken, admin.CreateRequest{
		Username: "page-operator", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	const session = "test-admin-session"
	newRequest := func(method string, body io.Reader) *http.Request {
		request := httptest.NewRequest(method, "/server/administration/users", body)
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
		return request.WithContext(admin.WithContext(request.Context(), operator))
	}
	page := httptest.NewRecorder()
	srv.handleAdminUsers(page, newRequest(http.MethodGet, nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="action" value="create"`) || !strings.Contains(page.Body.String(), "Create an account") {
		t.Fatalf("admin users creation form = %d %s", page.Code, page.Body.String())
	}
	csrfToken, err := srv.csrfManager.GenerateToken("admin:" + session)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"action": {"create"}, "csrf_token": {csrfToken}, "username": {"page-direct-user"}, "email": {"page-direct@example.test"}}
	request := newRequest(http.MethodPost, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	created := httptest.NewRecorder()
	srv.handleAdminUsers(created, request)
	if created.Code != http.StatusOK || !strings.Contains(created.Body.String(), "Account created") || !strings.Contains(created.Body.String(), "https://tachyonci.com/server/auth/activate/") {
		t.Fatalf("admin users create result = %d %s", created.Code, created.Body.String())
	}
	if _, err := srv.userService.GetByUsername(context.Background(), "page-direct-user"); err != nil {
		t.Fatalf("page-created user record: %v", err)
	}
}

func TestActivationPageSupportsCSRFProtectedNoJavaScriptFlow(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	_, token, _, err := srv.authLifecycle.CreatePendingActivation(context.Background(), "nojs-activation", "nojs@example.test", "user", 0)
	if err != nil {
		t.Fatal(err)
	}
	path := "/server/auth/activate/" + token
	get := httptest.NewRequest(http.MethodGet, path, nil)
	get.SetPathValue("token", token)
	page := httptest.NewRecorder()
	srv.handleAuthActivationPage(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `method="post"`) || !strings.Contains(page.Body.String(), `name="csrf_token"`) {
		t.Fatalf("activation form = %d %s", page.Code, page.Body.String())
	}
	var csrf *http.Cookie
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			csrf = cookie
			break
		}
	}
	if csrf == nil || csrf.Value == "" {
		t.Fatal("activation form did not issue a CSRF cookie")
	}
	post := func(withCSRF bool) *httptest.ResponseRecorder {
		form := url.Values{"password": {"activation-password-123"}}
		if withCSRF {
			form.Set("csrf_token", csrf.Value)
		}
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetPathValue("token", token)
		if withCSRF {
			request.AddCookie(csrf)
		}
		response := httptest.NewRecorder()
		srv.handleAuthActivationPage(response, request)
		return response
	}
	if response := post(false); response.Code != http.StatusBadRequest {
		t.Fatalf("activation without CSRF = %d, want 400", response.Code)
	}
	if _, err := srv.authLifecycle.ValidateActivation(context.Background(), token); err != nil {
		t.Fatalf("CSRF rejection consumed activation token: %v", err)
	}
	if response := post(true); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Your account is ready") {
		t.Fatalf("no-JavaScript activation = %d %s", response.Code, response.Body.String())
	}
}
