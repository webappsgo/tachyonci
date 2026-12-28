package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	users "github.com/webappsgo/tachyonci/src/user"
)

func TestRegisterPageUsesRequestedLocale(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/auth/register?lang=fr", nil)
	response := httptest.NewRecorder()
	srv.handleRegisterPage(response, request)
	for _, expected := range []string{"Créer un compte TachyonCI test", "Nom d’utilisateur", "Adresse e-mail", "Mot de passe", "Vous avez déjà un compte ?", "Se connecter"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("registration page missing %q (status %d)", expected, response.Code)
		}
	}
}

func TestLoginPageUsesRequestedLocale(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/auth/login?lang=fr", nil)
	response := httptest.NewRecorder()
	srv.renderLoginPage(response, request, "")
	for _, expected := range []string{"Connexion à TachyonCI test", "Nom d’utilisateur, e-mail ou identifiant utilisateur", "Mot de passe oublié ?", "Nom d’utilisateur oublié ?", "Se connecter avec une clé d’accès"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("login page missing %q (status %d)", expected, response.Code)
		}
	}
}

func TestRegisterPageCreatesUserSession(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	get := httptest.NewRecorder()
	srv.handleRegisterPage(get, httptest.NewRequest(http.MethodGet, "/server/auth/register", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "Create a TachyonCI test account") {
		t.Fatalf("registration page status=%d body=%s", get.Code, get.Body.String())
	}
	csrf := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(get.Body.String())
	if len(csrf) != 2 {
		t.Fatal("registration page did not render a CSRF token")
	}
	cookie := get.Result().Cookies()
	if len(cookie) == 0 {
		t.Fatal("registration page did not set its CSRF cookie")
	}
	form := url.Values{
		"csrf_token": {csrf[1]}, "username": {"new-account"},
		"email": {"new-account@example.test"}, "password": {"correct-horse-battery"},
		"confirm_password": {"different-password"},
	}
	if !strings.Contains(get.Body.String(), `name="confirm_password"`) {
		t.Fatal("registration page is missing password confirmation")
	}
	postMismatch := httptest.NewRequest(http.MethodPost, "/server/auth/register", strings.NewReader(form.Encode()))
	postMismatch.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postMismatch.AddCookie(cookie[0])
	mismatchResponse := httptest.NewRecorder()
	srv.handleRegisterPage(mismatchResponse, postMismatch)
	if mismatchResponse.Code != http.StatusOK || !strings.Contains(mismatchResponse.Body.String(), "Unable to create this account") {
		t.Fatalf("mismatched registration password response = %d body=%s", mismatchResponse.Code, mismatchResponse.Body.String())
	}
	if _, err := srv.userService.Login(postMismatch.Context(), &users.LoginRequest{Username: "new-account", Password: "correct-horse-battery"}); err == nil {
		t.Fatal("registration created an account despite a mismatched confirmation")
	}
	form.Set("confirm_password", "correct-horse-battery")
	post := httptest.NewRequest(http.MethodPost, "/server/auth/register", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(cookie[0])
	response := httptest.NewRecorder()
	srv.handleRegisterPage(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("registration response = %d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if _, err := srv.userService.Login(post.Context(), &users.LoginRequest{Username: "new-account", Password: "correct-horse-battery"}); err != nil {
		t.Fatalf("registered account did not authenticate: %v", err)
	}
	foundSession := false
	for _, resultCookie := range response.Result().Cookies() {
		if resultCookie.Name == users.AuthCookieName && resultCookie.Value != "" {
			foundSession = true
		}
	}
	if !foundSession {
		t.Fatal("successful registration did not establish a user session")
	}
}

func TestRegisterPageHonorsRegistrationModeAndMethod(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	login := httptest.NewRecorder()
	srv.renderLoginPage(login, httptest.NewRequest(http.MethodGet, "/server/auth/login", nil), "")
	if login.Code != http.StatusOK || !strings.Contains(login.Body.String(), `href="/server/auth/register"`) {
		t.Fatalf("open registration link missing from login page: status=%d", login.Code)
	}
	srv.config.Server.RegistrationMode = "private"
	private := httptest.NewRecorder()
	srv.handleRegisterPage(private, httptest.NewRequest(http.MethodGet, "/server/auth/register", nil))
	if private.Code != http.StatusNotFound {
		t.Fatalf("private registration GET status = %d, want 404", private.Code)
	}
	login = httptest.NewRecorder()
	srv.renderLoginPage(login, httptest.NewRequest(http.MethodGet, "/server/auth/login", nil), "")
	if strings.Contains(login.Body.String(), `href="/server/auth/register"`) {
		t.Fatal("private registration link was shown on login page")
	}
	srv.config.Server.RegistrationMode = "open"
	method := httptest.NewRecorder()
	srv.handleRegisterPage(method, httptest.NewRequest(http.MethodPut, "/server/auth/register", nil))
	if method.Code != http.StatusMethodNotAllowed || method.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("unsupported method response = %d Allow=%q", method.Code, method.Header().Get("Allow"))
	}
}

func TestRegisterPageRateLimitReturnsRetryAfter(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	for attempt := 1; attempt <= 5; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/server/auth/register", strings.NewReader("csrf_token=invalid"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.RemoteAddr = "192.0.2.103:8080"
		response := httptest.NewRecorder()
		srv.handleRegisterPage(response, request)
		if response.Code == http.StatusTooManyRequests {
			t.Fatalf("registration page request %d was rate limited early", attempt)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/register", strings.NewReader("csrf_token=invalid"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.RemoteAddr = "192.0.2.103:8080"
	response := httptest.NewRecorder()
	srv.handleRegisterPage(response, request)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" || !strings.Contains(response.Body.String(), "Too many requests") {
		t.Fatalf("registration page rate-limit response = %d Retry-After=%q body=%s", response.Code, response.Header().Get("Retry-After"), response.Body.String())
	}
}
