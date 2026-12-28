package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserConsentPostFormWorksWithoutJavaScript(t *testing.T) {
	server := newRouterIntegrationServer(t)
	user, err := server.userService.Register(context.Background(), &users.CreateUserRequest{Username: "consent-reader", Email: "consent-reader@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/users/consents", nil)
	token := server.GetCSRFToken(request)
	form := url.Values{"csrf_token": {token}, "consent_preferences": {"on"}}
	request = httptest.NewRequest(http.MethodPost, "/users/consents", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, user))
	recorder := httptest.NewRecorder()
	server.handleUserConsents(recorder, request)
	if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Location") != "/users/consents" {
		t.Fatalf("POST response = %d, location %q; want 303 to consent page", recorder.Code, recorder.Header().Get("Location"))
	}
	var saved *http.Cookie
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == "cookie_consent" {
			saved = cookie
			break
		}
	}
	if saved == nil {
		t.Fatal("consent POST did not save consent cookie")
	}
	stateRequest := httptest.NewRequest(http.MethodGet, "/users/consents", nil)
	stateRequest.AddCookie(saved)
	state := readConsentState(stateRequest)
	if !state.Essential || !state.Preferences || state.Analytics || state.Timestamp == 0 || time.Unix(state.Timestamp, 0).After(time.Now()) {
		t.Fatalf("saved consent state = %+v", state)
	}
}
