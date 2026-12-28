package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserAccountSettingsAPIHasOnlyItsFiveFlatFields(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "account-settings-resource", Email: "account-settings-resource@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), users.UserContextKey, user)
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/users/settings", strings.NewReader(body)).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		srv.handleUserSettings(response, req)
		return response
	}
	get := request(http.MethodGet, "")
	for _, field := range []string{`"display_name"`, `"bio"`, `"location"`, `"website"`, `"timezone"`} {
		if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), field) {
			t.Fatalf("account settings GET missing %s: %d %s", field, get.Code, get.Body.String())
		}
	}
	for _, field := range []string{`"visibility"`, `"show_email"`, `"theme"`, `"date_format"`} {
		if strings.Contains(get.Body.String(), field) {
			t.Fatalf("account settings GET contains unrelated %s: %s", field, get.Body.String())
		}
	}
	updated := request(http.MethodPatch, `{"display_name":"Runner","timezone":"America/New_York"}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"display_name":"Runner"`) || !strings.Contains(updated.Body.String(), `"timezone":"America/New_York"`) {
		t.Fatalf("account settings PATCH = %d %s", updated.Code, updated.Body.String())
	}
	if response := request(http.MethodPatch, `{"theme":"dark"}`); response.Code != http.StatusBadRequest {
		t.Fatalf("unknown account field = %d, want 400", response.Code)
	}
	if response := request(http.MethodPatch, `{"website":"http://example.test"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid account value = %d, want 422", response.Code)
	}
}

func TestUserSettingsCategoryAPIsAreFlatStrictAndPersistent(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "settings-categories", Email: "settings-categories@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), users.UserContextKey, user)
	request := func(handler http.HandlerFunc, path, method, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler(response, req)
		return response
	}

	privacyGet := request(srv.handleUserPrivacySettings, "/api/v1/users/settings/privacy", http.MethodGet, "")
	if privacyGet.Code != http.StatusOK || !strings.Contains(privacyGet.Body.String(), `"visibility":"public"`) || strings.Contains(privacyGet.Body.String(), `"theme"`) {
		t.Fatalf("privacy GET = %d %s", privacyGet.Code, privacyGet.Body.String())
	}
	if response := request(srv.handleUserPrivacySettings, "/api/v1/users/settings/privacy", http.MethodPatch, `{"visibility":"private","show_email":true}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"visibility":"private"`) {
		t.Fatalf("privacy PATCH = %d %s", response.Code, response.Body.String())
	}
	if response := request(srv.handleUserPrivacySettings, "/api/v1/users/settings/privacy", http.MethodPatch, `{"searchable":false}`); response.Code != http.StatusBadRequest {
		t.Fatalf("unknown privacy field = %d, want 400", response.Code)
	}
	if response := request(srv.handleUserPrivacySettings, "/api/v1/users/settings/privacy", http.MethodPatch, `{"visibility":"friends"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid privacy value = %d, want 422", response.Code)
	}

	appearanceGet := request(srv.handleUserAppearanceSettings, "/api/v1/users/settings/appearance", http.MethodGet, "")
	if appearanceGet.Code != http.StatusOK || !strings.Contains(appearanceGet.Body.String(), `"date_format":"auto"`) || !strings.Contains(appearanceGet.Body.String(), `"time_format":"auto"`) {
		t.Fatalf("appearance GET = %d %s", appearanceGet.Code, appearanceGet.Body.String())
	}
	if response := request(srv.handleUserAppearanceSettings, "/api/v1/users/settings/appearance", http.MethodPatch, `{"theme":"light","reduce_motion":true}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"theme":"light"`) {
		t.Fatalf("appearance PATCH = %d %s", response.Code, response.Body.String())
	}
	if response := request(srv.handleUserAppearanceSettings, "/api/v1/users/settings/appearance", http.MethodPatch, `{"theme":"neon"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid appearance value = %d, want 422", response.Code)
	}
}

func TestUserSettingsCategoryFormsRenderAndSaveWithoutJavaScript(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "settings-form-categories", Email: "settings-form-categories@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), users.UserContextKey, user)
	session := "settings-category-session"
	csrf, err := srv.csrfManager.GenerateToken("user:" + session)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, heading, frenchHeading string
		handler                      http.HandlerFunc
		form                         url.Values
	}{
		{path: "/users/settings/privacy", heading: "Privacy settings", frenchHeading: "Paramètres de confidentialité", handler: srv.handleUserPrivacySettings,
			form: url.Values{"csrf_token": {csrf}, "visibility": {"private"}, "show_email": {"on"}}},
		{path: "/users/settings/appearance", heading: "Appearance settings", frenchHeading: "Paramètres d’apparence", handler: srv.handleUserAppearanceSettings,
			form: url.Values{"csrf_token": {csrf}, "theme": {"light"}, "font_size": {"large"}, "date_format": {"auto"}, "time_format": {"auto"}}},
	} {
		get := httptest.NewRequest(http.MethodGet, tc.path, nil).WithContext(ctx)
		page := httptest.NewRecorder()
		tc.handler(page, get)
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), tc.heading) {
			t.Fatalf("GET %s = %d %s", tc.path, page.Code, page.Body.String())
		}
		frenchRequest := httptest.NewRequest(http.MethodGet, tc.path+"?lang=fr", nil).WithContext(ctx)
		frenchPage := httptest.NewRecorder()
		tc.handler(frenchPage, frenchRequest)
		if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), tc.frenchHeading) {
			t.Fatalf("French GET %s = %d %s", tc.path, frenchPage.Code, frenchPage.Body.String())
		}
		tc.form.Set("csrf_token", csrf)
		post := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.form.Encode())).WithContext(ctx)
		post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		post.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: session})
		post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		response := httptest.NewRecorder()
		tc.handler(response, post)
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != tc.path+"?saved=1" {
			t.Fatalf("POST %s = %d, location %q, body %s", tc.path, response.Code, response.Header().Get("Location"), response.Body.String())
		}
	}
}
