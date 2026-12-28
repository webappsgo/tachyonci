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

func TestPublicUserProfileHonorsVisibilityAndEmailPreference(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "profile-owner", Email: "profile-owner@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.userService.UpdatePublicProfile(context.Background(), user.ID, users.PublicProfile{
		DisplayName: "Profile Owner", Bio: "Builds reliable systems", Location: "Earth", Website: "https://profile.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	webRequest := httptest.NewRequest(http.MethodGet, "/users", nil).WithContext(context.WithValue(context.Background(), users.UserContextKey, user))
	webPage := httptest.NewRecorder()
	srv.handleUserProfile(webPage, webRequest)
	if webPage.Code != http.StatusOK || !strings.Contains(webPage.Body.String(), `name="display_name"`) || !strings.Contains(webPage.Body.String(), `href="/users/avatar"`) {
		t.Fatalf("user profile page = %d %s", webPage.Code, webPage.Body.String())
	}
	token, err := srv.csrfManager.GenerateToken(sessionID(webRequest))
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {token}, "action": {"public_profile"}, "display_name": {"Updated Name"},
		"bio": {"Updated biography"}, "location": {"Mars"}, "website": {"https://updated.example.test"},
	}
	updateRequest := httptest.NewRequest(http.MethodPost, "/users", strings.NewReader(form.Encode()))
	updateRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	updateRequest = updateRequest.WithContext(context.WithValue(updateRequest.Context(), users.UserContextKey, user))
	updated := httptest.NewRecorder()
	srv.handleUserProfile(updated, updateRequest)
	if updated.Code != http.StatusSeeOther || updated.Header().Get("Location") != "/users?saved=1" {
		t.Fatalf("save public profile = %d Location %q body %s", updated.Code, updated.Header().Get("Location"), updated.Body.String())
	}
	storedProfile, err := srv.userService.GetPublicProfile(context.Background(), user.ID)
	if err != nil || storedProfile.DisplayName != "Updated Name" || storedProfile.Location != "Mars" {
		t.Fatalf("stored web profile = (%+v, %v)", storedProfile, err)
	}
	publicPageRequest := httptest.NewRequest(http.MethodGet, "/users/profile-owner", nil)
	publicPageRequest.SetPathValue("username", "profile-owner")
	publicPage := httptest.NewRecorder()
	srv.handlePublicUserProfile(publicPage, publicPageRequest)
	if publicPage.Code != http.StatusOK || !strings.Contains(publicPage.Body.String(), "Updated Name") || !strings.Contains(publicPage.Body.String(), "Updated biography") {
		t.Fatalf("public profile page = %d %s", publicPage.Code, publicPage.Body.String())
	}
	frenchPageRequest := httptest.NewRequest(http.MethodGet, "/users/profile-owner?lang=fr", nil)
	frenchPageRequest.SetPathValue("username", "profile-owner")
	frenchPage := httptest.NewRecorder()
	srv.handlePublicUserProfile(frenchPage, frenchPageRequest)
	if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), "Lieu:") || !strings.Contains(frenchPage.Body.String(), "Membre depuis") {
		t.Fatalf("French public profile page = %d %s", frenchPage.Code, frenchPage.Body.String())
	}
	request := func(ctx context.Context) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/users/profile-owner", nil).WithContext(ctx)
		req.SetPathValue("username", "profile-owner")
		recorder := httptest.NewRecorder()
		srv.handlePublicUserProfile(recorder, req)
		return recorder
	}
	public := request(context.Background())
	if public.Code != http.StatusOK || !strings.Contains(public.Body.String(), "profile-owner") || !strings.Contains(public.Body.String(), "Updated Name") || !strings.Contains(public.Body.String(), "Updated biography") || strings.Contains(public.Body.String(), user.Email) {
		t.Fatalf("public profile response = %d %s", public.Code, public.Body.String())
	}
	missingPageRequest := httptest.NewRequest(http.MethodGet, "/users/missing-profile", nil)
	missingPageRequest.SetPathValue("username", "missing-profile")
	missingPageResponse := httptest.NewRecorder()
	srv.handlePublicUserProfile(missingPageResponse, missingPageRequest)
	if missingPageResponse.Code != http.StatusNotFound || !strings.Contains(missingPageResponse.Body.String(), `<header class="site-header">`) || !strings.Contains(missingPageResponse.Body.String(), `<footer class="site-footer">`) {
		t.Fatalf("missing public profile page = %d %s, want themed 404 page", missingPageResponse.Code, missingPageResponse.Body.String())
	}
	missingProfileRequest := httptest.NewRequest(http.MethodGet, "/api/v1/users/missing-profile", nil)
	missingProfileRequest.Header.Set("Accept-Language", "fr")
	missingProfileRequest.SetPathValue("username", "missing-profile")
	missingProfileResponse := httptest.NewRecorder()
	srv.handlePublicUserProfile(missingProfileResponse, missingProfileRequest)
	if missingProfileResponse.Code != http.StatusNotFound || !strings.Contains(missingProfileResponse.Body.String(), "L’utilisateur est introuvable.") {
		t.Fatalf("localized missing profile response = %d %s", missingProfileResponse.Code, missingProfileResponse.Body.String())
	}
	graphQL := func(ctx context.Context, host string) *httptest.ResponseRecorder {
		body := `{"query":"{ user(username: \"profile-owner\") { username displayName bio location website email avatar { type url variants { size url } } createdAt } }"}`
		req := httptest.NewRequest(http.MethodPost, host+"/api/v1/server/graphql", strings.NewReader(body)).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(recorder, req)
		return recorder
	}
	graphPublic := graphQL(context.Background(), "http://tachyonci.test")
	if graphPublic.Code != http.StatusOK || !strings.Contains(graphPublic.Body.String(), `"displayName":"Updated Name"`) || !strings.Contains(graphPublic.Body.String(), `"email":null`) || !strings.Contains(graphPublic.Body.String(), `"website":"https://updated.example.test"`) {
		t.Fatalf("GraphQL public profile = %d %s", graphPublic.Code, graphPublic.Body.String())
	}
	mcpRequest := httptest.NewRequest(http.MethodPost, "http://tachyonci.test/api/v1/server/graphql", strings.NewReader(`{"query":"{ mcpHelp { enabled url aliases auth { scheme required cookies } tools { name description path method } project } }"}`))
	mcpRequest.Header.Set("Content-Type", "application/json")
	mcpResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(mcpResponse, mcpRequest)
	if mcpResponse.Code != http.StatusOK || !strings.Contains(mcpResponse.Body.String(), `"url":"http://tachyonci.test/api/v1/server/mcp"`) || !strings.Contains(mcpResponse.Body.String(), `"scheme":"Bearer"`) || !strings.Contains(mcpResponse.Body.String(), `"tools":[`) || !strings.Contains(mcpResponse.Body.String(), `"project":"`) {
		t.Fatalf("GraphQL MCP help response = %d %s", mcpResponse.Code, mcpResponse.Body.String())
	}
	showEmail := true
	if _, err := srv.userService.UpdateSettings(context.Background(), user.ID, users.UserSettingsPatch{ShowEmail: &showEmail}); err != nil {
		t.Fatal(err)
	}
	graphWithEmail := graphQL(context.Background(), "http://tachyonci.test")
	if graphWithEmail.Code != http.StatusOK || !strings.Contains(graphWithEmail.Body.String(), user.Email) {
		t.Fatalf("GraphQL profile with public email enabled = %d %s", graphWithEmail.Code, graphWithEmail.Body.String())
	}
	overlayContext := context.WithValue(context.Background(), overlayRequestContextKey{}, overlayRequestInfo{kind: overlayRequestTor, hostname: "tachyonci-test.onion"})
	graphOverlay := graphQL(overlayContext, "http://tachyonci-test.onion")
	if graphOverlay.Code != http.StatusOK || strings.Contains(graphOverlay.Body.String(), user.Email) || strings.Contains(graphOverlay.Body.String(), "updated.example.test") || strings.Contains(graphOverlay.Body.String(), "gravatar.com") || !strings.Contains(graphOverlay.Body.String(), "/static/icons/icon-72.png") {
		t.Fatalf("GraphQL Tor profile leaked clearnet data: %d %s", graphOverlay.Code, graphOverlay.Body.String())
	}
	torRequest := httptest.NewRequest(http.MethodGet, "http://tachyonci-test.onion/users/profile-owner", nil)
	torRequest.SetPathValue("username", "profile-owner")
	torRequest = torRequest.WithContext(context.WithValue(torRequest.Context(), overlayRequestContextKey{}, overlayRequestInfo{kind: overlayRequestTor, hostname: "tachyonci-test.onion"}))
	torPage := httptest.NewRecorder()
	srv.handlePublicUserProfile(torPage, torRequest)
	if torPage.Code != http.StatusOK || strings.Contains(torPage.Body.String(), user.Email) || strings.Contains(torPage.Body.String(), "gravatar.com") || strings.Contains(torPage.Body.String(), `href="https://updated.example.test`) {
		t.Fatalf("Tor profile page leaked a clearnet value: %d %s", torPage.Code, torPage.Body.String())
	}
	torHeaderContext := context.WithValue(context.Background(), overlayRequestContextKey{}, overlayRequestInfo{kind: overlayRequestTor, hostname: "tachyonci-test.onion"})
	torHeaderContext = context.WithValue(torHeaderContext, users.UserContextKey, user)
	torHeaderRequest := httptest.NewRequest(http.MethodGet, "http://tachyonci-test.onion/users", nil).WithContext(torHeaderContext)
	torHeaderPage := httptest.NewRecorder()
	srv.handleUserProfile(torHeaderPage, torHeaderRequest)
	if torHeaderPage.Code != http.StatusOK || strings.Contains(torHeaderPage.Body.String(), "gravatar.com") || !strings.Contains(torHeaderPage.Body.String(), `src="/static/icons/icon-72.png"`) {
		t.Fatalf("Tor account header exposed an external avatar: %d %s", torHeaderPage.Code, torHeaderPage.Body.String())
	}
	visibility := "private"
	if _, err := srv.userService.UpdateSettings(context.Background(), user.ID, users.UserSettingsPatch{Visibility: &visibility}); err != nil {
		t.Fatal(err)
	}
	if hidden := request(context.Background()); hidden.Code != http.StatusNotFound {
		t.Fatalf("private profile for anonymous viewer = %d, want 404", hidden.Code)
	}
	if hidden := graphQL(context.Background(), "http://tachyonci.test"); hidden.Code != http.StatusOK || !strings.Contains(hidden.Body.String(), `"user":null`) {
		t.Fatalf("private GraphQL profile for anonymous viewer = %d %s", hidden.Code, hidden.Body.String())
	}
	ownerContext := context.WithValue(context.Background(), users.UserContextKey, user)
	if owner := request(ownerContext); owner.Code != http.StatusOK {
		t.Fatalf("private profile for owner = %d %s", owner.Code, owner.Body.String())
	}
	if owner := graphQL(ownerContext, "http://tachyonci.test"); owner.Code != http.StatusOK || !strings.Contains(owner.Body.String(), `"username":"profile-owner"`) {
		t.Fatalf("private GraphQL profile for owner = %d %s", owner.Code, owner.Body.String())
	}
}
