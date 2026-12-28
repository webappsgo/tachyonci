package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	invites "github.com/webappsgo/tachyonci/src/invite"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestAdminInviteStatusUsesPart17LifecycleValues(t *testing.T) {
	now := time.Now().UTC()
	ptr := func(value time.Time) *time.Time { return &value }
	for _, test := range []struct {
		name   string
		invite invites.Invite
		want   string
	}{
		{name: "revoked", invite: invites.Invite{Revoked: true, ExpiresAt: ptr(now.Add(time.Hour))}, want: "revoked"},
		{name: "expired", invite: invites.Invite{ExpiresAt: ptr(now.Add(-time.Second))}, want: "expired"},
		{name: "used", invite: invites.Invite{MaxUses: 1, UseCount: 1, ExpiresAt: ptr(now.Add(time.Hour))}, want: "used"},
		{name: "active", invite: invites.Invite{MaxUses: 1, ExpiresAt: ptr(now.Add(time.Hour))}, want: "active"},
		{name: "unbounded admin", invite: invites.Invite{Kind: invites.Server, Status: "active", MaxUses: 1}, want: "active"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := adminInviteStatus(test.invite, now); got != test.want {
				t.Fatalf("adminInviteStatus() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestUserInviteExpirationUsesConfiguredFixedChoices(t *testing.T) {
	for _, test := range []struct {
		name       string
		selected   string
		configured string
		want       time.Duration
		wantError  bool
	}{
		{name: "selected", selected: "6h", configured: "7d", want: 6 * time.Hour},
		{name: "configured default", configured: "24h", want: 24 * time.Hour},
		{name: "invalid", selected: "8h", configured: "7d", wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := userInviteExpirationDuration(test.selected, test.configured)
			if (err != nil) != test.wantError {
				t.Fatalf("userInviteExpirationDuration() error = %v, wantError %v", err, test.wantError)
			}
			if err == nil && got != test.want {
				t.Fatalf("userInviteExpirationDuration() = %s, want %s", got, test.want)
			}
		})
	}
}

func TestAdminUserInviteRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]struct{}{
		"GET /api/v1/server/administration/users/invites":         {},
		"POST /api/v1/server/administration/users/invites":        {},
		"GET /api/v1/server/administration/users/invites/{id}":    {},
		"DELETE /api/v1/server/administration/users/invites/{id}": {},
	}
	for _, route := range srv.routeRegistry.MountedRoutes() {
		key := route.Method + " " + route.Path
		if _, ok := want[key]; !ok {
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "operator" || route.Listed || route.MountedWhen != "users.enabled" || route.OperationID == "" {
			t.Errorf("route %q metadata = (kind=%q, auth=%q, listed=%t, mountedWhen=%q, operationID=%q)", key, route.Kind, route.Auth, route.Listed, route.MountedWhen, route.OperationID)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("administrator invite routes missing from RouteRegistry: %v", want)
	}
	patterns := registeredPatterns(srv.router)
	for key := range map[string]struct{}{
		"GET /api/v1/server/administration/users/invites":         {},
		"POST /api/v1/server/administration/users/invites":        {},
		"GET /api/v1/server/administration/users/invites/{id}":    {},
		"DELETE /api/v1/server/administration/users/invites/{id}": {},
	} {
		found := false
		for _, pattern := range patterns {
			if pattern == key {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("route registry did not mount %q on the production router", key)
		}
	}
}

func TestAdminInviteAPIIsCreatorScopedAndDoesNotExposeInviteSecrets(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	setupToken := srv.TakeSetupTokenForConsole()
	owner, err := srv.adminService.CreatePrimary(ctx, setupToken, admin.CreateRequest{Username: "invite-owner", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := srv.adminService.CreateInvitedAccount(ctx, "invite-other", "", "correct-horse-battery", "admin")
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, err := srv.adminService.CreateLoginAPIToken(ctx, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	ownedInvite, err := srv.inviteService.Create(ctx, invites.CreateRequest{Kind: invites.Server, Role: "admin", MaxUses: 2, CreatedBy: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	otherInvite, err := srv.inviteService.Create(ctx, invites.CreateRequest{Kind: invites.Server, Role: "admin", Email: "private@example.test", MaxUses: 7, CreatedBy: other.ID})
	if err != nil {
		t.Fatal(err)
	}
	call := func(token, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		return response
	}
	base := "/api/v1/server/administration/admins/invites"
	adminCount := call(ownerToken.Token, http.MethodGet, "/api/v1/server/administration/admins/count", "")
	if adminCount.Code != http.StatusOK || !strings.Contains(adminCount.Body.String(), `"count":2`) {
		t.Fatalf("admin count = %d: %s", adminCount.Code, adminCount.Body.String())
	}
	listed := call(ownerToken.Token, http.MethodGet, base, "")
	if listed.Code != http.StatusOK {
		t.Fatalf("list admin invites = %d: %s", listed.Code, listed.Body.String())
	}
	var listEnvelope struct {
		Data []adminInviteResponse `json:"data"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &listEnvelope); err != nil {
		t.Fatal(err)
	}
	if len(listEnvelope.Data) != 1 || listEnvelope.Data[0].ID != ownedInvite.Invite.ID || listEnvelope.Data[0].Status != "active" {
		t.Fatalf("admin invite list = %+v, want only the caller's active invite", listEnvelope.Data)
	}
	for _, forbidden := range []string{"private@example.test", ownedInvite.Code, otherInvite.Code, "created_by", "code_hash"} {
		if strings.Contains(listed.Body.String(), forbidden) {
			t.Errorf("admin invite list exposed %q", forbidden)
		}
	}
	if response := call(ownerToken.Token, http.MethodDelete, fmt.Sprintf("%s/%d", base, otherInvite.Invite.ID), ""); response.Code != http.StatusNotFound {
		t.Fatalf("cross-owner revoke = %d, want 404: %s", response.Code, response.Body.String())
	}
	revoked := call(ownerToken.Token, http.MethodDelete, fmt.Sprintf("%s/%d", base, ownedInvite.Invite.ID), "")
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), `"status":"revoked"`) {
		t.Fatalf("owned revoke = %d: %s", revoked.Code, revoked.Body.String())
	}
	if response := call(ownerToken.Token, http.MethodPost, "/api/v1/server/administration/admins/invite", `{}`); response.Code != http.StatusCreated {
		t.Fatalf("default admin invite creation = %d: %s", response.Code, response.Body.String())
	} else {
		var envelope struct {
			Data struct {
				ID        int64      `json:"id"`
				URL       string     `json:"url"`
				MaxUses   int        `json:"max_uses"`
				ExpiresAt *time.Time `json:"expires_at"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		if envelope.Data.ID == 0 || !strings.Contains(envelope.Data.URL, "/server/auth/invite/server/") || envelope.Data.MaxUses != 1 || envelope.Data.ExpiresAt != nil || !strings.Contains(response.Body.String(), `"expires_at":null`) {
			t.Errorf("default admin invite response = %+v", envelope.Data)
		}
		if strings.Contains(response.Body.String(), `"code"`) || strings.Contains(response.Body.String(), `"created_by"`) {
			t.Errorf("admin invite creation returned fields outside the one-time URL: %s", response.Body.String())
		}
	}
	if response := call(ownerToken.Token, http.MethodPost, "/api/v1/server/administration/admins/invite", `{"role":"admin"}`); response.Code != http.StatusBadRequest {
		t.Fatalf("administrator invite with unsupported recipient fields = %d, want 400", response.Code)
	}
	userBase := "/api/v1/server/administration/users/invites"
	customRole, err := users.NewRepository(srv.db).CreateRole(context.Background(), users.RoleRequest{Name: "read-only-operator", Permissions: []string{"read"}})
	if err != nil {
		t.Fatalf("create custom invitation role: %v", err)
	}
	customInvite := call(ownerToken.Token, http.MethodPost, userBase, `{"username":"custom-role-invitee","role":"read-only-operator"}`)
	if customInvite.Code != http.StatusCreated || !strings.Contains(customInvite.Body.String(), `"role":"read-only-operator"`) {
		t.Fatalf("custom role invite creation = %d: %s (catalogue role %d)", customInvite.Code, customInvite.Body.String(), customRole.ID)
	}
	userCreated := call(ownerToken.Token, http.MethodPost, userBase, `{"username":"invitee","role":"moderator"}`)
	if userCreated.Code != http.StatusCreated {
		t.Fatalf("user invite creation = %d: %s", userCreated.Code, userCreated.Body.String())
	}
	var userEnvelope struct {
		Data struct {
			ID       int64  `json:"id"`
			Code     string `json:"code"`
			Username string `json:"username"`
			Role     string `json:"role"`
			MaxUses  int    `json:"max_uses"`
		} `json:"data"`
	}
	if err := json.Unmarshal(userCreated.Body.Bytes(), &userEnvelope); err != nil {
		t.Fatal(err)
	}
	if userEnvelope.Data.ID == 0 || userEnvelope.Data.Code == "" || userEnvelope.Data.Username != "invitee" || userEnvelope.Data.Role != "moderator" || userEnvelope.Data.MaxUses != 1 {
		t.Errorf("user invite response = %+v", userEnvelope.Data)
	}
	if response := call(ownerToken.Token, http.MethodPost, userBase, `{"username":"invalid-role-user","role":"owner"}`); response.Code != http.StatusUnprocessableEntity {
		t.Errorf("user invite with unsupported role = %d, want 422: %s", response.Code, response.Body.String())
	}
	if response := call(ownerToken.Token, http.MethodGet, userBase+"?kind=server", ""); response.Code != http.StatusBadRequest {
		t.Errorf("user invite list with server kind = %d, want 400", response.Code)
	}
	if response := call(ownerToken.Token, http.MethodGet, fmt.Sprintf("%s/%d", userBase, otherInvite.Invite.ID), ""); response.Code != http.StatusNotFound {
		t.Errorf("user invite detail for server invite = %d, want 404", response.Code)
	}
	if response := call(ownerToken.Token, http.MethodDelete, fmt.Sprintf("%s/%d", userBase, otherInvite.Invite.ID), ""); response.Code != http.StatusNotFound {
		t.Errorf("user invite route revoked server invite = %d, want 404", response.Code)
	}
}

func TestAdminInvitePageListsAndRevokesOnlyCallerInvites(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	setupToken := srv.TakeSetupTokenForConsole()
	owner, err := srv.adminService.CreatePrimary(ctx, setupToken, admin.CreateRequest{Username: "page-invite-owner", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := srv.adminService.CreateInvitedAccount(ctx, "page-invite-other", "", "correct-horse-battery", "admin")
	if err != nil {
		t.Fatal(err)
	}
	owned, err := srv.inviteService.Create(ctx, invites.CreateRequest{Kind: invites.Server, Role: "admin", MaxUses: 2, CreatedBy: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := srv.inviteService.Create(ctx, invites.CreateRequest{Kind: invites.Server, Role: "admin", Email: "private@example.test", MaxUses: 7, CreatedBy: other.ID})
	if err != nil {
		t.Fatal(err)
	}
	session, err := srv.adminSessions.Generate(owner)
	if err != nil {
		t.Fatal(err)
	}
	pagePath := "/server/administration/admins"
	get := httptest.NewRequest(http.MethodGet, pagePath, nil)
	get.Header.Set("Accept", "text/html")
	get.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	page := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(page, get)
	if page.Code != http.StatusOK {
		t.Fatalf("GET admin invitations = %d: %s", page.Code, page.Body.String())
	}
	for _, expected := range []string{fmt.Sprintf("/admins/invites/%d/revoke", owned.Invite.ID), "0 / 2", "active"} {
		if !strings.Contains(page.Body.String(), expected) {
			t.Errorf("admin invitation page is missing %q", expected)
		}
	}
	for _, forbidden := range []string{fmt.Sprintf("/admins/invites/%d/revoke", foreign.Invite.ID), "0 / 7", "private@example.test", "name=\"email\""} {
		if strings.Contains(page.Body.String(), forbidden) {
			t.Errorf("admin invitation page exposed %q", forbidden)
		}
	}
	var csrfToken string
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			csrfToken = cookie.Value
		}
	}
	if csrfToken == "" {
		t.Fatal("admin invitation page did not issue a CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrfToken}}
	post := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/server/administration/admins/invites/%d/revoke", owned.Invite.ID), strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	revoked := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(revoked, post)
	if revoked.Code != http.StatusSeeOther || revoked.Header().Get("Location") != pagePath {
		t.Fatalf("POST invite revoke = %d Location=%q, want 303 to %q", revoked.Code, revoked.Header().Get("Location"), pagePath)
	}
	stored, err := srv.inviteService.Get(ctx, owned.Invite.ID)
	if err != nil || !stored.Revoked {
		t.Fatalf("owned invite after page revoke = %+v, %v", stored, err)
	}
	stored, err = srv.inviteService.Get(ctx, foreign.Invite.ID)
	if err != nil || stored.Revoked {
		t.Fatalf("foreign invite changed after page revoke = %+v, %v", stored, err)
	}
	serverCreate := url.Values{"csrf_token": {csrfToken}, "max_uses": {"0"}}
	serverPost := httptest.NewRequest(http.MethodPost, "/server/administration/admins/invite", strings.NewReader(serverCreate.Encode()))
	serverPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	serverPost.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	serverPost.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	serverCreated := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(serverCreated, serverPost)
	if serverCreated.Code != http.StatusSeeOther || serverCreated.Header().Get("Location") != pagePath {
		t.Fatalf("POST administrator invite = %d Location=%q", serverCreated.Code, serverCreated.Header().Get("Location"))
	}
	var serverDelivery *http.Cookie
	for _, cookie := range serverCreated.Result().Cookies() {
		if cookie.Name == inviteTokenDeliveryCookie {
			serverDelivery = cookie
		}
	}
	if serverDelivery == nil || strings.Contains(serverDelivery.Value, "/server/auth/invite/") {
		t.Fatal("administrator invite delivery cookie is missing or contains the invite URL")
	}
	serverRevealRequest := httptest.NewRequest(http.MethodGet, pagePath, nil)
	serverRevealRequest.Header.Set("Accept", "text/html")
	serverRevealRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	serverRevealRequest.AddCookie(serverDelivery)
	serverReveal := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(serverReveal, serverRevealRequest)
	serverCode := codeFromInvitePage(t, serverReveal.Body.String(), "/server/auth/invite/server/")
	serverReplay := httptest.NewRequest(http.MethodGet, pagePath, nil)
	serverReplay.Header.Set("Accept", "text/html")
	serverReplay.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	serverReplay.AddCookie(serverDelivery)
	serverReplayResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(serverReplayResponse, serverReplay)
	if strings.Contains(serverReplayResponse.Body.String(), serverCode) {
		t.Fatal("administrator invite URL was shown more than once")
	}

	userPagePath := "/server/administration/users/invites"
	srv.config.Server.InviteExpiration = 24 * time.Hour
	if _, err := users.NewRepository(srv.db).CreateRole(ctx, users.RoleRequest{Name: "read-only-operator", Permissions: []string{"read"}}); err != nil {
		t.Fatalf("create custom role for invitation page: %v", err)
	}
	userCreate := url.Values{"csrf_token": {csrfToken}, "username": {"page-invitee"}, "role": {"moderator"}}
	userPost := httptest.NewRequest(http.MethodPost, userPagePath, strings.NewReader(userCreate.Encode()))
	userPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	userPost.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	userPost.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	userCreated := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(userCreated, userPost)
	if userCreated.Code != http.StatusSeeOther || userCreated.Header().Get("Location") != userPagePath+"?role=moderator" {
		t.Fatalf("POST user invite = %d Location=%q", userCreated.Code, userCreated.Header().Get("Location"))
	}
	var userDelivery *http.Cookie
	for _, cookie := range userCreated.Result().Cookies() {
		if cookie.Name == inviteTokenDeliveryCookie {
			userDelivery = cookie
		}
	}
	if userDelivery == nil {
		t.Fatal("user invite creation did not issue a one-use delivery cookie")
	}
	userRevealRequest := httptest.NewRequest(http.MethodGet, userCreated.Header().Get("Location"), nil)
	userRevealRequest.Header.Set("Accept", "text/html")
	userRevealRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	userRevealRequest.AddCookie(userDelivery)
	userReveal := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(userReveal, userRevealRequest)
	if !strings.Contains(userReveal.Body.String(), `<option value="24h" selected>24h</option>`) {
		t.Fatal("user invite expiration selector did not use the configured lifetime")
	}
	if !strings.Contains(userReveal.Body.String(), `<option value="read-only-operator"`) {
		t.Fatal("user invite role selector omitted a custom role")
	}
	userCode := codeFromInvitePage(t, userReveal.Body.String(), "/server/auth/invite/user/")
	userInvites, err := srv.inviteService.List(ctx, invites.User)
	if err != nil {
		t.Fatal(err)
	}
	var userInviteID int64
	var userInviteExpiry time.Duration
	var userInviteRole string
	for _, value := range userInvites {
		if value.Username == "page-invitee" {
			userInviteID = value.ID
			if value.ExpiresAt != nil {
				userInviteExpiry = value.ExpiresAt.Sub(value.CreatedAt)
			}
			userInviteRole = value.Role
		}
	}
	if userInviteID == 0 {
		t.Fatal("user invite was not stored")
	}
	if userInviteExpiry != 24*time.Hour {
		t.Fatalf("user invite lifetime = %s, want 24h", userInviteExpiry)
	}
	if userInviteRole != "moderator" || !strings.Contains(userReveal.Body.String(), `<option value="moderator" selected>Moderator</option>`) {
		t.Fatalf("user invite role = %q; page did not preserve the selected role", userInviteRole)
	}
	userRevoke := httptest.NewRequest(http.MethodPost, fmt.Sprintf("%s/%d/revoke", userPagePath, userInviteID), strings.NewReader(form.Encode()))
	userRevoke.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	userRevoke.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	userRevoke.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	userRevoked := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(userRevoked, userRevoke)
	if userRevoked.Code != http.StatusSeeOther || userRevoked.Header().Get("Location") != userPagePath {
		t.Fatalf("POST user invite revoke = %d Location=%q", userRevoked.Code, userRevoked.Header().Get("Location"))
	}
	stored, err = srv.inviteService.Get(ctx, userInviteID)
	if err != nil || !stored.Revoked {
		t.Fatalf("user invite after revoke = %+v, %v", stored, err)
	}
	userReplay := httptest.NewRequest(http.MethodGet, userPagePath, nil)
	userReplay.Header.Set("Accept", "text/html")
	userReplay.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	userReplay.AddCookie(userDelivery)
	userReplayResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(userReplayResponse, userReplay)
	if strings.Contains(userReplayResponse.Body.String(), userCode) {
		t.Fatal("user invite URL was shown more than once")
	}
}

func codeFromInvitePage(t *testing.T, body, prefix string) string {
	t.Helper()
	parts := strings.SplitN(body, prefix, 2)
	if len(parts) != 2 {
		t.Fatalf("invite page does not show link prefix %q", prefix)
	}
	code := strings.SplitN(parts[1], "<", 2)[0]
	if code == "" {
		t.Fatalf("invite page shows empty code for prefix %q", prefix)
	}
	return code
}
