package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

var adminAPITokenPattern = regexp.MustCompile(`adm_[A-Za-z0-9_-]{32}`)

func TestAdminTokenRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]struct {
		kind   RouteClass
		listed bool
	}{
		"GET /server/administration/security/tokens":                           {kind: RouteClassPage},
		"POST /server/administration/security/tokens/{token_id}/revoke":        {kind: RouteClassPage},
		"POST /server/administration/security/tokens/{token_id}/rotate":        {kind: RouteClassPage},
		"GET /api/v1/server/administration/security/tokens":                    {kind: RouteClassAPI, listed: true},
		"DELETE /api/v1/server/administration/security/tokens/{token_id}":      {kind: RouteClassAPI, listed: true},
		"POST /api/v1/server/administration/security/tokens/{token_id}/rotate": {kind: RouteClassAPI, listed: true},
	}
	for _, route := range srv.routeRegistry.MountedRoutes() {
		key := route.Method + " " + route.Path
		if expectation, ok := want[key]; ok {
			if route.Kind != string(expectation.kind) || route.Listed != expectation.listed || route.OperationID == "" {
				t.Errorf("route %q metadata = (kind=%q, listed=%t, operationID=%q)", key, route.Kind, route.Listed, route.OperationID)
			}
			delete(want, key)
		}
	}
	if len(want) != 0 {
		t.Errorf("admin token routes missing from RouteRegistry: %v", want)
	}
	patterns := registeredPatterns(srv.router)
	for key := range map[string]struct{}{
		"GET /server/administration/security/tokens":                           {},
		"POST /server/administration/security/tokens/{token_id}/revoke":        {},
		"POST /server/administration/security/tokens/{token_id}/rotate":        {},
		"GET /api/v1/server/administration/security/tokens":                    {},
		"DELETE /api/v1/server/administration/security/tokens/{token_id}":      {},
		"POST /api/v1/server/administration/security/tokens/{token_id}/rotate": {},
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

func TestAdminTokenPageAndAPIManageOnlyCurrentAdminTokens(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	tokenStore := admin.NewSetupTokenStore(serverTempDir(t))
	setupToken, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	service := admin.NewService(db, users.NewService(db), tokenStore)
	account, err := service.CreatePrimary(ctx, setupToken, admin.CreateRequest{Username: "operator", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	otherAdmin, err := service.CreateInvitedAccount(ctx, "another-operator", "other@example.test", "another-password-123", "admin")
	if err != nil {
		t.Fatal(err)
	}
	otherAdminToken, err := service.CreateAPIToken(ctx, otherAdmin.ID, "private-admin", "read", nil)
	if err != nil {
		t.Fatal(err)
	}
	userService := users.NewService(db)
	regular, err := userService.Register(ctx, &users.CreateUserRequest{Username: "regular", Email: "regular@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	userToken, err := userService.CreateAPIToken(ctx, regular.ID, users.CreateAPITokenRequest{Name: "private-user", Scope: "read"})
	if err != nil {
		t.Fatal(err)
	}
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{ApplicationName: "TachyonCI", AdminPath: "administration", APIVersion: "v1"}},
		db:               db,
		adminService:     service,
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	issue := func(handler http.HandlerFunc, method, path string, form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		var req *http.Request
		if form != nil {
			token, err := srv.csrfManager.GenerateToken("")
			if err != nil {
				t.Fatal(err)
			}
			form.Set("csrf_token", token)
			req = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		req = req.WithContext(admin.WithContext(ctx, account))
		response := httptest.NewRecorder()
		handler(response, req)
		return response
	}
	profileTokenPath := "/api/v1/server/administration/operator/profile/token"
	missingProfileToken := issue(srv.handleAdminProfileTokenAPI, http.MethodGet, profileTokenPath, nil)
	if missingProfileToken.Code != http.StatusNotFound {
		t.Fatalf("missing profile token response = %d, %q", missingProfileToken.Code, missingProfileToken.Body.String())
	}
	createProfileRequest := httptest.NewRequest(http.MethodPost, profileTokenPath, strings.NewReader(`{"current_password":"correct-horse-battery"}`))
	createProfileRequest.Header.Set("Content-Type", "application/json")
	createProfileRequest = createProfileRequest.WithContext(admin.WithContext(ctx, account))
	createdProfileToken := httptest.NewRecorder()
	srv.handleAdminProfileTokenAPI(createdProfileToken, createProfileRequest)
	profileToken := adminAPITokenPattern.FindString(createdProfileToken.Body.String())
	if createdProfileToken.Code != http.StatusCreated || profileToken == "" || profileToken == account.SetupAPIToken || !strings.Contains(createdProfileToken.Body.String(), `"name":"profile"`) {
		t.Fatalf("profile token creation response = %d, %q", createdProfileToken.Code, createdProfileToken.Body.String())
	}
	if _, err := service.AuthenticateAPIToken(ctx, account.SetupAPIToken); err != nil {
		t.Fatalf("profile token creation changed the setup-issued token: %v", err)
	}
	maskedProfileToken := issue(srv.handleAdminProfileTokenAPI, http.MethodGet, profileTokenPath, nil)
	if maskedProfileToken.Code != http.StatusOK || strings.Contains(maskedProfileToken.Body.String(), profileToken) || !strings.Contains(maskedProfileToken.Body.String(), "masked_token") {
		t.Fatalf("masked profile token response = %d, %q", maskedProfileToken.Code, maskedProfileToken.Body.String())
	}
	var profileTokenID int64
	if err := db.QueryRow(ctx, "SELECT id FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile'", account.ID).Scan(&profileTokenID); err != nil {
		t.Fatal(err)
	}
	apiPath := "/api/v1/server/administration/security/tokens/" + strconv.FormatInt(profileTokenID, 10)
	listed := issue(srv.handleAdminTokensAPI, http.MethodGet, "/api/v1/server/administration/security/tokens", nil)
	if listed.Code != http.StatusOK || strings.Contains(listed.Body.String(), profileToken) || strings.Contains(listed.Body.String(), "private-admin") || strings.Contains(listed.Body.String(), "private-user") || !strings.Contains(listed.Body.String(), "profile") {
		t.Fatalf("token metadata response = %d, %q", listed.Code, listed.Body.String())
	}
	foreignAPIPath := "/api/v1/server/administration/security/tokens/" + strconv.FormatInt(otherAdminToken.ID, 10)
	foreignRotate := issue(srv.handleAdminTokensAPI, http.MethodPost, foreignAPIPath+"/rotate", nil)
	foreignRevoke := issue(srv.handleAdminTokensAPI, http.MethodDelete, foreignAPIPath, nil)
	missingRotate := issue(srv.handleAdminTokensAPI, http.MethodPost, "/api/v1/server/administration/security/tokens/9223372036854775807/rotate", nil)
	if foreignRotate.Code != http.StatusNotFound || foreignRevoke.Code != http.StatusNotFound || missingRotate.Code != http.StatusNotFound || foreignRotate.Body.String() != missingRotate.Body.String() {
		t.Fatalf("foreign/missing token results differ: rotate=%d %q revoke=%d %q missing=%d %q", foreignRotate.Code, foreignRotate.Body.String(), foreignRevoke.Code, foreignRevoke.Body.String(), missingRotate.Code, missingRotate.Body.String())
	}
	rotated := issue(srv.handleAdminTokensAPI, http.MethodPost, apiPath+"/rotate", nil)
	rotatedProfileToken := adminAPITokenPattern.FindString(rotated.Body.String())
	if rotated.Code != http.StatusOK || rotatedProfileToken == "" || rotatedProfileToken == profileToken {
		t.Fatalf("token rotation response = %d, %q", rotated.Code, rotated.Body.String())
	}
	if _, err := service.AuthenticateAPIToken(ctx, account.SetupAPIToken); err != nil {
		t.Fatalf("profile token rotation changed the setup-issued token: %v", err)
	}
	revoked := issue(srv.handleAdminTokensAPI, http.MethodDelete, apiPath, nil)
	if revoked.Code != http.StatusNoContent {
		t.Fatalf("token revocation status = %d, body=%q", revoked.Code, revoked.Body.String())
	}
	if _, err := service.AuthenticateAPIToken(ctx, otherAdminToken.Token); err != nil {
		t.Fatalf("foreign token changed after another admin's operations: %v", err)
	}
	if _, _, err := userService.ResolveAPIToken(ctx, userToken.Token); err != nil {
		t.Fatalf("user token changed after admin token operations: %v", err)
	}

	webToken, err := service.CreateAPIToken(ctx, account.ID, "automation", "read", nil)
	if err != nil {
		t.Fatal(err)
	}
	webAction := func(action string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{}
		csrf, err := srv.csrfManager.GenerateToken("")
		if err != nil {
			t.Fatal(err)
		}
		form.Set("csrf_token", csrf)
		req := httptest.NewRequest(http.MethodPost, "/server/administration/security/tokens/"+strconv.FormatInt(webToken.ID, 10)+"/"+action, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetPathValue("id", strconv.FormatInt(webToken.ID, 10))
		req = req.WithContext(admin.WithContext(ctx, account))
		response := httptest.NewRecorder()
		srv.handleAdminTokenWebAction(response, req)
		return response
	}
	webRotated := webAction("rotate")
	if webRotated.Code != http.StatusSeeOther || webRotated.Header().Get("Location") != "/server/administration/security/tokens?result=rotated" {
		t.Fatalf("HTML rotate response = %d Location=%q body=%q", webRotated.Code, webRotated.Header().Get("Location"), webRotated.Body.String())
	}
	var deliveryCookie *http.Cookie
	for _, cookie := range webRotated.Result().Cookies() {
		if cookie.Name == adminTokenDeliveryCookie {
			deliveryCookie = cookie
		}
	}
	if deliveryCookie == nil || strings.Contains(deliveryCookie.Value, "adm_") {
		t.Fatalf("one-time token delivery cookie = %+v", deliveryCookie)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/tokens?result=rotated", nil)
	pageRequest.AddCookie(deliveryCookie)
	pageRequest = pageRequest.WithContext(admin.WithContext(ctx, account))
	pageResponse := httptest.NewRecorder()
	srv.handleAdminTokensPage(pageResponse, pageRequest)
	webTokenValue := adminAPITokenPattern.FindString(pageResponse.Body.String())
	if pageResponse.Code != http.StatusOK || webTokenValue == "" || webTokenValue == webToken.Token {
		t.Fatalf("one-time rotated token page = %d %q", pageResponse.Code, pageResponse.Body.String())
	}
	replayRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/tokens", nil)
	replayRequest.AddCookie(deliveryCookie)
	replayRequest = replayRequest.WithContext(admin.WithContext(ctx, account))
	replayResponse := httptest.NewRecorder()
	srv.handleAdminTokensPage(replayResponse, replayRequest)
	if strings.Contains(replayResponse.Body.String(), webTokenValue) {
		t.Fatal("one-time token was revealed a second time")
	}
	webRevoked := webAction("revoke")
	if webRevoked.Code != http.StatusSeeOther || webRevoked.Header().Get("Location") != "/server/administration/security/tokens?result=revoked" {
		t.Fatalf("HTML revoke response = %d Location=%q body=%q", webRevoked.Code, webRevoked.Header().Get("Location"), webRevoked.Body.String())
	}
	profilePath := "/server/administration/operator/profile"
	sessionCookie := &http.Cookie{Name: admin.AdminCookieName, Value: "profile-session"}
	profileCSRF, err := srv.csrfManager.GenerateToken("admin:" + sessionCookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	profileForm := url.Values{"csrf_token": {profileCSRF}, "current_password": {"correct-horse-battery"}}
	profileReq := httptest.NewRequest(http.MethodPost, profilePath+"/token", strings.NewReader(profileForm.Encode()))
	profileReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	profileReq.AddCookie(sessionCookie)
	profileReq.AddCookie(&http.Cookie{Name: csrfCookieName, Value: profileCSRF})
	profileReq = profileReq.WithContext(admin.WithContext(ctx, account))
	profileResponse := httptest.NewRecorder()
	srv.handleAdminProfileTokenForm(profileResponse, profileReq, account.Username)
	if profileResponse.Code != http.StatusSeeOther || profileResponse.Header().Get("Location") != profilePath {
		t.Fatalf("profile token form response = %d Location=%q body=%q", profileResponse.Code, profileResponse.Header().Get("Location"), profileResponse.Body.String())
	}
	var profileDeliveryCookie *http.Cookie
	for _, cookie := range profileResponse.Result().Cookies() {
		if cookie.Name == adminTokenDeliveryCookie {
			profileDeliveryCookie = cookie
		}
	}
	if profileDeliveryCookie == nil || strings.Contains(profileDeliveryCookie.Value, "adm_") {
		t.Fatalf("profile token delivery cookie = %+v", profileDeliveryCookie)
	}
	profileGet := httptest.NewRequest(http.MethodGet, profilePath, nil)
	profileGet.AddCookie(profileDeliveryCookie)
	profileGet = profileGet.WithContext(admin.WithContext(ctx, account))
	profilePage := httptest.NewRecorder()
	srv.handleAdminProfilePage(profilePage, profileGet)
	issuedProfileToken := adminAPITokenPattern.FindString(profilePage.Body.String())
	if profilePage.Code != http.StatusOK || issuedProfileToken == "" || issuedProfileToken == rotatedProfileToken {
		t.Fatalf("profile token one-time reveal = %d %q", profilePage.Code, profilePage.Body.String())
	}
	profileReplay := httptest.NewRecorder()
	srv.handleAdminProfilePage(profileReplay, profileGet)
	if strings.Contains(profileReplay.Body.String(), issuedProfileToken) {
		t.Fatal("profile token was revealed a second time")
	}
	existingProfileCandidate, err := service.CreateAPIToken(ctx, account.ID, "deployment", "read", nil)
	if err != nil {
		t.Fatal(err)
	}
	existingProfileForm := url.Values{
		"csrf_token": {profileCSRF}, "existing_token": {existingProfileCandidate.Token},
		"current_password": {"correct-horse-battery"},
	}
	existingProfileReq := httptest.NewRequest(http.MethodPost, profilePath+"/token/existing", strings.NewReader(existingProfileForm.Encode()))
	existingProfileReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	existingProfileReq.AddCookie(sessionCookie)
	existingProfileReq.AddCookie(&http.Cookie{Name: csrfCookieName, Value: profileCSRF})
	existingProfileReq = existingProfileReq.WithContext(admin.WithContext(ctx, account))
	existingProfileResponse := httptest.NewRecorder()
	srv.handleAdminExistingProfileTokenForm(existingProfileResponse, existingProfileReq, account.Username)
	if existingProfileResponse.Code != http.StatusSeeOther || existingProfileResponse.Header().Get("Location") != profilePath+"?result=token_adopted" || strings.Contains(existingProfileResponse.Body.String(), existingProfileCandidate.Token) {
		t.Fatalf("existing profile token adoption response = %d Location=%q body=%q", existingProfileResponse.Code, existingProfileResponse.Header().Get("Location"), existingProfileResponse.Body.String())
	}
	adoptedProfile, err := service.GetProfileAPIToken(ctx, account.ID)
	if err != nil || adoptedProfile.ID != existingProfileCandidate.ID || adoptedProfile.Scope != "read" {
		t.Fatalf("adopted profile token = %+v, error = %v", adoptedProfile, err)
	}
	if _, err := service.GetAPIToken(ctx, account.ID, profileTokenID); !errors.Is(err, admin.ErrInvalidToken) {
		t.Fatalf("replaced profile token remained active: %v", err)
	}
	frenchProfileRequest := httptest.NewRequest(http.MethodGet, profilePath, nil)
	frenchProfileRequest.Header.Set("Accept-Language", "fr")
	frenchProfileRequest = frenchProfileRequest.WithContext(admin.WithContext(ctx, account))
	frenchProfilePage := httptest.NewRecorder()
	srv.handleAdminProfilePage(frenchProfilePage, frenchProfileRequest)
	if frenchProfilePage.Code != http.StatusOK || !strings.Contains(frenchProfilePage.Body.String(), "Profil administrateur") || strings.Contains(frenchProfilePage.Body.String(), "Administrator profile") {
		t.Fatalf("French administrator profile page = %d %q", frenchProfilePage.Code, frenchProfilePage.Body.String())
	}
	frenchTokensPage := httptest.NewRecorder()
	frenchTokensRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/tokens", nil)
	frenchTokensRequest.Header.Set("Accept-Language", "fr")
	frenchTokensRequest = frenchTokensRequest.WithContext(admin.WithContext(ctx, account))
	srv.handleAdminTokensPage(frenchTokensPage, frenchTokensRequest)
	if frenchTokensPage.Code != http.StatusOK || !strings.Contains(frenchTokensPage.Body.String(), "Jetons API administrateur") || strings.Contains(frenchTokensPage.Body.String(), "Administrator API tokens") {
		t.Fatalf("French administrator token page = %d %q", frenchTokensPage.Code, frenchTokensPage.Body.String())
	}
}
