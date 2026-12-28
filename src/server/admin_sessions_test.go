package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
)

func TestAdminOwnSessionsListAndRevocation(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "sessions-admin", "correct-horse-battery")
	current, err := srv.adminSessions.GenerateWithMetadata(account, "password", "192.0.2.21", "Current browser")
	if err != nil {
		t.Fatal(err)
	}
	other, err := srv.adminSessions.GenerateWithMetadata(account, "server_token", "198.51.100.17", "Other browser")
	if err != nil {
		t.Fatal(err)
	}
	otherClaims, err := srv.adminSessions.Validate(other)
	if err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/server/administration/" + account.Username + "/profile/security/sessions"
	request := func(method, path string, withCSRF bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: current})
		req = req.WithContext(admin.WithContext(req.Context(), account))
		if withCSRF {
			csrf, err := srv.csrfManager.GenerateToken(sessionID(req))
			if err != nil {
				t.Fatal(err)
			}
			req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
			req.Header.Set("X-CSRF-Token", csrf)
		}
		response := httptest.NewRecorder()
		srv.handleAdminProfileSubroutes(response, req)
		return response
	}
	list := request(http.MethodGet, base, false)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"current":true`) || !strings.Contains(list.Body.String(), `"user_agent":"Current browser"`) || !strings.Contains(list.Body.String(), `"user_agent":"Other browser"`) {
		t.Fatalf("own session list = %d %s", list.Code, list.Body.String())
	}
	if revoked := request(http.MethodDelete, base+"/"+otherClaims.ID, true); revoked.Code != http.StatusOK {
		t.Fatalf("revoke another session = %d %s", revoked.Code, revoked.Body.String())
	}
	if _, err := srv.adminSessions.Validate(other); err == nil {
		t.Fatal("revoked administrator session still validates")
	}
	if self := request(http.MethodDelete, base+"/"+mustAdminSessionID(t, srv, current), true); self.Code != http.StatusConflict {
		t.Fatalf("revoke current session = %d %s, want 409", self.Code, self.Body.String())
	}
}

func mustAdminSessionID(t *testing.T, srv *Server, token string) string {
	t.Helper()
	claims, err := srv.adminSessions.Validate(token)
	if err != nil {
		t.Fatal(err)
	}
	return claims.ID
}
