package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
)

func TestAdminAnnouncementsAPIReplacesValidatedConfiguration(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "announcement-api-operator"}
	contextRequest := func(method, body string) *http.Request {
		r := httptest.NewRequest(method, "http://tachyonci.test/api/v1/server/administration/announcements", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		return r.WithContext(admin.WithContext(context.Background(), account))
	}
	body := `{"web":{"announcements":{"enabled":true,"messages":[{"id":"maintenance-1","type":"warning","title":"Maintenance","message":"Restart","start":"2026-12-01T01:30:00Z","end":"2026-12-01T02:30:00Z","dismissible":true}]}}}`
	patched := httptest.NewRecorder()
	srv.handleAdminAnnouncementsAPI(patched, contextRequest(http.MethodPatch, body))
	if patched.Code != http.StatusOK || !srv.config.Server.Announcements.Enabled || len(srv.config.Server.Announcements.Messages) != 1 {
		t.Fatalf("PATCH announcements = %d body=%s settings=%+v", patched.Code, patched.Body.String(), srv.config.Server.Announcements)
	}
	duplicate := strings.Replace(body, `"id":"maintenance-1","type"`, `"id":"maintenance-1","type"`, 1)
	duplicate = strings.Replace(duplicate, `}]}}}`, `},{"id":"maintenance-1","type":"info","title":"Duplicate","message":"Duplicate","start":"2026-12-01T01:30:00Z","end":"2026-12-01T02:30:00Z","dismissible":false}]}}}`, 1)
	rejected := httptest.NewRecorder()
	srv.handleAdminAnnouncementsAPI(rejected, contextRequest(http.MethodPatch, duplicate))
	if rejected.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH duplicate announcement = %d body=%s", rejected.Code, rejected.Body.String())
	}
	got := httptest.NewRecorder()
	srv.handleAdminAnnouncementsAPI(got, contextRequest(http.MethodGet, ""))
	var response struct {
		Data map[string]any `json:"data"`
	}
	if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &response) != nil || response.Data["web"] == nil {
		t.Fatalf("GET announcements = %d body=%s", got.Code, got.Body.String())
	}
}

func TestAdminFooterPageAndAPIProvideSanitizedPreview(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "footer-operator"}
	pageRequest := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/server/administration/footer", nil)
	pageRequest = pageRequest.WithContext(admin.WithContext(context.Background(), account))
	page := httptest.NewRecorder()
	srv.handleAdminFooterPage(page, pageRequest)
	for _, fragment := range []string{`name="html"`, "Sanitized preview", "Rendered preview", `name="csrf_token"`} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), fragment) {
			t.Fatalf("footer page missing %q: status=%d body=%s", fragment, page.Code, page.Body.String())
		}
	}
	stale := httptest.NewRequest(http.MethodPost, "http://tachyonci.test/server/administration/footer", strings.NewReader("html=%3Cp%3EStale%3C%2Fp%3E"))
	stale.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	stale = stale.WithContext(admin.WithContext(context.Background(), account))
	staleResponse := httptest.NewRecorder()
	srv.handleAdminFooterPage(staleResponse, stale)
	if staleResponse.Code != http.StatusBadRequest || !strings.Contains(staleResponse.Body.String(), "form expired") {
		t.Fatalf("footer POST without CSRF = %d body=%s", staleResponse.Code, staleResponse.Body.String())
	}
	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	postFooter := func(html string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{"csrf_token": {token}, "html": {html}}
		request := httptest.NewRequest(http.MethodPost, "http://tachyonci.test/server/administration/footer", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
		request = request.WithContext(admin.WithContext(context.Background(), account))
		response := httptest.NewRecorder()
		srv.handleAdminFooterPage(response, request)
		return response
	}
	saved := postFooter("<p>Saved footer</p>")
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != "/server/administration/footer?saved=1" {
		t.Fatalf("save footer form = %d Location=%q body=%s", saved.Code, saved.Header().Get("Location"), saved.Body.String())
	}
	savedPageRequest := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/server/administration/footer?saved=1", nil)
	savedPageRequest = savedPageRequest.WithContext(admin.WithContext(context.Background(), account))
	savedPage := httptest.NewRecorder()
	srv.handleAdminFooterPage(savedPage, savedPageRequest)
	if savedPage.Code != http.StatusOK || !strings.Contains(savedPage.Body.String(), "Footer settings saved") || !strings.Contains(savedPage.Body.String(), "Saved footer") {
		t.Fatalf("saved footer page = %d body=%s", savedPage.Code, savedPage.Body.String())
	}
	resetForm := postFooter("")
	if resetForm.Code != http.StatusSeeOther || resetForm.Header().Get("Location") != "/server/administration/footer?saved=1" {
		t.Fatalf("reset footer form = %d Location=%q body=%s", resetForm.Code, resetForm.Header().Get("Location"), resetForm.Body.String())
	}
	request := func(body string) *http.Request {
		r := httptest.NewRequest(http.MethodPatch, "http://tachyonci.test/api/v1/server/administration/footer", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		return r.WithContext(admin.WithContext(context.Background(), account))
	}
	patched := httptest.NewRecorder()
	srv.handleAdminFooterAPI(patched, request(`{"html":"<p>Safe</p><script>alert(1)</script>"}`))
	if patched.Code != http.StatusOK || !strings.Contains(patched.Body.String(), "Safe") || strings.Contains(patched.Body.String(), "<script>") {
		t.Fatalf("PATCH footer = %d body=%s", patched.Code, patched.Body.String())
	}
	invalid := httptest.NewRecorder()
	srv.handleAdminFooterAPI(invalid, request(`{"html":42}`))
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH footer with non-string html = %d body=%s", invalid.Code, invalid.Body.String())
	}
	reset := httptest.NewRecorder()
	srv.handleAdminFooterAPI(reset, request(`{"html":""}`))
	if reset.Code != http.StatusOK {
		t.Fatalf("PATCH footer reset = %d body=%s", reset.Code, reset.Body.String())
	}
}
