package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAnnouncementDismissValidatesCSRFAndStoresDismissal(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {token}, "id": {"maintenance-2026-12"}}
	request := httptest.NewRequest(http.MethodPost, "http://tachyonci.example/server/announcements/dismiss", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Referer", "http://tachyonci.example/server/privacy?from=announcement")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/privacy?from=announcement" {
		t.Fatalf("announcement dismissal = %d Location=%q body=%q", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	cookie := response.Result().Cookies()
	if len(cookie) == 0 {
		t.Fatal("announcement dismissal did not set its cookie")
	}
	var dismissed *http.Cookie
	for _, candidate := range cookie {
		if candidate.Name == dismissedAnnouncementsCookie {
			dismissed = candidate
		}
	}
	if dismissed == nil || dismissed.Value != "maintenance-2026-12" || dismissed.MaxAge != 31536000 || dismissed.HttpOnly || dismissed.SameSite != http.SameSiteLaxMode {
		t.Fatalf("dismissed announcement cookie = %+v", dismissed)
	}

	invalid := httptest.NewRequest(http.MethodPost, "http://tachyonci.example/server/announcements/dismiss", strings.NewReader("id=other"))
	invalid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	denied := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(denied, invalid)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("announcement dismissal without CSRF = %d, want 403", denied.Code)
	}
}

func TestAnnouncementDismissRejectsInvalidIDAndBoundsCookie(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	post := func(id string, cookies []*http.Cookie, referer string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {token}, "id": {id}}
		request := httptest.NewRequest(http.MethodPost, "http://tachyonci.example/server/announcements/dismiss", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if referer != "" {
			request.Header.Set("Referer", referer)
		}
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		return response
	}
	if response := post("bad,id", nil, ""); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid announcement id status = %d, want 400", response.Code)
	}
	duplicate := post("same-id", []*http.Cookie{{Name: dismissedAnnouncementsCookie, Value: "same-id%2Cbad%2Fid"}}, "https://attacker.example/redirect")
	if duplicate.Code != http.StatusSeeOther || duplicate.Header().Get("Location") != "/" {
		t.Fatalf("external announcement referrer = %d Location=%q", duplicate.Code, duplicate.Header().Get("Location"))
	}
	var dismissed *http.Cookie
	for _, cookie := range duplicate.Result().Cookies() {
		if cookie.Name == dismissedAnnouncementsCookie {
			dismissed = cookie
		}
	}
	if dismissed == nil || dismissed.Value != "same-id" {
		t.Fatalf("duplicate dismissal cookie = %+v", dismissed)
	}
	largeIDs := make([]string, 40)
	for i := range largeIDs {
		largeIDs[i] = strings.Repeat(string(rune('a'+i%26)), 80)
	}
	large := strings.Join(largeIDs, ",")
	if response := post("final-id", []*http.Cookie{{Name: dismissedAnnouncementsCookie, Value: url.PathEscape(large)}}, ""); response.Code != http.StatusBadRequest {
		t.Fatalf("oversized dismissal cookie status = %d, want 400", response.Code)
	}
	methodResponse := httptest.NewRecorder()
	srv.handleAnnouncementDismiss(methodResponse, httptest.NewRequest(http.MethodGet, "/server/announcements/dismiss", nil))
	if methodResponse.Code != http.StatusMethodNotAllowed || methodResponse.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("announcement dismissal GET = %d Allow=%q", methodResponse.Code, methodResponse.Header().Get("Allow"))
	}
}

func TestAnnouncementDismissJavaScriptPostsToServer(t *testing.T) {
	script, err := staticFS.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(script)
	start := strings.Index(source, "document.querySelectorAll('.site-banner .site-banner-dismiss')")
	if start < 0 {
		t.Fatal("announcement dismissal handler is missing")
	}
	handler := source[start:]
	if !strings.Contains(handler, "fetch(form.action") || !strings.Contains(handler, "credentials: 'same-origin'") {
		t.Fatal("announcement dismissal must send the server POST with same-origin credentials")
	}
	if strings.Contains(handler, "document.cookie") {
		t.Fatal("announcement dismissal must let the server update the dismissal cookie")
	}
	if !strings.Contains(handler, "form.requestSubmit") {
		t.Fatal("announcement dismissal must fall back to the native form POST after a network failure")
	}
}
