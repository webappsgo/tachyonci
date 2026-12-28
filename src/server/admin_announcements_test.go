package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestAnnouncementFromFormParsesUTCWindow(t *testing.T) {
	form := url.Values{
		"id": {"maintenance-1"}, "type": {"warning"}, "title": {"Maintenance"}, "message": {"Restart"},
		"start": {"2026-12-01T01:30"}, "end": {"2026-12-01T02:30"}, "dismissible": {"true"},
	}
	r := httptest.NewRequest("POST", "/", nil)
	r.Form = form
	message, err := announcementFromForm(r)
	if err != nil {
		t.Fatal(err)
	}
	if message.Start.Location() != time.UTC || message.End.Location() != time.UTC || !message.Dismissible || message.Type != "warning" {
		t.Fatalf("parsed announcement = %+v", message)
	}
	if _, err := announcementFromForm(httptest.NewRequest("POST", "/", nil)); err == nil {
		t.Fatal("announcement form without a start time was accepted")
	}
}

func TestAdminAnnouncementsPageSavesAndDeletesWithoutJavaScript(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "announcement-operator"}
	get := httptest.NewRequest("GET", "http://tachyonci.test/server/administration/announcements", nil)
	get = get.WithContext(admin.WithContext(context.Background(), account))
	page := httptest.NewRecorder()
	srv.handleAdminAnnouncementsPage(page, get)
	for _, fragment := range []string{`name="action" value="save"`, `name="action" value="add"`, `name="csrf_token"`, `type="datetime-local"`, "Announcements"} {
		if page.Code != 200 || !strings.Contains(page.Body.String(), fragment) {
			t.Fatalf("announcements page missing %q: status=%d body=%s", fragment, page.Code, page.Body.String())
		}
	}

	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {token}, "action": {"save"}, "enabled": {"true"}, "id": {"maintenance-1"},
		"type": {"warning"}, "title": {"Maintenance"}, "message": {"Restart"},
		"start": {"2026-12-01T01:30"}, "end": {"2026-12-01T02:30"}, "dismissible": {"true"},
	}
	post := httptest.NewRequest("POST", "http://tachyonci.test/server/administration/announcements", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	post = post.WithContext(admin.WithContext(context.Background(), account))
	saved := httptest.NewRecorder()
	srv.handleAdminAnnouncementsPage(saved, post)
	if saved.Code != 303 || srv.config.Server.Announcements.Enabled != true || len(srv.config.Server.Announcements.Messages) != 1 {
		t.Fatalf("save announcement = %d Location=%q config=%+v body=%s", saved.Code, saved.Header().Get("Location"), srv.config.Server.Announcements, saved.Body.String())
	}
	form = url.Values{
		"csrf_token": {token}, "enabled": {"true"}, "id": {"maintenance-1"},
		"type": {"warning"}, "title": {"Maintenance"}, "message": {"Restart"},
		"start": {"2026-12-01T01:30"}, "end": {"2026-12-01T02:30"}, "dismissible": {"true"}, "delete_index": {"0"},
	}
	post = httptest.NewRequest("POST", "http://tachyonci.test/server/administration/announcements", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	post = post.WithContext(admin.WithContext(context.Background(), account))
	deleted := httptest.NewRecorder()
	srv.handleAdminAnnouncementsPage(deleted, post)
	if deleted.Code != 303 || len(srv.config.Server.Announcements.Messages) != 0 {
		t.Fatalf("delete announcement = %d Location=%q config=%+v body=%s", deleted.Code, deleted.Header().Get("Location"), srv.config.Server.Announcements, deleted.Body.String())
	}
}

func TestActiveAnnouncementsFiltersWindowAndDismissals(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{Announcements: config.WebAnnouncementsConfig{
		Enabled: true,
		Messages: []config.WebAnnouncement{
			{ID: "active", Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)},
			{ID: "future", Start: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)},
		}},
	}}}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: dismissedAnnouncementsCookie, Value: "active"})
	if got := srv.activeAnnouncements(r, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)); len(got) != 0 {
		t.Fatalf("activeAnnouncements() = %+v, want dismissed active and not-yet-active messages omitted", got)
	}
	if got := srv.activeAnnouncements(httptest.NewRequest("GET", "/", nil), time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)); len(got) != 1 || got[0].ID != "active" {
		t.Fatalf("activeAnnouncements() = %+v, want active message", got)
	}
}
