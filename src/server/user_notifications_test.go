package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserNotificationsHTMLAndAPIRespectOwnershipAndActions(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	owner, err := srv.userService.Register(ctx, &users.CreateUserRequest{Username: "notice-owner", Email: "notice-owner@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatalf("register notification owner: %v", err)
	}
	other, err := srv.userService.Register(ctx, &users.CreateUserRequest{Username: "notice-other", Email: "notice-other@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatalf("register second user: %v", err)
	}
	for _, item := range []struct {
		userID  int
		title   string
		message string
	}{
		{userID: owner.ID, title: "Owned notice", message: "build completed"},
		{userID: other.ID, title: "Private notice", message: "must stay private"},
	} {
		if _, err := srv.db.Exec(ctx, `INSERT INTO user_notifications (user_id, type, title, message, url) VALUES (?, ?, ?, ?, ?)`, item.userID, "build", item.title, item.message, "/users/projects"); err != nil {
			t.Fatalf("insert notification: %v", err)
		}
	}

	userContext := context.WithValue(ctx, users.UserContextKey, owner)
	request := func(path, method, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(userContext)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		srv.handleUserNotifications(response, req)
		return response
	}
	page := request("/users/notifications", http.MethodGet, "")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Owned notice") || strings.Contains(page.Body.String(), "Private notice") {
		t.Fatalf("notification page = %d %s", page.Code, page.Body.String())
	}
	frenchPageRequest := httptest.NewRequest(http.MethodGet, "/users/notifications?lang=fr", nil).WithContext(userContext)
	frenchPage := httptest.NewRecorder()
	srv.handleUserNotifications(frenchPage, frenchPageRequest)
	if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), "<h1 class=\"page-title\">Notifications</h1>") || !strings.Contains(frenchPage.Body.String(), "Tout marquer comme lu") || !strings.Contains(frenchPage.Body.String(), "Voir les détails") {
		t.Fatalf("French notifications page = %d %s", frenchPage.Code, frenchPage.Body.String())
	}
	if response := request("/users/notifications", http.MethodPost, "action=read-all"); response.Code != http.StatusForbidden {
		t.Fatalf("HTML mutation without CSRF = %d, want 403", response.Code)
	}

	list := request("/api/v1/users/notifications?unread=true", http.MethodGet, "")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "Owned notice") || strings.Contains(list.Body.String(), "Private notice") {
		t.Fatalf("notification API list = %d %s", list.Code, list.Body.String())
	}
	if response := request("/api/v1/users/notifications/read-all", http.MethodPost, ""); response.Code != http.StatusOK {
		t.Fatalf("read-all API = %d %s", response.Code, response.Body.String())
	}
	if unread := request("/api/v1/users/notifications?unread=true", http.MethodGet, ""); unread.Code != http.StatusOK || strings.Contains(unread.Body.String(), "Owned notice") {
		t.Fatalf("unread notification API = %d %s", unread.Code, unread.Body.String())
	}
	if response := request("/api/v1/users/notifications/1/read", http.MethodPost, ""); response.Code != http.StatusOK {
		t.Fatalf("mark-read API = %d %s", response.Code, response.Body.String())
	}
	if response := request("/api/v1/users/notifications", http.MethodDelete, ""); response.Code != http.StatusOK {
		t.Fatalf("delete notifications API = %d %s", response.Code, response.Body.String())
	}
	if response := request("/api/v1/users/notifications", http.MethodGet, ""); response.Code != http.StatusOK || strings.Contains(response.Body.String(), "Owned notice") {
		t.Fatalf("notification API after deletion = %d %s", response.Code, response.Body.String())
	}
}

func TestUserNotificationPreferencesAPIValidatesAndPersists(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{Username: "notice-settings", Email: "notice-settings@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	userContext := context.WithValue(context.Background(), users.UserContextKey, user)
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/users/notifications/preferences", strings.NewReader(body)).WithContext(userContext)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		srv.handleUserNotifications(response, req)
		return response
	}
	if response := request(http.MethodGet, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"password_changed":true`) {
		t.Fatalf("default preferences = %d %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPatch, `{"notifications":{"webui":{"profile_updated":false},"email":{}}}`); response.Code != http.StatusOK {
		t.Fatalf("valid preference update = %d %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPatch, `{"notifications":{"webui":{"unknown_event":false}}}`); response.Code != http.StatusBadRequest {
		t.Fatalf("unknown preference update = %d, want 400", response.Code)
	}
	if response := request(http.MethodPatch, `{"notifications":{"webui":{"password_changed":false}}}`); response.Code != http.StatusBadRequest {
		t.Fatalf("disabled required preference = %d, want 400", response.Code)
	}
	if response := request(http.MethodPatch, `{"notifications":{"webui":{"profile_updated":false}},"trailing":true}`); response.Code != http.StatusBadRequest {
		t.Fatalf("trailing preference data = %d, want 400", response.Code)
	}
	if response := request(http.MethodPatch, `{"notifications":{"webui":{"profile_updated":false},"webpush":{}}}`); response.Code != http.StatusBadRequest {
		t.Fatalf("unsupported web push update = %d, want 400", response.Code)
	}
	if response := request(http.MethodGet, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"profile_updated":false`) {
		t.Fatalf("persisted preferences = %d %s", response.Code, response.Body.String())
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/users/settings/notifications", nil).WithContext(userContext)
	page := httptest.NewRecorder()
	srv.handleUserNotificationSettings(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Notification settings") {
		t.Fatalf("notification settings page = %d %s", page.Code, page.Body.String())
	}
	frenchPageRequest := httptest.NewRequest(http.MethodGet, "/users/settings/notifications?lang=fr", nil).WithContext(userContext)
	frenchPage := httptest.NewRecorder()
	srv.handleUserNotificationSettings(frenchPage, frenchPageRequest)
	if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), "Paramètres des notifications") || !strings.Contains(frenchPage.Body.String(), "Mot de passe modifié") || !strings.Contains(frenchPage.Body.String(), "Enregistrer les modifications") {
		t.Fatalf("French notification settings page = %d %s", frenchPage.Code, frenchPage.Body.String())
	}
	csrf, err := srv.csrfManager.GenerateToken(sessionID(pageRequest))
	if err != nil {
		t.Fatalf("generate settings CSRF token: %v", err)
	}
	form := "csrf_token=" + csrf + "&webui_profile_updated=on&email_login_alert=on"
	post := httptest.NewRequest(http.MethodPost, "/users/settings/notifications", strings.NewReader(form)).WithContext(userContext)
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	postResponse := httptest.NewRecorder()
	srv.handleUserNotificationSettings(postResponse, post)
	if postResponse.Code != http.StatusSeeOther || postResponse.Header().Get("Location") != "/users/settings/notifications?saved=1" {
		t.Fatalf("notification settings save = %d/%q", postResponse.Code, postResponse.Header().Get("Location"))
	}
	settings, err := srv.readUserNotificationPreferences(context.Background(), user.ID)
	if err != nil || !settings.Notifications.WebUI["profile_updated"] || !settings.Notifications.Email["login_alert"] {
		t.Fatalf("saved HTML preferences = %+v, %v", settings.Notifications, err)
	}
}

func TestUserLoginAlertsFireOnceForNewIPOrDevice(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), nil)
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "login-alert-owner", Email: "login-alert@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	login := func(ip, agent string) {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "http://tachyonci.test/server/auth/login", nil)
		request.RemoteAddr = ip + ":44321"
		request.Header.Set("User-Agent", agent)
		auditUserLogin(srv, request, user)
	}
	login("192.0.2.1", "Browser A")
	login("192.0.2.1", "Browser A")
	login("192.0.2.2", "Browser A")
	login("192.0.2.2", "Browser B")
	var count int
	if err := srv.db.Read(ctx, func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id = ? AND type = 'login_alert'`, user.ID).Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("login alert count = %d, want one for first login and each new IP/device", count)
	}
}
