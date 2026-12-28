package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

func TestAdminNotificationPolicyRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]struct{}{
		"GET /api/v1/server/administration/notifications":   {},
		"PATCH /api/v1/server/administration/notifications": {},
	}
	for _, route := range srv.routeRegistry.MountedRoutes() {
		key := route.Method + " " + route.Path
		if _, ok := want[key]; !ok {
			continue
		}
		if route.Kind != string(RouteClassAPI) || route.Auth != "operator" || route.Listed || route.OperationID == "" {
			t.Errorf("route %q metadata = (kind=%q, auth=%q, listed=%t, operationID=%q)", key, route.Kind, route.Auth, route.Listed, route.OperationID)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("administrator notification policy routes missing from RouteRegistry: %v", want)
	}
}

func TestAdminNotificationCenterAndPreferencesAreOwnerScoped(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "notice-admin", "correct-horse-battery")
	other, err := srv.adminService.CreateInvitedAccount(context.Background(), "other-notice-admin", "", "correct-horse-battery", "admin")
	if err != nil {
		t.Fatalf("create second administrator account: %v", err)
	}
	ctx := context.Background()
	for _, item := range []struct {
		adminID int
		title   string
	}{
		{adminID: account.ID, title: "Owned administrator notice"},
		{adminID: other.ID, title: "Private administrator notice"},
	} {
		if _, err := srv.db.Exec(ctx, `INSERT INTO admin_notifications (admin_id, type, title, message, url) VALUES (?, ?, ?, ?, ?)`, item.adminID, "warning", item.title, "notice body", "/server/administration/security"); err != nil {
			t.Fatalf("insert administrator notification: %v", err)
		}
	}
	apiRequest := func(method, path, body string, target *admin.Account) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = req.WithContext(admin.WithContext(req.Context(), target))
		parts := strings.Split(strings.Trim(path, "/"), "/")
		if len(parts) >= 5 {
			req.SetPathValue("admin_username", parts[4])
		}
		response := httptest.NewRecorder()
		srv.handleAdminProfileSubroutes(response, req)
		return response
	}
	path := "/api/v1/server/administration/" + account.Username + "/notifications"
	list := apiRequest(http.MethodGet, path, "", account)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "Owned administrator notice") || strings.Contains(list.Body.String(), "Private administrator notice") {
		t.Fatalf("administrator notification list = %d %s", list.Code, list.Body.String())
	}
	var listed struct {
		Data struct {
			Notifications []adminNotification `json:"notifications"`
		} `json:"data"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &listed); err != nil || len(listed.Data.Notifications) != 1 {
		t.Fatalf("decode administrator notification list: %v, notifications=%d", err, len(listed.Data.Notifications))
	}
	readPath := path + "/" + strconv.FormatInt(listed.Data.Notifications[0].ID, 10) + "/read"
	read := apiRequest(http.MethodPost, readPath, "", account)
	if read.Code != http.StatusOK {
		t.Fatalf("mark administrator notification read = %d %s", read.Code, read.Body.String())
	}
	wrongPath := apiRequest(http.MethodGet, "/api/v1/server/administration/other-notice-admin/notifications", "", account)
	if wrongPath.Code != http.StatusForbidden {
		t.Fatalf("another administrator's notifications = %d, want 403", wrongPath.Code)
	}
	prefsPath := path + "/preferences"
	readPrefs := apiRequest(http.MethodGet, prefsPath, "", account)
	if readPrefs.Code != http.StatusOK || !strings.Contains(readPrefs.Body.String(), `"login_alert":true`) {
		t.Fatalf("default administrator notification preferences = %d %s", readPrefs.Code, readPrefs.Body.String())
	}
	prefs := defaultAdminNotificationPreferences()
	prefs.WebUI["backup_failed"] = false
	prefs.Email["backup_failed"] = false
	prefsBody, err := json.Marshal(prefs)
	if err != nil {
		t.Fatalf("encode administrator notification preferences: %v", err)
	}
	writePrefs := httptest.NewRequest(http.MethodPatch, prefsPath, strings.NewReader(string(prefsBody)))
	writePrefs = writePrefs.WithContext(admin.WithContext(writePrefs.Context(), account))
	writePrefs.SetPathValue("admin_username", account.Username)
	writeResponse := httptest.NewRecorder()
	srv.handleAdminNotificationPreferencesAPI(writeResponse, writePrefs)
	if writeResponse.Code != http.StatusOK {
		t.Fatalf("save administrator notification preferences = %d %s", writeResponse.Code, writeResponse.Body.String())
	}
	prefs.WebUI["login_alert"] = false
	lockedBody, err := json.Marshal(prefs)
	if err != nil {
		t.Fatalf("encode locked administrator notification preferences: %v", err)
	}
	lockedPrefs := httptest.NewRequest(http.MethodPatch, prefsPath, strings.NewReader(string(lockedBody)))
	lockedPrefs = lockedPrefs.WithContext(admin.WithContext(lockedPrefs.Context(), account))
	lockedPrefs.SetPathValue("admin_username", account.Username)
	lockedResponse := httptest.NewRecorder()
	srv.handleAdminNotificationPreferencesAPI(lockedResponse, lockedPrefs)
	if lockedResponse.Code != http.StatusBadRequest {
		t.Fatalf("disable required security notification = %d, want 400", lockedResponse.Code)
	}
}

func TestAdminNotificationRowsIncludeDeliveryAvailability(t *testing.T) {
	prefs := defaultAdminNotificationPreferences()
	rows := adminNotificationRows(prefs)
	if len(rows) != len(adminNotificationEventDefaults) {
		t.Fatalf("notification preference rows = %d, want %d", len(rows), len(adminNotificationEventDefaults))
	}
	for index := 1; index < len(rows); index++ {
		if rows[index-1].Key >= rows[index].Key {
			t.Fatalf("notification preference rows are not sorted: %q before %q", rows[index-1].Key, rows[index].Key)
		}
	}
	for _, row := range rows {
		if !row.EmailAvailable && row.Email {
			t.Errorf("event %q enables unavailable email delivery", row.Key)
		}
		if row.Required && !row.WebUI {
			t.Errorf("required event %q is disabled in WebUI defaults", row.Key)
		}
	}
	update := adminNotificationEventDefaults["update_available"]
	if !update.WebUI || !update.EmailAvailable || update.Email || !prefs.WebUI["update_available"] || prefs.Email["update_available"] {
		t.Fatalf("update_available defaults = row %+v, preferences %+v", update, prefs)
	}
}

func TestAdminNotificationPolicyAPIUsesValidatedDropinSettings(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "policy-admin", "correct-horse-battery")
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"backup_success":true,"ssl_expiring_days":30}`))
	request = request.WithContext(admin.WithContext(request.Context(), account))
	response := httptest.NewRecorder()
	srv.handleAdminNotificationPolicyAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("update server notification policy = %d %s", response.Code, response.Body.String())
	}
	if !srv.config.Server.Notifications.BackupSuccess || srv.config.Server.Notifications.SSLExpiringDays != 30 {
		t.Fatalf("updated policy = %+v", srv.config.Server.Notifications)
	}
	path := filepath.Join(paths.ConfigDir(), "server.d", "notifications.yml")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("notification policy drop-in was not saved: %v", err)
	}
	invalid := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"ssl_expiring_days":0}`))
	invalid = invalid.WithContext(admin.WithContext(invalid.Context(), account))
	invalidResponse := httptest.NewRecorder()
	srv.handleAdminNotificationPolicyAPI(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusBadRequest {
		t.Fatalf("invalid notification policy = %d, want 400", invalidResponse.Code)
	}
}

func TestNotificationWebSocketFrameAcceptsNumericAndStringIDs(t *testing.T) {
	for _, raw := range []string{`42`, `"42"`} {
		id, err := notificationFrameID([]byte(raw))
		if err != nil || id != "42" {
			t.Errorf("notificationFrameID(%s) = %q, %v", raw, id, err)
		}
	}
	for _, raw := range []string{`0`, `-1`, `1.5`, `null`, `"bad"`} {
		if id, err := notificationFrameID([]byte(raw)); err == nil {
			t.Errorf("notificationFrameID(%s) = %q, want error", raw, id)
		}
	}
}

func TestAdminUIPreferencesAPIRoundTripAndRejectsInvalidRequests(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "ui-preferences-admin", "correct-horse-battery")
	path := "/api/v1/server/administration/" + account.Username + "/preferences"
	request := func(method, body, username string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = req.WithContext(admin.WithContext(req.Context(), account))
		req.SetPathValue("admin_username", username)
		response := httptest.NewRecorder()
		srv.handleAdminUIPreferencesAPI(response, req)
		return response
	}
	initial := request(http.MethodGet, "", account.Username)
	if initial.Code != http.StatusOK || !strings.Contains(initial.Body.String(), `"theme":"dark"`) {
		t.Fatalf("default UI preferences = %d %s", initial.Code, initial.Body.String())
	}
	updated := request(http.MethodPatch, `{"date_format":"DD/MM/YYYY","time_format":"24h"}`, account.Username)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"date_format":"DD/MM/YYYY"`) || !strings.Contains(updated.Body.String(), `"time_format":"24h"`) {
		t.Fatalf("save UI preferences = %d %s", updated.Code, updated.Body.String())
	}
	if response := request(http.MethodGet, "", account.Username); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"date_format":"DD/MM/YYYY"`) || !strings.Contains(response.Body.String(), `"theme":"dark"`) {
		t.Fatalf("read saved UI preferences = %d %s", response.Code, response.Body.String())
	}
	for _, body := range []string{
		`{"date_format":"DD/MM/YYYY","unknown":true}`,
		`{"date_format":"invalid"}`,
		`{"date_format":"DD/MM/YYYY"} {}`,
		`{"language":"de"}`,
	} {
		if response := request(http.MethodPatch, body, account.Username); response.Code != http.StatusBadRequest {
			t.Errorf("invalid UI preference request %s = %d, want 400", body, response.Code)
		}
	}
	if response := request(http.MethodGet, "", "another-admin"); response.Code != http.StatusForbidden {
		t.Fatalf("another administrator's UI preferences = %d, want 403", response.Code)
	}
	if response := request(http.MethodPost, "", account.Username); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported UI preferences method = %d, want 405", response.Code)
	}
}

func TestNotificationWebSocketOriginValidation(t *testing.T) {
	for _, test := range []struct {
		name   string
		path   string
		origin string
		want   bool
	}{
		{name: "same origin", path: "/server/administration/notifications/ws", origin: "https://tachyonci.example", want: true},
		{name: "API without browser origin", path: "/api/v1/server/notifications/ws", want: true},
		{name: "page without origin", path: "/server/administration/notifications/ws", want: false},
		{name: "cross origin", path: "/server/administration/notifications/ws", origin: "https://attacker.example", want: false},
		{name: "credentials in origin", path: "/server/administration/notifications/ws", origin: "https://user@tachyonci.example", want: false},
		{name: "unexpected path", path: "/server/administration/notifications/ws", origin: "https://tachyonci.example/path", want: false},
		{name: "query in origin", path: "/server/administration/notifications/ws", origin: "https://tachyonci.example/?x=1", want: false},
		{name: "fragment in origin", path: "/server/administration/notifications/ws", origin: "https://tachyonci.example/#part", want: false},
		{name: "malformed origin", path: "/server/administration/notifications/ws", origin: "://", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := &Server{config: &config.Config{Server: config.ServerSettings{URLDomains: []string{"tachyonci.example"}}}}
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			if got := server.webSocketOriginAllowed(request); got != test.want {
				t.Errorf("webSocketOriginAllowed(%q) = %t, want %t", test.origin, got, test.want)
			}
		})
	}
}

func TestWebSocketOriginRejectsDNSRebindingHost(t *testing.T) {
	server := &Server{config: &config.Config{}}
	request := httptest.NewRequest(http.MethodGet, "http://attacker.example/users/notifications/ws", nil)
	request.Header.Set("Origin", "http://attacker.example")
	if server.webSocketOriginAllowed(request) {
		t.Fatal("request Host and Origin alone were trusted as this server's origin")
	}
}

func TestAdminUIPreferencesPageRendersValidatesAndSaves(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "ui-preferences-page-admin", "correct-horse-battery")
	path := "/server/administration/" + account.Username + "/preferences"
	request := func(method, form string, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(form))
		req = req.WithContext(admin.WithContext(req.Context(), account))
		req.SetPathValue("admin_username", account.Username)
		if csrf != "" {
			req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		srv.handleAdminUIPreferences(response, req)
		return response
	}
	page := request(http.MethodGet, "", "")
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || !strings.Contains(page.Body.String(), `name="date_format"`) {
		t.Fatalf("administrator preferences page = %d, %v, %s", page.Code, page.Header(), page.Body.String())
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, path+"?lang=fr", nil)
	frenchRequest = frenchRequest.WithContext(admin.WithContext(frenchRequest.Context(), account))
	frenchRequest.SetPathValue("admin_username", account.Username)
	frenchPage := httptest.NewRecorder()
	srv.handleAdminUIPreferences(frenchPage, frenchRequest)
	if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), "Préférences administrateur") || !strings.Contains(frenchPage.Body.String(), "Format de date") {
		t.Fatalf("French administrator preferences page = %d %s", frenchPage.Code, frenchPage.Body.String())
	}
	marker := `name="csrf_token" value="`
	start := strings.Index(page.Body.String(), marker)
	if start < 0 {
		t.Fatal("administrator preferences page has no CSRF field")
	}
	start += len(marker)
	end := strings.Index(page.Body.String()[start:], `"`)
	if end < 0 {
		t.Fatal("administrator preferences page has an invalid CSRF field")
	}
	token := page.Body.String()[start : start+end]
	invalid := request(http.MethodPost, "csrf_token="+token+"&theme=invalid&font_size=medium&date_format=auto&time_format=auto", token)
	if invalid.Code != http.StatusBadRequest || !strings.Contains(invalid.Body.String(), "preferences are invalid") {
		t.Fatalf("invalid administrator preferences = %d %s", invalid.Code, invalid.Body.String())
	}
	saved := request(http.MethodPost, "csrf_token="+token+"&theme=dark&font_size=large&date_format=YYYY-MM-DD&time_format=24h&reduce_motion=on", token)
	if saved.Code != http.StatusSeeOther || !strings.Contains(saved.Header().Get("Location"), "saved=1") {
		t.Fatalf("save administrator preferences = %d, %v, %s", saved.Code, saved.Header(), saved.Body.String())
	}
	stored, err := srv.getAdminUISettings(context.Background(), account.ID)
	if err != nil || stored != (adminUISettings{Theme: "dark", FontSize: "large", ReduceMotion: true, DateFormat: "YYYY-MM-DD", TimeFormat: "24h"}) {
		t.Fatalf("stored administrator preferences = %+v, %v", stored, err)
	}
	toggleRequest := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("csrf_token=test-token&theme=light"))
	toggleRequest.Header.Set("Referer", "http://example.com/server/about")
	toggleRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	toggleRequest.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true}`)})
	toggleRequest = toggleRequest.WithContext(admin.WithContext(toggleRequest.Context(), account))
	toggleResponse := httptest.NewRecorder()
	srv.handlePreferences(toggleResponse, toggleRequest)
	stored, err = srv.getAdminUISettings(context.Background(), account.ID)
	if toggleResponse.Code != http.StatusSeeOther || err != nil || stored.Theme != "light" || stored.DateFormat != "YYYY-MM-DD" || stored.TimeFormat != "24h" {
		t.Fatalf("administrator theme toggle response=%d settings=%+v err=%v", toggleResponse.Code, stored, err)
	}
	if method := request(http.MethodPut, "", ""); method.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported preferences page method = %d", method.Code)
	}
}

func TestAdminNotificationPagesRenderAndApplyActions(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "notification-page-admin", "correct-horse-battery")
	if _, err := srv.db.Exec(context.Background(), `INSERT INTO admin_notifications (admin_id, type, title, message, url) VALUES (?, ?, ?, ?, ?)`, account.ID, "warning", "Page notification", "Details", "/server/administration/security"); err != nil {
		t.Fatal(err)
	}
	csrf, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	call := func(handler http.HandlerFunc, method, path, form string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(form))
		req = req.WithContext(admin.WithContext(req.Context(), account))
		req.SetPathValue("admin_username", account.Username)
		if method == http.MethodPost {
			req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		handler(response, req)
		return response
	}
	base := "/server/administration/" + account.Username
	page := call(srv.handleAdminPersonalNotifications, http.MethodGet, base+"/notifications", "")
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || !strings.Contains(page.Body.String(), "Page notification") {
		t.Fatalf("notification center page = %d %v %s", page.Code, page.Header(), page.Body.String())
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, base+"/notifications", nil)
	frenchRequest.Header.Set("Accept-Language", "fr")
	frenchRequest = frenchRequest.WithContext(admin.WithContext(frenchRequest.Context(), account))
	frenchRequest.SetPathValue("admin_username", account.Username)
	frenchPage := httptest.NewRecorder()
	srv.handleAdminPersonalNotifications(frenchPage, frenchRequest)
	if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), "Notifications administrateur") || !strings.Contains(frenchPage.Body.String(), "Afficher les détails") {
		t.Fatalf("French notification center page = %d %s", frenchPage.Code, frenchPage.Body.String())
	}
	if response := call(srv.handleAdminPersonalNotifications, http.MethodPost, base+"/notifications/read-all", "csrf_token="+csrf); response.Code != http.StatusSeeOther {
		t.Fatalf("mark all notifications read = %d %s", response.Code, response.Body.String())
	}
	var readAt string
	if err := srv.db.QueryRow(context.Background(), `SELECT read_at FROM admin_notifications WHERE admin_id = ?`, account.ID).Scan(&readAt); err != nil || readAt == "" {
		t.Fatalf("read timestamp = %q, %v", readAt, err)
	}
	if response := call(srv.handleAdminPersonalNotifications, http.MethodPost, base+"/notifications/clear", "csrf_token="+csrf); response.Code != http.StatusSeeOther {
		t.Fatalf("clear notifications = %d %s", response.Code, response.Body.String())
	}
	if response := call(srv.handleAdminPersonalNotifications, http.MethodPost, base+"/notifications/clear", "csrf_token=invalid"); response.Code != http.StatusForbidden {
		t.Fatalf("invalid notification CSRF = %d", response.Code)
	}
	if response := call(srv.handleAdminPersonalNotifications, http.MethodPut, base+"/notifications", ""); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported notification method = %d", response.Code)
	}

	prefsPath := base + "/notifications/preferences"
	prefsPage := call(srv.handleAdminNotificationPreferences, http.MethodGet, prefsPath, "")
	if prefsPage.Code != http.StatusOK || !strings.Contains(prefsPage.Body.String(), "Notification preferences") {
		t.Fatalf("notification preferences page = %d %s", prefsPage.Code, prefsPage.Body.String())
	}
	frenchPreferencesRequest := httptest.NewRequest(http.MethodGet, prefsPath, nil)
	frenchPreferencesRequest.Header.Set("Accept-Language", "fr")
	frenchPreferencesRequest = frenchPreferencesRequest.WithContext(admin.WithContext(frenchPreferencesRequest.Context(), account))
	frenchPreferencesRequest.SetPathValue("admin_username", account.Username)
	frenchPreferencesPage := httptest.NewRecorder()
	srv.handleAdminNotificationPreferences(frenchPreferencesPage, frenchPreferencesRequest)
	if frenchPreferencesPage.Code != http.StatusOK || !strings.Contains(frenchPreferencesPage.Body.String(), "Préférences de notification") || !strings.Contains(frenchPreferencesPage.Body.String(), "Mot de passe modifié") {
		t.Fatalf("French notification preferences page = %d %s", frenchPreferencesPage.Code, frenchPreferencesPage.Body.String())
	}
	form := "csrf_token=" + csrf + "&webui_backup_failed=off&email_backup_failed=on"
	if response := call(srv.handleAdminNotificationPreferences, http.MethodPost, prefsPath, form); response.Code != http.StatusSeeOther {
		t.Fatalf("save notification preferences page = %d %s", response.Code, response.Body.String())
	}
	preferences, err := srv.getAdminNotificationPreferences(context.Background(), account.ID)
	if err != nil || preferences.WebUI["backup_failed"] || !preferences.Email["backup_failed"] {
		t.Fatalf("saved notification preferences = %+v, %v", preferences, err)
	}
}

func TestAdminNotificationPolicyPageRendersValidatesAndSaves(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "notification-policy-page-admin", "correct-horse-battery")
	user := &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}
	get := httptest.NewRequest(http.MethodGet, "/server/administration/notifications", nil)
	page := httptest.NewRecorder()
	srv.handleAdminNotificationPolicyPage(page, get, user)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Configure server-wide notification events") {
		t.Fatalf("notification policy page = %d %s", page.Code, page.Body.String())
	}
	var csrf *http.Cookie
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			csrf = cookie
		}
	}
	if csrf == nil || csrf.Value == "" {
		t.Fatal("notification policy page did not set the CSRF cookie")
	}
	post := func(days string) *httptest.ResponseRecorder {
		t.Helper()
		form := "csrf_token=" + csrf.Value + "&ssl_expiring_days=" + days + "&backup_failure=on&ssl_expiring=on"
		req := httptest.NewRequest(http.MethodPost, "/server/administration/notifications", strings.NewReader(form))
		req.AddCookie(csrf)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		srv.handleAdminNotificationPolicyPage(response, req, user)
		return response
	}
	if invalid := post("0"); invalid.Code != http.StatusBadRequest || !strings.Contains(invalid.Body.String(), "at least 1") {
		t.Fatalf("invalid notification policy form = %d %s", invalid.Code, invalid.Body.String())
	}
	if saved := post("21"); saved.Code != http.StatusSeeOther || !strings.Contains(saved.Header().Get("Location"), "saved=1") {
		t.Fatalf("save notification policy form = %d %v %s", saved.Code, saved.Header(), saved.Body.String())
	}
	if srv.config.Server.Notifications.SSLExpiringDays != 21 || !srv.config.Server.Notifications.BackupFailure {
		t.Fatalf("saved notification policy = %+v", srv.config.Server.Notifications)
	}
	unsupported := httptest.NewRecorder()
	srv.handleAdminNotificationPolicyPage(unsupported, httptest.NewRequest(http.MethodPut, "/server/administration/notifications", nil), user)
	if unsupported.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported notification policy method = %d", unsupported.Code)
	}
}
