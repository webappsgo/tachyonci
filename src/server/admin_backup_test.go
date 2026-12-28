package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/backup"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/scheduler"
)

func TestSaveAdminBackupSettingsValidatesAndRollsBackSchedulerChanges(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, err := scheduler.NewWithDatabase(db, scheduler.Options{
		NodeID: "backup-settings-test",
		RecordFailureAudit: func(_ context.Context, action string, task scheduler.Task, taskErr error) error {
			t.Errorf("unexpected scheduler failure audit %s for %s: %v", action, task.Name, taskErr)
			return nil
		},
		Tasks: []scheduler.Task{
			{ID: "backup_daily", Name: "Daily backup", Schedule: "0 2 * * *", Enabled: true, Skippable: true, Run: func(context.Context) error { return nil }},
			{ID: "backup_hourly", Name: "Hourly backup", Schedule: "0 * * * *", Enabled: false, Skippable: true, Run: func(context.Context) error { return nil }},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = jobs.Close(ctx) })

	srv := &Server{
		config: &config.Config{Server: config.ServerSettings{Backup: config.BackupConfig{
			Enabled: true, Schedule: "0 2 * * *", HourlyEnabled: false,
		}}},
		scheduler: jobs,
	}
	imports := config.DefaultImportConfig()
	invalid := srv.config.Server.Backup
	invalid.Schedule = "not a cron schedule"
	if err := srv.saveAdminBackupSettings(ctx, invalid, imports); err == nil {
		t.Fatal("saveAdminBackupSettings accepted an invalid cron expression")
	}

	configDir := filepath.Join(serverTempDir(t), "config-dir-file")
	if err := os.WriteFile(configDir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	changed := srv.config.Server.Backup
	changed.Enabled = false
	changed.HourlyEnabled = true
	changed.Schedule = "15 3 * * *"
	if err := srv.saveAdminBackupSettings(ctx, changed, imports); err == nil {
		t.Fatal("saveAdminBackupSettings succeeded when configuration persistence failed")
	}
	if daily, ok := jobs.State("backup_daily"); !ok || !daily.Enabled || daily.Schedule != "0 2 * * *" {
		t.Errorf("daily task after rollback = %+v, found=%t", daily, ok)
	}
	if hourly, ok := jobs.State("backup_hourly"); !ok || hourly.Enabled {
		t.Errorf("hourly task after rollback = %+v, found=%t", hourly, ok)
	}
	if !srv.config.Server.Backup.Enabled || srv.config.Server.Backup.Schedule != "0 2 * * *" {
		t.Errorf("server backup config changed after persistence failure: %+v", srv.config.Server.Backup)
	}
}

func TestAdminBackupRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]struct{}{
		"GET /api/v1/server/administration/backup":               {},
		"POST /api/v1/server/administration/backup":              {},
		"POST /api/v1/server/administration/backup/restore":      {},
		"GET /api/v1/server/administration/backup/settings":      {},
		"PATCH /api/v1/server/administration/backup/settings":    {},
		"POST /api/v1/server/administration/backup/test":         {},
		"DELETE /api/v1/server/administration/backup/{id}":       {},
		"GET /api/v1/server/administration/backup/{id}":          {},
		"GET /api/v1/server/administration/backup/{id}/download": {},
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
		t.Errorf("administrator backup API routes missing from RouteRegistry: %v", want)
	}
}

func TestAdminBackupPasswordFormsReauthenticateEncryptAndRespectCompliance(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	configDir := os.Getenv("CONFIG_DIR")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	account, err := srv.adminService.CreatePrimary(context.Background(), srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "backup-password-admin", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	session, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	csrfToken, err := srv.csrfManager.GenerateToken("admin:" + session)
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Accept-Language", "fr")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
		request = request.WithContext(admin.WithContext(request.Context(), account))
		response := httptest.NewRecorder()
		srv.handleAdminSection(response, request)
		return response
	}
	invalidPassword := post("/server/administration/backup/password", url.Values{
		"csrf_token": {csrfToken}, "current_password": {"incorrect-password"},
		"password": {"new-backup-encryption-secret"}, "confirm_password": {"new-backup-encryption-secret"},
	})
	if invalidPassword.Code != http.StatusBadRequest || !strings.Contains(invalidPassword.Body.String(), "Le mot de passe actuel est incorrect.") {
		t.Fatalf("localized current-password validation = %d %s", invalidPassword.Code, invalidPassword.Body.String())
	}
	values := url.Values{
		"csrf_token": {csrfToken}, "current_password": {"correct-horse-battery"},
		"password": {"new-backup-encryption-secret"}, "confirm_password": {"new-backup-encryption-secret"},
	}
	set := post("/server/administration/backup/password", values)
	if set.Code != http.StatusOK || strings.Contains(set.Body.String(), "new-backup-encryption-secret") {
		t.Fatalf("set backup password response = %d %s", set.Code, set.Body.String())
	}
	secretFile, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil || strings.Contains(string(secretFile), "new-backup-encryption-secret") || !strings.Contains(string(secretFile), "enc:v1:") {
		t.Fatalf("backup password is not encrypted in secrets.yml: err=%v", err)
	}
	srv.config.Server.Compliance = map[string]bool{"gdpr": true}
	removeValues := url.Values{"csrf_token": {csrfToken}, "current_password": {"correct-horse-battery"}}
	refused := post("/server/administration/backup/password/remove", removeValues)
	if refused.Code != http.StatusConflict || !strings.Contains(refused.Body.String(), "COMPLIANCE_REQUIRES_ENCRYPTION") {
		t.Fatalf("compliance password removal = %d %s", refused.Code, refused.Body.String())
	}
	srv.config.Server.Compliance = nil
	removed := post("/server/administration/backup/password/remove", removeValues)
	if removed.Code != http.StatusOK || strings.Contains(removed.Body.String(), "new-backup-encryption-secret") {
		t.Fatalf("remove backup password response = %d %s", removed.Code, removed.Body.String())
	}
	password, found, err := config.LoadBackupEncryptionPassword(srv.config.EncryptionKey)
	if err != nil || found || password != "" {
		t.Fatalf("backup password after removal = %q found=%t err=%v", password, found, err)
	}
}

func TestAdminBackupAPICreatesAndVerifiesArchives(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	configDir := os.Getenv("CONFIG_DIR")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setupToken := srv.TakeSetupTokenForConsole()
	account, err := srv.adminService.CreatePrimary(context.Background(), setupToken, admin.CreateRequest{
		Username: "backup-steward", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create administrator: %v", err)
	}
	adminToken, err := srv.adminService.CreateLoginAPIToken(context.Background(), account.ID)
	if err != nil {
		t.Fatalf("create administrator API token: %v", err)
	}
	settingsRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/backup/settings", strings.NewReader(`{"backup":{"enabled":true,"hourly_enabled":true,"schedule":"0 2 * * *","retention":{"max_backups":2,"keep_weekly":1,"keep_monthly":1,"keep_yearly":0,"max_total_size":"off"}},"import":{"max_files":5000}}`))
	settingsRequest.Header.Set("Authorization", "Bearer "+adminToken.Token)
	settingsRequest.Header.Set("Content-Type", "application/json")
	settingsResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(settingsResponse, settingsRequest)
	if settingsResponse.Code != http.StatusOK || !strings.Contains(settingsResponse.Body.String(), `"settings":{"backup":{"enabled":true,"hourly_enabled":true`) || !strings.Contains(settingsResponse.Body.String(), `"max_files":5000`) {
		t.Fatalf("update backup settings = %d %s", settingsResponse.Code, settingsResponse.Body.String())
	}
	getSettings := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup/settings", nil)
	getSettings.Header.Set("Authorization", "Bearer "+adminToken.Token)
	getSettingsResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(getSettingsResponse, getSettings)
	if getSettingsResponse.Code != http.StatusOK || !strings.Contains(getSettingsResponse.Body.String(), `"max_backups":2`) {
		t.Fatalf("read backup settings = %d %s", getSettingsResponse.Code, getSettingsResponse.Body.String())
	}
	invalidSettings := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/backup/settings", strings.NewReader(`{"backup":{"retention":{"max_backups":0}}}`))
	invalidSettings.Header.Set("Authorization", "Bearer "+adminToken.Token)
	invalidSettings.Header.Set("Content-Type", "application/json")
	invalidSettings.Header.Set("Accept-Language", "fr")
	invalidSettingsResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(invalidSettingsResponse, invalidSettings)
	if invalidSettingsResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(invalidSettingsResponse.Body.String(), "Les paramètres de sauvegarde sont invalides.") {
		t.Fatalf("localized invalid backup settings = %d %s", invalidSettingsResponse.Code, invalidSettingsResponse.Body.String())
	}
	unknownSettings := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/backup/settings", strings.NewReader(`{"backup":{"unknown":true}}`))
	unknownSettings.Header.Set("Authorization", "Bearer "+adminToken.Token)
	unknownSettings.Header.Set("Content-Type", "application/json")
	unknownSettingsResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(unknownSettingsResponse, unknownSettings)
	if unknownSettingsResponse.Code != http.StatusBadRequest {
		t.Fatalf("unknown backup setting = %d %s", unknownSettingsResponse.Code, unknownSettingsResponse.Body.String())
	}
	request := func(path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+adminToken.Token)
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(recorder, req)
		return recorder
	}
	created := request("/api/v1/server/administration/backup", `{}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create backup = %d %s", created.Code, created.Body.String())
	}
	var response struct {
		Data struct {
			Filename string `json:"filename"`
			Status   string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &response); err != nil || response.Data.Filename == "" || response.Data.Status != "verified" {
		t.Fatalf("create response = %s err=%v", created.Body.String(), err)
	}
	listed := httptest.NewRecorder()
	listRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup", nil)
	listRequest.Header.Set("Authorization", "Bearer "+adminToken.Token)
	srv.server.Handler.ServeHTTP(listed, listRequest)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), response.Data.Filename) {
		t.Fatalf("list backups = %d %s", listed.Code, listed.Body.String())
	}
	detail := httptest.NewRecorder()
	detailRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup/"+response.Data.Filename, nil)
	detailRequest.Header.Set("Authorization", "Bearer "+adminToken.Token)
	srv.server.Handler.ServeHTTP(detail, detailRequest)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), `"encrypted":false`) {
		t.Fatalf("backup details = %d %s", detail.Code, detail.Body.String())
	}
	download := httptest.NewRecorder()
	downloadRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup/"+response.Data.Filename+"/download", nil)
	downloadRequest.Header.Set("Authorization", "Bearer "+adminToken.Token)
	srv.server.Handler.ServeHTTP(download, downloadRequest)
	if download.Code != http.StatusOK || !strings.Contains(download.Header().Get("Content-Disposition"), response.Data.Filename) || download.Body.Len() == 0 {
		t.Fatalf("download backup = %d headers=%v body=%d", download.Code, download.Header(), download.Body.Len())
	}
	adminCookie, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatalf("generate administrator session: %v", err)
	}
	pageCSRF, err := srv.csrfManager.GenerateToken("admin:" + adminCookie)
	if err != nil {
		t.Fatalf("generate backup page CSRF token: %v", err)
	}
	defaultTestForm := url.Values{"csrf_token": {pageCSRF}, "action": {"test"}}
	defaultTestRequest := httptest.NewRequest(http.MethodPost, "/server/administration/backup", strings.NewReader(defaultTestForm.Encode()))
	defaultTestRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	defaultTestRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: adminCookie})
	defaultTestRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: pageCSRF})
	defaultTestResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(defaultTestResponse, defaultTestRequest)
	if defaultTestResponse.Code != http.StatusOK || !strings.Contains(defaultTestResponse.Body.String(), response.Data.Filename) || !strings.Contains(defaultTestResponse.Body.String(), "Backup integrity and manifest checks passed.") || !strings.Contains(defaultTestResponse.Body.String(), "cannot be compared with running version") {
		t.Fatalf("verify default set from backup page = %d %s", defaultTestResponse.Code, defaultTestResponse.Body.String())
	}
	pageDownload := httptest.NewRecorder()
	pageDownloadRequest := httptest.NewRequest(http.MethodGet, "/server/administration/backup/"+response.Data.Filename+"/download", nil)
	pageDownloadRequest.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: adminCookie})
	srv.server.Handler.ServeHTTP(pageDownload, pageDownloadRequest)
	if pageDownload.Code != http.StatusNotFound {
		t.Fatalf("unlisted server-rendered backup download = %d %s, want 404", pageDownload.Code, pageDownload.Body.String())
	}
	verified := request("/api/v1/server/administration/backup/test", `{"backup_file":"`+response.Data.Filename+`"}`)
	if verified.Code != http.StatusOK || !strings.Contains(verified.Body.String(), `"verified"`) {
		t.Fatalf("verify backup = %d %s", verified.Code, verified.Body.String())
	}
	defaultVerified := request("/api/v1/server/administration/backup/test", `{}`)
	if defaultVerified.Code != http.StatusOK || !strings.Contains(defaultVerified.Body.String(), `"results":[{"filename":"`+response.Data.Filename+`","app_version":`) || !strings.Contains(defaultVerified.Body.String(), `"verified":true`) || !strings.Contains(defaultVerified.Body.String(), "cannot be compared with running version") || !strings.Contains(defaultVerified.Body.String(), `"warnings":["backup version`) {
		t.Fatalf("verify default backup set = %d %s", defaultVerified.Code, defaultVerified.Body.String())
	}
	traversal := request("/api/v1/server/administration/backup/test", `{"backup_file":"../outside.tar.gz"}`)
	if traversal.Code != http.StatusBadRequest {
		t.Fatalf("traversal backup filename = %d %s", traversal.Code, traversal.Body.String())
	}
	if err := os.WriteFile(filepath.Join(os.Getenv("BACKUP_DIR"), "corrupt-peer.tar.gz"), []byte("not an archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	deleteRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/backup/"+response.Data.Filename, nil)
	deleteRequest.Header.Set("Authorization", "Bearer "+adminToken.Token)
	deleted := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(deleted, deleteRequest)
	if deleted.Code != http.StatusConflict {
		t.Fatalf("delete with an uninspectable backup set = %d %s", deleted.Code, deleted.Body.String())
	}
	if err := os.Remove(filepath.Join(os.Getenv("BACKUP_DIR"), "corrupt-peer.tar.gz")); err != nil {
		t.Fatal(err)
	}
	deleteRequest = httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/backup/"+response.Data.Filename, nil)
	deleteRequest.Header.Set("Authorization", "Bearer "+adminToken.Token)
	deleted = httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(deleted, deleteRequest)
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("delete backup = %d %s", deleted.Code, deleted.Body.String())
	}
	missing := httptest.NewRecorder()
	missingRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup/"+response.Data.Filename, nil)
	missingRequest.Header.Set("Authorization", "Bearer "+adminToken.Token)
	srv.server.Handler.ServeHTTP(missing, missingRequest)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("deleted backup detail = %d %s", missing.Code, missing.Body.String())
	}
}

func TestAdminBackupAPIRestoreQueuesMaintenanceRestart(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	configDir := os.Getenv("CONFIG_DIR")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	filename, err := srv.createAdminBackup(context.Background(), "")
	if err != nil {
		t.Fatalf("create restore fixture: %v", err)
	}
	setupToken := srv.TakeSetupTokenForConsole()
	account, err := srv.adminService.CreatePrimary(context.Background(), setupToken, admin.CreateRequest{
		Username: "restore-steward", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create administrator: %v", err)
	}
	adminToken, err := srv.adminService.CreateLoginAPIToken(context.Background(), account.ID)
	if err != nil {
		t.Fatalf("create administrator API token: %v", err)
	}
	queued := make(chan BackupRestoreRequest, 1)
	srv.SetBackupRestoreChannel(queued)
	body, err := json.Marshal(map[string]string{
		"backup_file": filename, "confirm": "RESTORE", "acknowledge_version": config.Version(),
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/backup/restore", strings.NewReader(string(body)))
	request.Header.Set("Authorization", "Bearer "+adminToken.Token)
	request.Header.Set("Content-Type", "application/json")
	badConfirmation := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/backup/restore", strings.NewReader(`{"backup_file":"`+filename+`","confirm":"wrong"}`))
	badConfirmation.Header.Set("Authorization", "Bearer "+adminToken.Token)
	badConfirmation.Header.Set("Content-Type", "application/json")
	badConfirmationResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(badConfirmationResponse, badConfirmation)
	if badConfirmationResponse.Code != http.StatusBadRequest || srv.maintenance.Load() {
		t.Fatalf("restore with incorrect confirmation = %d maintenance=%t body=%s", badConfirmationResponse.Code, srv.maintenance.Load(), badConfirmationResponse.Body.String())
	}
	unacknowledged := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/backup/restore", strings.NewReader(`{"backup_file":"`+filename+`","confirm":"RESTORE"}`))
	unacknowledged.Header.Set("Authorization", "Bearer "+adminToken.Token)
	unacknowledged.Header.Set("Content-Type", "application/json")
	unacknowledgedResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(unacknowledgedResponse, unacknowledged)
	if unacknowledgedResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(unacknowledgedResponse.Body.String(), `"field":"acknowledge_version"`) || !strings.Contains(unacknowledgedResponse.Body.String(), `"warnings"`) {
		t.Fatalf("restore without version acknowledgment = %d %s", unacknowledgedResponse.Code, unacknowledgedResponse.Body.String())
	}
	encryptedWithoutPassword := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/backup/restore", strings.NewReader(`{"backup_file":"missing.tar.gz.enc","confirm":"RESTORE"}`))
	encryptedWithoutPassword.Header.Set("Authorization", "Bearer "+adminToken.Token)
	encryptedWithoutPassword.Header.Set("Content-Type", "application/json")
	encryptedWithoutPasswordResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(encryptedWithoutPasswordResponse, encryptedWithoutPassword)
	if encryptedWithoutPasswordResponse.Code != http.StatusBadRequest || !strings.Contains(encryptedWithoutPasswordResponse.Body.String(), "An encryption password is required for this backup.") {
		t.Fatalf("encrypted restore without password = %d %s", encryptedWithoutPasswordResponse.Code, encryptedWithoutPasswordResponse.Body.String())
	}
	encryptedWithoutScheduledPassword := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/backup/restore", strings.NewReader(`{"backup_file":"missing.tar.gz.enc","password":"archive-secret","confirm":"RESTORE"}`))
	encryptedWithoutScheduledPassword.Header.Set("Authorization", "Bearer "+adminToken.Token)
	encryptedWithoutScheduledPassword.Header.Set("Content-Type", "application/json")
	encryptedWithoutScheduledPasswordResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(encryptedWithoutScheduledPasswordResponse, encryptedWithoutScheduledPassword)
	if encryptedWithoutScheduledPasswordResponse.Code != http.StatusBadRequest || !strings.Contains(encryptedWithoutScheduledPasswordResponse.Body.String(), "SCHEDULED_BACKUP_PASSWORD_REQUIRED") {
		t.Fatalf("encrypted restore without scheduled password = %d %s", encryptedWithoutScheduledPasswordResponse.Code, encryptedWithoutScheduledPasswordResponse.Body.String())
	}
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("restore request = %d %s", response.Code, response.Body.String())
	}
	select {
	case restore := <-queued:
		if restore.BackupFile != filename || restore.Password != "" || restore.ScheduledBackupPassword != "" {
			t.Fatalf("restore handoff = %+v", restore)
		}
		select {
		case <-restore.Started:
		default:
			t.Fatal("restore lifecycle proceeded before the accepted response was flushed")
		}
	default:
		t.Fatal("restore request was not handed to the process lifecycle")
	}
	healthRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	healthRequest.Header.Set("Accept", "application/json")
	healthResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(healthResponse, healthRequest)
	if healthResponse.Code != http.StatusServiceUnavailable || !strings.Contains(healthResponse.Body.String(), `"status":"maintenance"`) {
		t.Fatalf("maintenance health = %d %s", healthResponse.Code, healthResponse.Body.String())
	}
	blockedRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup", nil)
	blockedRequest.Header.Set("Authorization", "Bearer "+adminToken.Token)
	blockedResponse := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(blockedResponse, blockedRequest)
	if blockedResponse.Code != http.StatusServiceUnavailable {
		t.Fatalf("request during restore maintenance = %d %s", blockedResponse.Code, blockedResponse.Body.String())
	}
}

func TestAdminBackupRestorePageShowsVersionWarningBeforeAcknowledgement(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	configDir := os.Getenv("CONFIG_DIR")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	filename, err := srv.createAdminBackup(context.Background(), "")
	if err != nil {
		t.Fatalf("create restore fixture: %v", err)
	}
	account, err := srv.adminService.CreatePrimary(context.Background(), srv.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "restore-warning-steward", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create administrator: %v", err)
	}
	session, err := srv.adminSessions.Generate(account)
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := srv.csrfManager.GenerateToken("admin:" + session)
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{
		"csrf_token": {csrf}, "action": {"restore"}, "backup_file": {filename}, "confirm": {"RESTORE"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "cannot be compared with running version") || !strings.Contains(response.Body.String(), "Review the version warning above") || srv.maintenance.Load() {
		t.Fatalf("restore page without acknowledgment = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminBackupAPIRestoreQueuesBothEncryptedBackupPasswords(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	configDir := os.Getenv("CONFIG_DIR")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	filename, err := backup.Create(backup.Options{
		ConfigDir: configDir, DatabaseDir: os.Getenv("DATABASE_DIR"), BackupDir: os.Getenv("BACKUP_DIR"),
		Filename: "encrypted-restore-fixture.tar.gz.enc", Password: "archive-password",
		SQLiteSnapshot: srv.db.SnapshotSQLite,
	})
	if err != nil {
		t.Fatalf("create encrypted restore fixture: %v", err)
	}
	setupToken := srv.TakeSetupTokenForConsole()
	account, err := srv.adminService.CreatePrimary(context.Background(), setupToken, admin.CreateRequest{
		Username: "encrypted-restore-steward", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create administrator: %v", err)
	}
	adminToken, err := srv.adminService.CreateLoginAPIToken(context.Background(), account.ID)
	if err != nil {
		t.Fatalf("create administrator API token: %v", err)
	}
	queued := make(chan BackupRestoreRequest, 1)
	srv.SetBackupRestoreChannel(queued)
	body, err := json.Marshal(map[string]string{
		"backup_file": filepath.Base(filename), "password": "archive-password",
		"scheduled_backup_password": "new-scheduled-password", "confirm": "RESTORE",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/backup/restore", strings.NewReader(string(body)))
	request.Header.Set("Authorization", "Bearer "+adminToken.Token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("encrypted restore request = %d %s", response.Code, response.Body.String())
	}
	select {
	case restore := <-queued:
		if restore.BackupFile != filepath.Base(filename) || restore.Password != "archive-password" || restore.ScheduledBackupPassword != "new-scheduled-password" {
			t.Fatal("encrypted restore did not queue both supplied passwords")
		}
		select {
		case <-restore.Started:
		default:
			t.Fatal("encrypted restore lifecycle proceeded before the accepted response was flushed")
		}
	default:
		t.Fatal("encrypted restore request was not handed to the process lifecycle")
	}
}
