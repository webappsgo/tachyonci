package server

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	artifacts "github.com/webappsgo/tachyonci/src/artifact"
	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestScheduledUserDataRequestsDeletesAfterCoolingOffAndRetainsResult(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "privacy-delete", Email: "privacy-delete@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.db.Exec(ctx, "INSERT INTO user_activity (user_id, event_type, created_at, result) VALUES (?, ?, ?, ?)", user.ID, "login", time.Now().UTC().Unix(), "failure"); err != nil {
		t.Fatalf("create registered user activity: %v", err)
	}
	if _, err := srv.db.Exec(ctx, "INSERT INTO audit_log (user_id, username, action, resource) VALUES (?, ?, ?, ?)", user.ID, user.Username, "user.test", "account"); err != nil {
		t.Fatalf("create audit mirror row: %v", err)
	}
	requestID, err := srv.createUserDataRequest(httptest.NewRequest("POST", "/", nil), user.ID, "deletion")
	if err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().UTC().Add(-25 * time.Hour).Unix()
	if _, err := srv.db.Exec(ctx, "UPDATE privacy_requests SET created_at = ?, run_after = ?, updated_at = ? WHERE id = ?", cutoff, cutoff, cutoff, requestID); err != nil {
		t.Fatal(err)
	}
	if err := srv.ScheduledUserDataRequests(ctx); err != nil {
		t.Fatalf("process deletion request: %v", err)
	}
	if _, err := srv.userService.GetByID(ctx, user.ID); err == nil {
		t.Fatal("account remains after completed deletion")
	}
	var status string
	if err := srv.db.QueryRow(ctx, "SELECT status FROM privacy_requests WHERE id = ?", requestID).Scan(&status); err != nil {
		t.Fatalf("read retained request result: %v", err)
	}
	if status != "completed" {
		t.Fatalf("request status = %q, want completed", status)
	}
	var ownerID, subjectMappings int
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM privacy_requests WHERE id = ? AND user_id IS NULL AND subject_ref <> '' AND status_expires_at > ?", requestID, time.Now().UTC().Unix()).Scan(&ownerID); err != nil || ownerID != 1 {
		t.Fatalf("retained request anonymization = (%d, %v), want one opaque retained row", ownerID, err)
	}
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM privacy_subjects WHERE user_id = ?", user.ID).Scan(&subjectMappings); err != nil || subjectMappings != 0 {
		t.Fatalf("deleted subject mapping count = (%d, %v), want zero", subjectMappings, err)
	}
	var activityRows int
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM user_activity WHERE user_id = ?", user.ID).Scan(&activityRows); err != nil || activityRows != 0 {
		t.Fatalf("registered user activity rows = (%d, %v), want zero", activityRows, err)
	}
	var auditRows int
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM audit_log WHERE user_id = ?", user.ID).Scan(&auditRows); err != nil || auditRows != 0 {
		t.Fatalf("audit mirror rows for deleted user = (%d, %v), want zero", auditRows, err)
	}
}

func TestPrivacyDeletionQueuesAndRemovesRegisteredAvatarFiles(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "privacy-avatar-delete", Email: "privacy-avatar-delete@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	avatarDir := filepath.Join(paths.DataDir(), "uploads", "avatars")
	if err := os.MkdirAll(avatarDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := srv.saveAvatarSetting(ctx, user.ID, "upload", ""); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"original", "256", "128", "64", "32"} {
		path := filepath.Join(avatarDir, avatarFileName(user.ID, variant))
		if err := os.WriteFile(path, []byte("avatar"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	requestID, err := srv.createUserDataRequest(httptest.NewRequest(http.MethodPost, "/users/data/delete", nil), user.ID, "deletion")
	if err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().UTC().Add(-25 * time.Hour).Unix()
	if _, err := srv.db.Exec(ctx, "UPDATE privacy_requests SET created_at = ?, run_after = ?, updated_at = ? WHERE id = ?", cutoff, cutoff, cutoff, requestID); err != nil {
		t.Fatal(err)
	}
	if err := srv.ScheduledUserDataRequests(ctx); err != nil {
		t.Fatalf("process deletion request: %v", err)
	}
	for _, variant := range []string{"original", "256", "128", "64", "32"} {
		path := filepath.Join(avatarDir, avatarFileName(user.ID, variant))
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("avatar variant %q remains after deletion: %v", variant, err)
		}
	}
	var status string
	if err := srv.db.QueryRow(ctx, "SELECT status FROM privacy_requests WHERE id = ?", requestID).Scan(&status); err != nil || status != "completed" {
		t.Fatalf("deletion status = (%q, %v), want completed", status, err)
	}
	var pending int
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM privacy_cleanup_outbox WHERE request_id = ?", requestID).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("pending cleanup count = (%d, %v), want zero", pending, err)
	}
}

func TestPrivacyDeletionQueuesAndRemovesOwnedArtifactObjects(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "privacy-artifact-delete", Email: "privacy-artifact-delete@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	projectResult, err := srv.db.Exec(ctx, "INSERT INTO projects (user_id, name, repository_url, branch, auto_detect, storage_connection_id) VALUES (?, ?, ?, ?, ?, ?)", user.ID, "privacy-artifact", "https://example.test/repository.git", "main", true, "")
	if err != nil {
		t.Fatalf("create artifact owner project: %v", err)
	}
	projectID, err := projectResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	buildResult, err := srv.db.Exec(ctx, "INSERT INTO builds (project_id, build_number, status, trigger, branch, repository_url) VALUES (?, ?, ?, ?, ?, ?)", projectID, 1, "success", "manual", "main", "https://example.test/repository.git")
	if err != nil {
		t.Fatalf("create artifact owner build: %v", err)
	}
	buildID, err := buildResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	storagePath := "build-" + strconv.FormatInt(buildID, 10) + "/privacy.bin"
	storage := artifacts.NewLocalStorage(filepath.Join(paths.DataDir(), "artifacts"))
	if err := storage.Store(ctx, storagePath, []byte("private build artifact")); err != nil {
		t.Fatalf("store local build artifact: %v", err)
	}
	if _, err := srv.db.Exec(ctx, "INSERT INTO artifacts (build_id, name, path, size, content_type, hash, storage_type, storage_path, storage_connection_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", buildID, "privacy.bin", storagePath, 22, "application/octet-stream", "artifact-hash", "local", storagePath, ""); err != nil {
		t.Fatalf("register local build artifact: %v", err)
	}
	requestID, err := srv.createUserDataRequest(httptest.NewRequest(http.MethodPost, "/users/data/delete", nil), user.ID, "deletion")
	if err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().UTC().Add(-25 * time.Hour).Unix()
	if _, err := srv.db.Exec(ctx, "UPDATE privacy_requests SET created_at = ?, run_after = ?, updated_at = ? WHERE id = ?", cutoff, cutoff, cutoff, requestID); err != nil {
		t.Fatal(err)
	}
	if err := srv.ScheduledUserDataRequests(ctx); err != nil {
		t.Fatalf("process artifact deletion request: %v", err)
	}
	if exists, err := storage.Exists(ctx, storagePath); err != nil || exists {
		t.Fatalf("artifact remains after deletion = (%t, %v), want absent", exists, err)
	}
	var artifactRows, pending int
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM artifacts WHERE build_id = ?", buildID).Scan(&artifactRows); err != nil || artifactRows != 0 {
		t.Fatalf("owned artifact records = (%d, %v), want zero", artifactRows, err)
	}
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM privacy_cleanup_outbox WHERE request_id = ?", requestID).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("artifact cleanup outbox rows = (%d, %v), want zero", pending, err)
	}
}

func TestUserExportBuildInventoryHasNoArbitraryLimit(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "privacy-build-inventory", Email: "privacy-build-inventory@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	projectResult, err := srv.db.Exec(ctx, "INSERT INTO projects (user_id, name, repository_url, branch, auto_detect) VALUES (?, ?, ?, ?, ?)", user.ID, "large-build-inventory", "https://example.test/repository.git", "main", true)
	if err != nil {
		t.Fatal(err)
	}
	projectID, err := projectResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.db.WriteForTable(ctx, "builds", func(tx *sql.Tx) error {
		insert, err := tx.PrepareContext(ctx, "INSERT INTO builds (project_id, build_number, status, trigger, commit_sha, branch, repository_url, log_path) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
		if err != nil {
			return err
		}
		defer func() { _ = insert.Close() }()
		for number := 1; number <= 10001; number++ {
			if _, err := insert.ExecContext(ctx, projectID, number, "success", "manual", "", "main", "https://example.test/repository.git", ""); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("create large owned build inventory: %v", err)
	}
	builds, err := srv.buildService.ListByProject(ctx, int(projectID), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(builds) != 10001 {
		t.Fatalf("unbounded export build inventory contains %d records, want 10001", len(builds))
	}
}

func TestPrivacyRequestsUseOpaqueSubjectAndDeduplicateActiveKind(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{Username: "privacy-subject", Email: "privacy-subject@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/users/data/export", nil)
	first, err := srv.createUserDataRequest(request, user.ID, "export")
	if err != nil {
		t.Fatal(err)
	}
	second, err := srv.createUserDataRequest(request, user.ID, "export")
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("active export request IDs = %q and %q, want same request", first, second)
	}
	var subjectRef, activeKey, kind string
	var mappingCount, requestCount int
	if err := srv.db.QueryRow(ctx, "SELECT subject_ref, active_key, kind FROM privacy_requests WHERE id = ?", first).Scan(&subjectRef, &activeKey, &kind); err != nil {
		t.Fatal(err)
	}
	if subjectRef == "" || subjectRef == user.Email || activeKey != subjectRef+":export" || kind != "export" {
		t.Fatalf("privacy request identity = (%q, %q, %q), want opaque subject and active export key", subjectRef, activeKey, kind)
	}
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM privacy_subjects WHERE user_id = ? AND subject_ref = ?", user.ID, subjectRef).Scan(&mappingCount); err != nil || mappingCount != 1 {
		t.Fatalf("privacy subject mapping count = (%d, %v), want one", mappingCount, err)
	}
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM privacy_requests WHERE user_id = ? AND kind = 'export' AND status IN ('queued', 'processing', 'ready')", user.ID).Scan(&requestCount); err != nil || requestCount != 1 {
		t.Fatalf("active export count = (%d, %v), want one", requestCount, err)
	}
}

func TestDeletionStatusCapabilityIsConsumedOnce(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{Username: "status-capability", Email: "status-capability@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/users/data/delete", nil)
	requestID, capability, err := srv.createUserDataRequestWithStatus(request, user.ID, "deletion")
	if err != nil || requestID == "" || capability == "" {
		t.Fatalf("create deletion status capability = (%q, %q, %v)", requestID, capability, err)
	}
	if _, err := srv.db.Exec(ctx, "UPDATE privacy_requests SET status = 'completed', active_key = subject_ref || ':delete:' || id, status_expires_at = ? WHERE id = ?", time.Now().UTC().Add(30*24*time.Hour).Unix(), requestID); err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRequest(http.MethodGet, "/users/data/requests/"+requestID+"/status", nil)
	get.SetPathValue("request_id", requestID)
	getResponse := httptest.NewRecorder()
	srv.handleUserDataRequestStatusCapability(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `name="status_capability"`) {
		t.Fatalf("status capability prompt = %d %s", getResponse.Code, getResponse.Body.String())
	}
	csrf, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	post := func() *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {csrf}, "status_capability": {capability}}
		req := httptest.NewRequest(http.MethodPost, "/users/data/requests/"+requestID+"/status", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetPathValue("request_id", requestID)
		req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		response := httptest.NewRecorder()
		srv.handleUserDataRequestStatusCapability(response, req)
		return response
	}
	first := post()
	if first.Code != http.StatusOK || !strings.Contains(strings.ToLower(first.Body.String()), "completed") {
		t.Fatalf("first capability use = %d %s", first.Code, first.Body.String())
	}
	second := post()
	if second.Code != http.StatusBadRequest || !strings.Contains(second.Body.String(), "already used") {
		t.Fatalf("replayed capability use = %d %s", second.Code, second.Body.String())
	}
}

func TestScheduledUserDataExportsEncryptAndExpireAfterSevenDays(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "privacy-export", Email: "privacy-export@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.db.Exec(ctx, "INSERT INTO user_activity (user_id, event_type, created_at, result) VALUES (?, ?, ?, ?)", user.ID, "login", time.Now().UTC().Unix(), "success"); err != nil {
		t.Fatalf("seed user activity: %v", err)
	}
	if _, err := srv.db.Exec(ctx, "INSERT INTO user_consents (id, user_id, category, granted, policy_version, source, occurred_at) VALUES (?, ?, 'preferences', 1, ?, 'account_update', ?)", "export-consent", user.ID, "privacy-test-v1", time.Now().UTC()); err != nil {
		t.Fatalf("seed consent history: %v", err)
	}
	activityDate := time.Now().UTC().Format("2006-01-02")
	if _, err := srv.db.Exec(ctx, "INSERT INTO user_api_daily_counts (user_id, activity_date, request_count) VALUES (?, ?, ?)", user.ID, activityDate, 7); err != nil {
		t.Fatalf("seed API daily count: %v", err)
	}
	avatarDir := filepath.Join(paths.DataDir(), "uploads", "avatars")
	if err := os.MkdirAll(avatarDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := srv.saveAvatarSetting(ctx, user.ID, "upload", ""); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"original", "256", "128", "64", "32"} {
		if err := os.WriteFile(filepath.Join(avatarDir, avatarFileName(user.ID, variant)), []byte("raster-avatar-"+variant), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	requestID, err := srv.createUserDataRequest(httptest.NewRequest("POST", "/", nil), user.ID, "export")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.ScheduledUserDataRequests(ctx); err != nil {
		t.Fatalf("process export request: %v", err)
	}
	var status string
	if err := srv.db.QueryRow(ctx, "SELECT status FROM privacy_requests WHERE id = ?", requestID).Scan(&status); err != nil || status != "ready" {
		t.Fatalf("export status = (%q, %v), want ready", status, err)
	}
	path := srv.userExportPath(requestID)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("export file mode = %o, want 600", info.Mode().Perm())
	}
	ciphertext, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ciphertext), user.Email) {
		t.Fatal("encrypted export contains the plaintext account email")
	}
	if !strings.HasPrefix(string(ciphertext), "enc:v1:") {
		t.Fatal("encrypted export is missing the versioned at-rest envelope")
	}
	if payload, err := srv.readUserExport(requestID, user.ID); err != nil || !strings.Contains(string(payload), user.Email) || !strings.Contains(string(payload), `"public_profile"`) || !strings.Contains(string(payload), `"projects"`) || !strings.Contains(string(payload), `"avatar_assets"`) || !strings.Contains(string(payload), `cmFzdGVyLWF2YXRhci1vcmlnaW5hbA==`) || !strings.Contains(string(payload), `"id":"export-consent"`) || !strings.Contains(string(payload), `"event_type":"login"`) || !strings.Contains(string(payload), `"activity_date":"`+activityDate+`"`) || !strings.Contains(string(payload), `"request_count":7`) || strings.Contains(string(payload), `"api_tokens"`) || strings.Contains(string(payload), `"audit_events"`) {
		t.Fatalf("decrypt export payload = (%s, %v)", payload, err)
	}
	cutoff := time.Now().UTC().Add(-8 * 24 * time.Hour).Unix()
	if _, err := srv.db.Exec(ctx, "UPDATE privacy_requests SET updated_at = ? WHERE id = ?", cutoff, requestID); err != nil {
		t.Fatal(err)
	}
	if err := srv.ScheduledUserDataRequests(ctx); err != nil {
		t.Fatalf("expire export: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expired export file stat error = %v, want not-exist", err)
	}
	if err := srv.db.QueryRow(ctx, "SELECT status FROM privacy_requests WHERE id = ?", requestID).Scan(&status); err != nil || status != "expired" {
		t.Fatalf("expired export status = (%q, %v), want expired", status, err)
	}
}

func TestPrivacyDeletionRetainsFailedExportCleanupUntilOutboxSucceeds(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "privacy-outbox-owner", Email: "privacy-outbox@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	exportID, err := srv.createUserDataRequest(httptest.NewRequest(http.MethodPost, "/users/data/export", nil), user.ID, "export")
	if err != nil {
		t.Fatal(err)
	}
	exportPath := srv.userExportPath(exportID)
	if err := os.MkdirAll(exportPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exportPath, "retained-until-cleanup"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.db.Exec(ctx, "UPDATE privacy_requests SET status = 'ready', file_path = ?, file_size = 1 WHERE id = ?", exportPath, exportID); err != nil {
		t.Fatal(err)
	}
	deleteID, err := srv.createUserDataRequest(httptest.NewRequest(http.MethodPost, "/users/data/delete", nil), user.ID, "delete")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.db.Exec(ctx, "UPDATE privacy_requests SET run_after = ? WHERE id = ?", time.Now().UTC().Unix()-1, deleteID); err != nil {
		t.Fatal(err)
	}
	if err := srv.ScheduledPrivacyRequestWorker(ctx); err != nil {
		t.Fatalf("run deletion with failing file cleanup: %v", err)
	}
	var status, errorCode string
	if err := srv.db.QueryRow(ctx, "SELECT status, COALESCE(error_code, '') FROM privacy_requests WHERE id = ?", deleteID).Scan(&status, &errorCode); err != nil || status != "processing" || errorCode != "cleanup_retry" {
		t.Fatalf("deletion after failed cleanup = (%q, %q, %v), want processing/cleanup_retry", status, errorCode, err)
	}
	var targetKind, target, action, referenceEnc string
	if err := srv.db.QueryRow(ctx, "SELECT target_kind, target, action, reference_enc FROM privacy_cleanup_outbox WHERE request_id = ?", deleteID).Scan(&targetKind, &target, &action, &referenceEnc); err != nil {
		t.Fatal(err)
	}
	if targetKind != "file" || target != "privacy_requests.file_path" || action != "delete-export-file" || referenceEnc == exportPath {
		t.Fatalf("privacy cleanup outbox row = (%q, %q, %q, %q)", targetKind, target, action, referenceEnc)
	}
	if _, err := srv.db.Exec(ctx, "UPDATE privacy_cleanup_outbox SET next_attempt_at = ? WHERE request_id = ?", time.Now().UTC().Unix()-1, deleteID); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(exportPath, "retained-until-cleanup")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(exportPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exportPath, []byte("encrypted export"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := srv.ScheduledPrivacyRequestWorker(ctx); err != nil {
		t.Fatalf("retry privacy cleanup: %v", err)
	}
	if err := srv.db.QueryRow(ctx, "SELECT status FROM privacy_requests WHERE id = ?", deleteID).Scan(&status); err != nil || status != "completed" {
		t.Fatalf("deletion after successful cleanup = (%q, %v), want completed", status, err)
	}
	var outboxCount int
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM privacy_cleanup_outbox WHERE request_id = ?", deleteID).Scan(&outboxCount); err != nil || outboxCount != 0 {
		t.Fatalf("privacy cleanup rows after success = (%d, %v), want 0", outboxCount, err)
	}
	if _, err := os.Stat(exportPath); !os.IsNotExist(err) {
		t.Fatalf("export file after cleanup = %v, want not-exist", err)
	}
}

func TestScheduledPrivacyCleanupPurgesModeratedUsersAfterThirtyDays(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{Username: "purge-after-thirty-days", Email: "purge@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.authManager.GenerateToken(user)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.db.Exec(ctx, "INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix) VALUES ('user', ?, 'cleanup-test', 'hash-value', 'usr_test')", user.ID); err != nil {
		t.Fatal(err)
	}
	requestID, err := srv.createUserDataRequest(httptest.NewRequest(http.MethodPost, "/users/data/export", nil), user.ID, "export")
	if err != nil {
		t.Fatal(err)
	}
	path := srv.userExportPath(requestID)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("encrypted export"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.userService.SoftDelete(ctx, user.ID, time.Now().UTC().Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := srv.ScheduledPrivacyRequestCleanup(ctx); err != nil {
		t.Fatalf("run privacy cleanup: %v", err)
	}
	if _, err := srv.userService.GetByID(ctx, user.ID); err == nil {
		t.Fatal("expired moderated account was not purged")
	}
	if _, err := srv.authManager.ValidateToken(token); err == nil {
		t.Fatal("purged account session remained valid")
	}
	var count int
	for _, query := range []string{"SELECT COUNT(*) FROM user_sessions WHERE user_id = ?", "SELECT COUNT(*) FROM tokens WHERE owner_type = 'user' AND owner_id = ?", "SELECT COUNT(*) FROM privacy_requests WHERE user_id = ?"} {
		if err := srv.db.QueryRow(ctx, query, user.ID).Scan(&count); err != nil || count != 0 {
			t.Fatalf("purged user cleanup query %q = (%d, %v)", query, count, err)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("purged export file stat error = %v, want not-exist", err)
	}
}
