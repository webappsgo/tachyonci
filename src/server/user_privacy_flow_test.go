package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/audit"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserPrivacyAPIExportConsentAndDeletionFlows(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), &audit.Config{Enabled: true})
	ctx := context.Background()
	user, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "privacy-owner", Email: "privacy@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	userContext := context.WithValue(ctx, users.UserContextKey, user)
	csrf, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	request := func(handler http.HandlerFunc, path, method, body string, withCSRF bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(userContext)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if withCSRF {
			req.Header.Set("X-CSRF-Token", csrf)
			req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		}
		response := httptest.NewRecorder()
		handler(response, req)
		return response
	}
	freshProof := func() {
		t.Helper()
		result := request(srv.handleUserReauthenticate, "/api/v1/users/reauthenticate", http.MethodPost, `{"password":"correct-horse-battery"}`, false)
		if result.Code != http.StatusOK {
			t.Fatalf("reauthenticate = %d %s", result.Code, result.Body.String())
		}
		var proofEnvelope struct {
			Data struct {
				Verified  bool   `json:"verified"`
				ExpiresAt string `json:"expires_at"`
			} `json:"data"`
		}
		if err := json.Unmarshal(result.Body.Bytes(), &proofEnvelope); err != nil || !proofEnvelope.Data.Verified || proofEnvelope.Data.ExpiresAt == "" {
			t.Fatalf("reauthentication response = %s (%v)", result.Body.String(), err)
		}
	}
	if page := request(srv.handleUserDataExportPage, "/users/data/export", http.MethodGet, "", false); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="password"`) {
		t.Fatalf("export form = %d %s", page.Code, page.Body.String())
	}
	if page := request(srv.handleUserDataDelete, "/users/data/delete", http.MethodGet, "", false); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="confirm" value="yes"`) {
		t.Fatalf("deletion form = %d %s", page.Code, page.Body.String())
	}

	if response := request(srv.handleUserDataExportAPI, "/api/v1/users/data/export", http.MethodGet, "", false); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("export wrong method = %d, want 405", response.Code)
	}
	if response := request(srv.handleUserDataExportAPI, "/api/v1/users/data/export", http.MethodPost, "", false); response.Code != http.StatusForbidden {
		t.Fatalf("export without CSRF = %d, want 403", response.Code)
	}
	freshProof()
	export := request(srv.handleUserDataExportAPI, "/api/v1/users/data/export", http.MethodPost, `{}`, true)
	if export.Code != http.StatusAccepted || !strings.Contains(export.Body.String(), "request_id") {
		t.Fatalf("create export = %d %s", export.Code, export.Body.String())
	}
	var envelope struct {
		Data struct {
			RequestID string `json:"request_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(export.Body.Bytes(), &envelope); err != nil || envelope.Data.RequestID == "" {
		t.Fatalf("export response = %q, %v", export.Body.String(), err)
	}
	if err := srv.ScheduledUserDataRequests(ctx); err != nil {
		t.Fatalf("process export request: %v", err)
	}
	if _, err := srv.userExportData(ctx, user); err != nil {
		t.Fatalf("assemble export data: %v", err)
	}
	downloadRequest := httptest.NewRequest(http.MethodGet, "/api/v1/users/data/export/"+envelope.Data.RequestID, nil).WithContext(userContext)
	downloadRequest.SetPathValue("id", envelope.Data.RequestID)
	download := httptest.NewRecorder()
	srv.handleUserDataExportDownload(download, downloadRequest)
	if download.Code != http.StatusOK || download.Header().Get("Content-Disposition") == "" || strings.Contains(download.Body.String(), user.APIToken) {
		t.Fatalf("download response = %d %q", download.Code, download.Body.String())
	}
	wrongOwner := *user
	wrongOwner.ID++
	foreignRequest := httptest.NewRequest(http.MethodGet, "/api/v1/users/data/export/"+envelope.Data.RequestID, nil).WithContext(context.WithValue(ctx, users.UserContextKey, &wrongOwner))
	foreignRequest.SetPathValue("id", envelope.Data.RequestID)
	foreign := httptest.NewRecorder()
	srv.handleUserDataExportDownload(foreign, foreignRequest)
	if foreign.Code != http.StatusNotFound {
		t.Fatalf("foreign export download = %d, want 404", foreign.Code)
	}

	if response := request(srv.handleUserConsents, "/api/v1/users/consents", http.MethodPatch, `{"essential":false}`, true); response.Code != http.StatusBadRequest {
		t.Fatalf("disable essential cookies = %d, want 400", response.Code)
	}
	consent := request(srv.handleUserConsents, "/api/v1/users/consents", http.MethodPatch, `{"consents":{"preferences":true,"analytics":true}}`, true)
	if consent.Code != http.StatusOK {
		t.Fatalf("save consent = %d %s", consent.Code, consent.Body.String())
	}
	importedValue, err := json.Marshal(consentState{Essential: true, Preferences: false, Analytics: true, Timestamp: 1_800_000_000})
	if err != nil {
		t.Fatal(err)
	}
	importRequest := `{"cookie_consent":"` + url.PathEscape(string(importedValue)) + `"}`
	imported := request(srv.handleUserConsentsImport, "/api/v1/users/consents/import", http.MethodPost, importRequest, true)
	if imported.Code != http.StatusOK || !strings.Contains(imported.Body.String(), `"user_import"`) {
		t.Fatalf("import consent history = %d %s", imported.Code, imported.Body.String())
	}
	var consentCount int
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM user_consents WHERE user_id = ?", user.ID).Scan(&consentCount); err != nil || consentCount != 5 {
		t.Fatalf("append-only consent history count = %d, %v; want 5", consentCount, err)
	}
	invalidImport := request(srv.handleUserConsentsImport, "/api/v1/users/consents/import", http.MethodPost, `{"cookie_consent":"%7B%22essential%22%3Afalse%7D"}`, true)
	if invalidImport.Code != http.StatusBadRequest {
		t.Fatalf("invalid consent import = %d %s, want 400", invalidImport.Code, invalidImport.Body.String())
	}

	if response := request(srv.handleUserDataDelete, "/api/v1/users/data/delete", http.MethodPost, `{"confirm":false}`, true); response.Code != http.StatusBadRequest {
		t.Fatalf("unconfirmed deletion = %d, want 400", response.Code)
	}
	if response := request(srv.handleUserDataDelete, "/api/v1/users/data/delete", http.MethodPost, `{"confirm":true,"password":"wrong-password"}`, true); response.Code != http.StatusBadRequest {
		t.Fatalf("deletion with an unsupported inline password = %d, want 400", response.Code)
	}
	if response := request(srv.handleUserDataDelete, "/api/v1/users/data/delete", http.MethodPost, `{"confirm":true}`, true); response.Code != http.StatusUnauthorized {
		t.Fatalf("deletion without a fresh reauthentication proof = %d, want 401", response.Code)
	}
	freshProof()
	deletion := request(srv.handleUserDataDelete, "/api/v1/users/data/delete", http.MethodPost, `{"confirm":true}`, true)
	if deletion.Code != http.StatusAccepted {
		t.Fatalf("request account deletion = %d %s", deletion.Code, deletion.Body.String())
	}
	var deletionEnvelope struct {
		Data struct {
			RequestID string `json:"request_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(deletion.Body.Bytes(), &deletionEnvelope); err != nil || deletionEnvelope.Data.RequestID == "" {
		t.Fatalf("deletion request response = %q, %v", deletion.Body.String(), err)
	}
	stateRequest := httptest.NewRequest(http.MethodGet, "/api/v1/users/data/requests/"+deletionEnvelope.Data.RequestID, nil).WithContext(userContext)
	stateRequest.SetPathValue("request_id", deletionEnvelope.Data.RequestID)
	state := httptest.NewRecorder()
	srv.handleUserDataRequestState(state, stateRequest)
	if state.Code != http.StatusOK || !strings.Contains(state.Body.String(), `"status":"queued"`) {
		t.Fatalf("deletion request state = %d %s", state.Code, state.Body.String())
	}
	freshProof()
	cancelRequest := httptest.NewRequest(http.MethodPost, "/api/v1/users/data/delete/"+deletionEnvelope.Data.RequestID+"/cancel", strings.NewReader(`{}`)).WithContext(userContext)
	cancelRequest.SetPathValue("request_id", deletionEnvelope.Data.RequestID)
	cancelRequest.Header.Set("Content-Type", "application/json")
	cancelRequest.Header.Set("X-CSRF-Token", csrf)
	cancelRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	cancelled := httptest.NewRecorder()
	srv.handleUserDataDeleteCancel(cancelled, cancelRequest)
	if cancelled.Code != http.StatusOK || !strings.Contains(cancelled.Body.String(), `"status":"cancelled"`) {
		t.Fatalf("cancel deletion request = %d %s", cancelled.Code, cancelled.Body.String())
	}
}
