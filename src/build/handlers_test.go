package build

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	projects "github.com/webappsgo/tachyonci/src/project"
	users "github.com/webappsgo/tachyonci/src/user"
)

func buildRequestWithUser(method, path string, body []byte, userID int) *http.Request {
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	if userID > 0 {
		request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, &users.User{ID: userID}))
	}
	return request
}

func TestBuildInvalidIDErrorUsesRequestLanguage(t *testing.T) {
	handler := &Handler{}
	request := buildRequestWithUser(http.MethodGet, "/api/v1/builds/not-a-number", nil, 1)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	handler.Get(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "L’identifiant de compilation est invalide.") {
		t.Fatalf("localized build ID response = %d %s", response.Code, response.Body.String())
	}
}

func TestBuildLogHandlerReturnsOnlyBoundedPrivateLogTail(t *testing.T) {
	service, db := newBuildTestService(t)
	logDir := t.TempDir()
	t.Setenv("LOG_DIR", logDir)
	handler := NewHandler(service, projects.NewService(db))
	build, err := service.Trigger(context.Background(), 1, &TriggerBuildRequest{})
	if err != nil {
		t.Fatal(err)
	}
	logPath, err := service.GetLogPath(context.Background(), build.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		t.Fatal(err)
	}
	contents := strings.Repeat("x", (1<<20)+8)
	if err := os.WriteFile(logPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	handler.GetLog(recorder, buildRequestWithUser(http.MethodGet, "/api/v1/builds/1/logs", nil, 1))
	if recorder.Code != http.StatusOK || recorder.Body.Len() != 1<<20 {
		t.Fatalf("log response = (%d, %d bytes), want (200, 1048576 bytes)", recorder.Code, recorder.Body.Len())
	}
	if recorder.Header().Get("Cache-Control") != "private, no-store" || recorder.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("log response security headers = %v", recorder.Header())
	}
}

func TestBuildHandlersEnforceProjectOwnershipAcrossLifecycle(t *testing.T) {
	service, db := newBuildTestService(t)
	logDir := t.TempDir()
	t.Setenv("LOG_DIR", logDir)
	handler := NewHandler(service, projects.NewService(db))

	unauthenticated := httptest.NewRecorder()
	handler.Trigger(unauthenticated, buildRequestWithUser(http.MethodPost, "/api/v1/projects/1/builds", nil, 0))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated trigger status = %d, want %d", unauthenticated.Code, http.StatusUnauthorized)
	}

	otherOwner := httptest.NewRecorder()
	handler.Trigger(otherOwner, buildRequestWithUser(http.MethodPost, "/api/v1/projects/1/builds", nil, 2))
	if otherOwner.Code != http.StatusNotFound {
		t.Fatalf("non-owner trigger status = %d, want %d", otherOwner.Code, http.StatusNotFound)
	}
	missingProject := httptest.NewRecorder()
	handler.Trigger(missingProject, buildRequestWithUser(http.MethodPost, "/api/v1/projects/999999/builds", nil, 2))
	if missingProject.Code != otherOwner.Code || missingProject.Body.String() != otherOwner.Body.String() {
		t.Fatalf("missing and inaccessible project trigger responses differ: missing=(%d,%q), inaccessible=(%d,%q)", missingProject.Code, missingProject.Body.String(), otherOwner.Code, otherOwner.Body.String())
	}

	created := httptest.NewRecorder()
	handler.Trigger(created, buildRequestWithUser(http.MethodPost, "/api/v1/projects/1/builds", []byte("{"), 1))
	if created.Code != http.StatusCreated {
		t.Fatalf("owner trigger status = %d, body = %s", created.Code, created.Body.String())
	}
	var response struct {
		OK   bool          `json:"ok"`
		Data BuildResponse `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !response.OK {
		t.Fatalf("trigger response = %s, want ok envelope", created.Body.String())
	}
	build := response.Data
	if build.ID == 0 || build.Branch != "main" {
		t.Fatalf("triggered build = %+v, want project defaults", build)
	}
	for _, forbidden := range []string{"repository_url", "container_image", "build_commands", "log_path", "artifacts"} {
		if bytes.Contains(created.Body.Bytes(), []byte(`"`+forbidden+`"`)) {
			t.Errorf("build response exposes internal field %q: %s", forbidden, created.Body.String())
		}
	}
	logPath, err := service.GetLogPath(context.Background(), build.ID)
	if err != nil || logPath != filepath.Join(logDir, "builds", "project-1", "build-1.log") {
		t.Fatalf("GetLogPath() = %q, %v", logPath, err)
	}

	for _, tc := range []struct {
		name   string
		handle func(http.ResponseWriter, *http.Request)
		path   string
		method string
		userID int
		want   int
	}{
		{name: "get build as owner", handle: handler.Get, path: "/api/v2/builds/" + strconv.Itoa(build.ID), method: http.MethodGet, userID: 1, want: http.StatusOK},
		{name: "get build as another user", handle: handler.Get, path: "/api/v1/builds/" + strconv.Itoa(build.ID), method: http.MethodGet, userID: 2, want: http.StatusNotFound},
		{name: "list project builds", handle: handler.ListByProject, path: "/api/v1/projects/1/builds?limit=5", method: http.MethodGet, userID: 1, want: http.StatusOK},
		{name: "project build statistics", handle: handler.GetStats, path: "/api/v1/projects/1/builds/stats", method: http.MethodGet, userID: 1, want: http.StatusOK},
		{name: "read absent log", handle: handler.GetLog, path: "/api/v1/builds/" + strconv.Itoa(build.ID) + "/logs", method: http.MethodGet, userID: 1, want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			tc.handle(recorder, buildRequestWithUser(tc.method, tc.path, nil, tc.userID))
			if recorder.Code != tc.want {
				t.Fatalf("handler status = %d, body = %s; want %d", recorder.Code, recorder.Body.String(), tc.want)
			}
			if tc.name == "read absent log" && recorder.Body.String() != "No build logs are available yet." {
				t.Fatalf("missing log response = %q", recorder.Body.String())
			}
		})
	}
	missingBuild := httptest.NewRecorder()
	handler.Get(missingBuild, buildRequestWithUser(http.MethodGet, "/api/v1/builds/999999", nil, 2))
	hiddenBuild := httptest.NewRecorder()
	handler.Get(hiddenBuild, buildRequestWithUser(http.MethodGet, "/api/v1/builds/"+strconv.Itoa(build.ID), nil, 2))
	if missingBuild.Code != hiddenBuild.Code || missingBuild.Body.String() != hiddenBuild.Body.String() {
		t.Fatalf("missing and inaccessible build responses differ: missing=(%d,%q), inaccessible=(%d,%q)", missingBuild.Code, missingBuild.Body.String(), hiddenBuild.Code, hiddenBuild.Body.String())
	}

	if err := service.Start(context.Background(), build.ID); err != nil {
		t.Fatal(err)
	}
	if err := service.Complete(context.Background(), build.ID, StatusSuccess); err != nil {
		t.Fatal(err)
	}
	restarted := httptest.NewRecorder()
	handler.Restart(restarted, buildRequestWithUser(http.MethodPost, "/api/v1/builds/"+strconv.Itoa(build.ID)+"/restart", nil, 1))
	if restarted.Code != http.StatusCreated {
		t.Fatalf("owner restart status = %d, body = %s", restarted.Code, restarted.Body.String())
	}

	unauthorizedCancel := httptest.NewRecorder()
	handler.Cancel(unauthorizedCancel, buildRequestWithUser(http.MethodPost, "/api/v1/builds/"+strconv.Itoa(build.ID)+"/cancel", nil, 2))
	if unauthorizedCancel.Code != http.StatusNotFound {
		t.Fatalf("non-owner cancel status = %d, want %d", unauthorizedCancel.Code, http.StatusNotFound)
	}
	missingCancel := httptest.NewRecorder()
	handler.Cancel(missingCancel, buildRequestWithUser(http.MethodPost, "/api/v1/builds/999999/cancel", nil, 2))
	if missingCancel.Code != unauthorizedCancel.Code || missingCancel.Body.String() != unauthorizedCancel.Body.String() {
		t.Fatalf("missing and inaccessible cancel responses differ: missing=(%d,%q), inaccessible=(%d,%q)", missingCancel.Code, missingCancel.Body.String(), unauthorizedCancel.Code, unauthorizedCancel.Body.String())
	}
}
