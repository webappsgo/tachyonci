package notification

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	users "github.com/webappsgo/tachyonci/src/user"
)

func TestNotificationHandlerRequiresUserAndValidConfig(t *testing.T) {
	service, _ := newNotificationTestService()
	handler := NewHandler(service)
	unauthorized := httptest.NewRecorder()
	handler.ListConfigs(unauthorized, httptest.NewRequest(http.MethodGet, "/api/v1/notifications", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("ListConfigs(no user) status = %d", unauthorized.Code)
	}
	for _, tc := range []struct {
		body string
		want int
	}{
		{"{", http.StatusBadRequest},
		{`{"type":"webhook"}`, http.StatusBadRequest},
		{`{"name":"build alerts"}`, http.StatusBadRequest},
	} {
		req := notificationRequest(http.MethodPost, "/api/v1/notifications", tc.body, "7")
		rec := httptest.NewRecorder()
		handler.CreateConfig(rec, req)
		if rec.Code != tc.want {
			t.Errorf("CreateConfig(%s) status = %d, want %d", tc.body, rec.Code, tc.want)
		}
	}
	req := notificationRequest(http.MethodPost, "/api/v1/notifications", `{"name":"build alerts","type":"webhook","enabled":true}`, "7")
	rec := httptest.NewRecorder()
	handler.CreateConfig(rec, req)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"user_id":7`) || !strings.Contains(rec.Body.String(), `"events":["build.success","build.failure"]`) {
		t.Fatalf("CreateConfig(valid) = %d %s", rec.Code, rec.Body.String())
	}
}

func TestNotificationConfigRequiresProjectOwnership(t *testing.T) {
	service, _ := newNotificationTestService()
	handler := NewHandler(service)
	handler.SetProjectAuthorizer(func(_ context.Context, projectID, userID int) bool {
		return projectID == 42 && userID == 7
	})
	request := notificationRequest(http.MethodPost, "/api/v1/notifications", `{"name":"project alerts","type":"webhook","project_id":43}`, "7")
	response := httptest.NewRecorder()
	handler.CreateConfig(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("cross-owner project config create status = %d, want 404", response.Code)
	}
	request = notificationRequest(http.MethodPost, "/api/v1/notifications", `{"name":"project alerts","type":"webhook","project_id":42}`, "7")
	response = httptest.NewRecorder()
	handler.CreateConfig(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"project_id":42`) {
		t.Fatalf("owned project config create = %d %s", response.Code, response.Body.String())
	}
}

func TestNotificationIDExtractionUsesConfiguredAPIVersion(t *testing.T) {
	service, _ := newNotificationTestService()
	handler := NewHandler(service, "v7")
	if got, err := extractIDFromPath("/api/v7/notifications/42", handler.configPathPrefix()); err != nil || got != 42 {
		t.Fatalf("configured API version extraction = (%d, %v), want (42, nil)", got, err)
	}
}

func TestNotificationHandlerRejectsMalformedConfigIDs(t *testing.T) {
	service, _ := newNotificationTestService()
	handler := NewHandler(service)
	for _, call := range []func(http.ResponseWriter, *http.Request){handler.GetConfig, handler.UpdateConfig, handler.DeleteConfig} {
		req := notificationRequest(http.MethodGet, "/api/v1/notifications/not-an-id", `{}`, "1")
		rec := httptest.NewRecorder()
		call(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("malformed config ID status = %d, want 400", rec.Code)
		}
	}
}

type notificationHandlerRepository struct {
	configs    map[int]*NotificationConfig
	project    []*NotificationConfig
	logs       []*NotificationLog
	getErr     error
	projectErr error
	logsErr    error
	updateErr  error
	deleteErr  error
	updated    *NotificationConfig
	deletedID  int
	logged     chan *NotificationLog
}

func (r *notificationHandlerRepository) CreateConfig(_ context.Context, config *NotificationConfig) error {
	if r.configs == nil {
		r.configs = make(map[int]*NotificationConfig)
	}
	config.ID = len(r.configs) + 1
	r.configs[config.ID] = config
	return nil
}

func (r *notificationHandlerRepository) GetConfig(_ context.Context, id int) (*NotificationConfig, error) {
	if r.getErr != nil {
		return nil, r.getErr
	}
	config, ok := r.configs[id]
	if !ok {
		return nil, ErrConfigNotFound
	}
	return config, nil
}

func (r *notificationHandlerRepository) GetConfigsByUser(context.Context, int) ([]*NotificationConfig, error) {
	return nil, nil
}

func (r *notificationHandlerRepository) GetConfigsByProject(context.Context, int) ([]*NotificationConfig, error) {
	return r.project, r.projectErr
}

func (r *notificationHandlerRepository) UpdateConfig(_ context.Context, config *NotificationConfig) error {
	if r.updateErr != nil {
		return r.updateErr
	}
	r.updated = config
	r.configs[config.ID] = config
	return nil
}

func (r *notificationHandlerRepository) DeleteConfig(_ context.Context, id int) error {
	if r.deleteErr != nil {
		return r.deleteErr
	}
	r.deletedID = id
	delete(r.configs, id)
	return nil
}

func (r *notificationHandlerRepository) LogNotification(_ context.Context, entry *NotificationLog) error {
	if r.logged != nil {
		r.logged <- entry
	}
	return nil
}

func (r *notificationHandlerRepository) GetNotificationLogs(context.Context, int) ([]*NotificationLog, error) {
	return r.logs, r.logsErr
}

func newNotificationHandlerForTest(t *testing.T, repo *notificationHandlerRepository) *Handler {
	t.Helper()
	service, _ := newNotificationTestService()
	service.repo = repo
	return NewHandler(service)
}

func notificationRequest(method, path, body string, userID string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if userID != "" {
		id, err := strconv.Atoi(userID)
		if err != nil {
			panic("invalid notification test user ID")
		}
		req = req.WithContext(context.WithValue(req.Context(), users.UserContextKey, &users.User{ID: id}))
	}
	return req
}

func TestNotificationHandlersRejectSpoofedUserIDHeader(t *testing.T) {
	handler := newNotificationHandlerForTest(t, &notificationHandlerRepository{configs: map[int]*NotificationConfig{
		1: {ID: 1, UserID: 1},
	}})
	for _, tc := range []struct {
		name string
		call func(http.ResponseWriter, *http.Request)
		path string
	}{
		{name: "list", call: handler.ListConfigs, path: "/api/v1/notifications"},
		{name: "get", call: handler.GetConfig, path: "/api/v1/notifications/1"},
		{name: "update", call: handler.UpdateConfig, path: "/api/v1/notifications/1"},
		{name: "delete", call: handler.DeleteConfig, path: "/api/v1/notifications/1"},
		{name: "project", call: handler.GetProjectConfigs, path: "/api/v1/projects/1/notifications"},
		{name: "build logs", call: handler.GetBuildLogs, path: "/api/v1/builds/1/notifications"},
		{name: "test", call: handler.TestConfig, path: "/api/v1/notifications/1/test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, tc.path, strings.NewReader(`{}`))
			request.Header.Set("X-User-ID", "1")
			response := httptest.NewRecorder()
			tc.call(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("handler accepted spoofed user ID: status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestNotificationHandlerGetUpdateAndDeleteRespectOwnership(t *testing.T) {
	repo := &notificationHandlerRepository{configs: map[int]*NotificationConfig{
		1: {ID: 1, UserID: 7, Name: "owned", Type: NotificationTypeWebhook, Config: map[string]string{"url": "https://one.example"}},
		2: {ID: 2, UserID: 8, Name: "other user's secret", Type: NotificationTypeWebhook, Config: map[string]string{"url": "https://secret.example"}},
	}}
	handler := newNotificationHandlerForTest(t, repo)

	for _, tc := range []struct {
		name string
		call func(http.ResponseWriter, *http.Request)
		want int
	}{
		{"get owner", handler.GetConfig, http.StatusOK},
		{"get another user's config", handler.GetConfig, http.StatusNotFound},
		{"update another user's config", handler.UpdateConfig, http.StatusNotFound},
		{"delete another user's config", handler.DeleteConfig, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := "/api/v1/notifications/1"
			body := `{"name":"changed"}`
			userID := "7"
			if strings.Contains(tc.name, "another") {
				path = "/api/v1/notifications/2"
				userID = "7"
			}
			method := http.MethodGet
			if strings.HasPrefix(tc.name, "update") {
				method = http.MethodPut
			} else if strings.HasPrefix(tc.name, "delete") {
				method = http.MethodDelete
			}
			recorder := httptest.NewRecorder()
			tc.call(recorder, notificationRequest(method, path, body, userID))
			if recorder.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%s", recorder.Code, tc.want, recorder.Body.String())
			}
			if strings.Contains(tc.name, "another user's") {
				missing := httptest.NewRecorder()
				missingPath := "/api/v1/notifications/999999"
				missingRequest := notificationRequest(method, missingPath, body, userID)
				target := tc.call
				target(missing, missingRequest)
				if recorder.Code != missing.Code || recorder.Body.String() != missing.Body.String() {
					t.Fatalf("missing and inaccessible notification responses differ: missing=(%d,%q), inaccessible=(%d,%q)", missing.Code, missing.Body.String(), recorder.Code, recorder.Body.String())
				}
			}
			if tc.want == http.StatusNotFound && strings.Contains(recorder.Body.String(), "secret.example") {
				t.Fatal("another user's credential was returned")
			}
		})
	}

	recorder := httptest.NewRecorder()
	handler.GetConfig(recorder, notificationRequest(http.MethodGet, "/api/v1/notifications/1", "", "7"))
	if recorder.Header().Get("Content-Type") != "application/json" || !strings.Contains(recorder.Body.String(), `"name":"owned"`) || !strings.Contains(recorder.Body.String(), `"url":"xxxxx"`) || strings.Contains(recorder.Body.String(), "https://one.example") {
		t.Fatalf("owner read response = %d %s", recorder.Code, recorder.Body.String())
	}

	recorder = httptest.NewRecorder()
	handler.UpdateConfig(recorder, notificationRequest(http.MethodPut, "/api/v1/notifications/1", `{"name":"renamed","type":"webhook"}`, "7"))
	if recorder.Code != http.StatusOK || repo.updated == nil || repo.updated.ID != 1 || repo.updated.UserID != 7 || repo.updated.Name != "renamed" || repo.updated.Config["url"] != "https://one.example" {
		t.Fatalf("owner update = %d %+v %s", recorder.Code, repo.updated, recorder.Body.String())
	}

	recorder = httptest.NewRecorder()
	handler.DeleteConfig(recorder, notificationRequest(http.MethodDelete, "/api/v1/notifications/1", "", "7"))
	if recorder.Code != http.StatusNoContent || repo.deletedID != 1 {
		t.Fatalf("owner delete = %d, deleted ID %d", recorder.Code, repo.deletedID)
	}
}

func TestNotificationHandlerMutationAndLookupFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		call string
		body string
		repo *notificationHandlerRepository
		want int
	}{
		{name: "missing get", call: "get", repo: &notificationHandlerRepository{configs: map[int]*NotificationConfig{}}, want: http.StatusNotFound},
		{name: "get dependency error", call: "get", repo: &notificationHandlerRepository{getErr: errors.New("database unavailable")}, want: http.StatusInternalServerError},
		{name: "update malformed JSON", call: "update", body: "{", repo: &notificationHandlerRepository{configs: map[int]*NotificationConfig{1: {ID: 1, UserID: 4}}}, want: http.StatusBadRequest},
		{name: "update dependency error", call: "update", body: `{"name":"next"}`, repo: &notificationHandlerRepository{configs: map[int]*NotificationConfig{1: {ID: 1, UserID: 4}}, updateErr: errors.New("database unavailable")}, want: http.StatusInternalServerError},
		{name: "delete dependency error", call: "delete", repo: &notificationHandlerRepository{configs: map[int]*NotificationConfig{1: {ID: 1, UserID: 4}}, deleteErr: errors.New("database unavailable")}, want: http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := newNotificationHandlerForTest(t, tc.repo)
			request := notificationRequest(http.MethodGet, "/api/v1/notifications/1", tc.body, "4")
			switch tc.call {
			case "update":
				request.Method = http.MethodPut
			case "delete":
				request.Method = http.MethodDelete
			}
			recorder := httptest.NewRecorder()
			switch tc.call {
			case "get":
				handler.GetConfig(recorder, request)
			case "update":
				handler.UpdateConfig(recorder, request)
			case "delete":
				handler.DeleteConfig(recorder, request)
			}
			if recorder.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%s", recorder.Code, tc.want, recorder.Body.String())
			}
		})
	}
	unauthorized := httptest.NewRecorder()
	newNotificationHandlerForTest(t, &notificationHandlerRepository{}).UpdateConfig(unauthorized, notificationRequest(http.MethodPut, "/api/v1/notifications/1", `{}`, ""))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("UpdateConfig without caller status = %d", unauthorized.Code)
	}
}

func TestNotificationMetadataHandlersReturnJSON(t *testing.T) {
	handler := newNotificationHandlerForTest(t, &notificationHandlerRepository{})
	for _, tc := range []struct {
		name string
		call func(http.ResponseWriter, *http.Request)
		key  string
		want string
	}{
		{"types", handler.GetSupportedTypes, `"types"`, `"id":"webhook"`},
		{"events", handler.GetEventTypes, `"events"`, `"id":"build.success"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			tc.call(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/notifications/"+tc.name, nil))
			if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != "application/json" || !strings.Contains(recorder.Body.String(), tc.key) || !strings.Contains(recorder.Body.String(), tc.want) {
				t.Fatalf("metadata response = %d %q %s", recorder.Code, recorder.Header().Get("Content-Type"), recorder.Body.String())
			}
			var decoded struct {
				OK   bool            `json:"ok"`
				Data json.RawMessage `json:"data"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &decoded); err != nil || !decoded.OK || len(decoded.Data) == 0 {
				t.Fatalf("metadata is not a single JSON object: %v; %s", err, recorder.Body.String())
			}
		})
	}
}

func TestNotificationTestEndpointRequiresCallerAndReturnsSendResult(t *testing.T) {
	repo := &notificationHandlerRepository{
		logged: make(chan *NotificationLog, 1),
		configs: map[int]*NotificationConfig{
			19: {ID: 19, UserID: 7, Type: NotificationTypeWebhook, Enabled: true, Events: []EventType{EventBuildSuccess}},
		},
	}
	handler := newNotificationHandlerForTest(t, repo)
	unauthorized := httptest.NewRecorder()
	handler.TestConfig(unauthorized, notificationRequest(http.MethodPost, "/api/v1/notifications/19/test", "", ""))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("TestConfig without caller status = %d", unauthorized.Code)
	}
	malformed := httptest.NewRecorder()
	handler.TestConfig(malformed, notificationRequest(http.MethodPost, "/api/v1/notifications/not-an-id/test", "", "7"))
	if malformed.Code != http.StatusBadRequest {
		t.Fatalf("TestConfig malformed ID status = %d", malformed.Code)
	}
	response := httptest.NewRecorder()
	handler.TestConfig(response, notificationRequest(http.MethodPost, "/api/v1/notifications/19/test", "", "7"))
	if response.Code != http.StatusOK {
		t.Fatalf("TestConfig status = %d, body=%s", response.Code, response.Body.String())
	}
	var result struct {
		OK   bool               `json:"ok"`
		Data NotificationResult `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || !result.OK {
		t.Fatal(err)
	}
	if !result.Data.Success || result.Data.ConfigID != 19 {
		t.Fatalf("TestConfig result = %+v", result.Data)
	}
	select {
	case logged := <-repo.logged:
		if logged.ConfigID != 19 || logged.Event != EventBuildSuccess || !logged.Success {
			t.Fatalf("test notification log = %+v", logged)
		}
	case <-time.After(time.Second):
		t.Fatal("TestConfig did not log the successful send")
	}
}

func TestNotificationTestEndpointHidesMissingAndForeignConfigs(t *testing.T) {
	repo := &notificationHandlerRepository{configs: map[int]*NotificationConfig{
		2: {ID: 2, UserID: 8, Type: NotificationTypeWebhook, Enabled: true},
	}}
	handler := newNotificationHandlerForTest(t, repo)
	for _, id := range []string{"1", "2"} {
		response := httptest.NewRecorder()
		handler.TestConfig(response, notificationRequest(http.MethodPost, "/api/v1/notifications/"+id+"/test", "", "7"))
		if response.Code != http.StatusNotFound {
			t.Errorf("test config %s status = %d, want 404", id, response.Code)
		}
	}
}

func TestProjectNotificationAndBuildLogHandlersFilterByOwner(t *testing.T) {
	repo := &notificationHandlerRepository{
		configs: map[int]*NotificationConfig{
			1: {ID: 1, UserID: 5, Name: "mine"},
			2: {ID: 2, UserID: 6, Name: "other"},
		},
		project: []*NotificationConfig{
			{ID: 1, UserID: 5, Name: "mine"},
			{ID: 2, UserID: 6, Name: "other"},
		},
		logs: []*NotificationLog{
			{ID: 1, ConfigID: 1, BuildID: 12, Event: EventBuildSuccess},
			{ID: 2, ConfigID: 2, BuildID: 12, Event: EventBuildFailure},
			{ID: 3, ConfigID: 1, BuildID: 12, Event: EventBuildStarted},
			{ID: 4, ConfigID: 99, BuildID: 12, Event: EventBuildFailure},
		},
	}
	handler := newNotificationHandlerForTest(t, repo)
	handler.SetProjectAuthorizer(func(_ context.Context, projectID, userID int) bool {
		return projectID == 3 && userID == 5
	})
	projectRecorder := httptest.NewRecorder()
	projectRequest := notificationRequest(http.MethodGet, "/api/v1/projects/3/notifications", "", "5")
	handler.GetProjectConfigs(projectRecorder, projectRequest)
	if projectRecorder.Code != http.StatusOK || strings.Contains(projectRecorder.Body.String(), `"name":"other"`) || !strings.Contains(projectRecorder.Body.String(), `"name":"mine"`) {
		t.Fatalf("project configs exposed wrong rows: %d %s", projectRecorder.Code, projectRecorder.Body.String())
	}

	logsRecorder := httptest.NewRecorder()
	logsRequest := notificationRequest(http.MethodGet, "/api/v1/builds/12/notifications", "", "5")
	handler.GetBuildLogs(logsRecorder, logsRequest)
	if logsRecorder.Code != http.StatusOK || strings.Contains(logsRecorder.Body.String(), `"id":2`) || strings.Contains(logsRecorder.Body.String(), `"id":4`) || strings.Count(logsRecorder.Body.String(), `"config_id":1`) != 2 {
		t.Fatalf("build logs did not enforce config ownership: %d %s", logsRecorder.Code, logsRecorder.Body.String())
	}
}
