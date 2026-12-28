package notification

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type testNotificationRepository struct {
	logged         chan *NotificationLog
	projectConfigs []*NotificationConfig
}

func (r *testNotificationRepository) CreateConfig(context.Context, *NotificationConfig) error {
	return nil
}

func (r *testNotificationRepository) GetConfig(context.Context, int) (*NotificationConfig, error) {
	return nil, nil
}

func (r *testNotificationRepository) GetConfigsByUser(context.Context, int) ([]*NotificationConfig, error) {
	return nil, nil
}

func (r *testNotificationRepository) GetConfigsByProject(context.Context, int) ([]*NotificationConfig, error) {
	return r.projectConfigs, nil
}

func (r *testNotificationRepository) UpdateConfig(context.Context, *NotificationConfig) error {
	return nil
}

func (r *testNotificationRepository) DeleteConfig(context.Context, int) error { return nil }

func (r *testNotificationRepository) LogNotification(_ context.Context, entry *NotificationLog) error {
	r.logged <- entry
	return nil
}

func (r *testNotificationRepository) GetNotificationLogs(context.Context, int) ([]*NotificationLog, error) {
	return nil, nil
}

type testNotificationSender struct {
	err error
}

func (s testNotificationSender) Send(context.Context, *NotificationConfig, *NotificationData) error {
	return s.err
}
func (testNotificationSender) Type() NotificationType { return NotificationTypeWebhook }

func newNotificationTestService() (*Service, *testNotificationRepository) {
	repo := &testNotificationRepository{logged: make(chan *NotificationLog, 1)}
	service := &Service{repo: repo, senders: make(map[NotificationType]Sender), queue: make(chan *NotificationRequest, 1)}
	service.initTemplates()
	service.RegisterSender(testNotificationSender{})
	return service, repo
}

func TestSendNotificationAppliesEnableEventFilterAndSenderRules(t *testing.T) {
	service, repo := newNotificationTestService()
	ctx := context.Background()
	data := &NotificationData{Event: EventBuildSuccess, BuildID: 17, Status: "success", Branch: "main"}
	cases := []struct {
		name        string
		config      NotificationConfig
		wantSuccess bool
		wantError   string
	}{
		{"disabled", NotificationConfig{ID: 1, Type: NotificationTypeWebhook}, false, "notification disabled"},
		{"event does not match", NotificationConfig{ID: 2, Type: NotificationTypeWebhook, Enabled: true, Events: []EventType{EventBuildFailure}}, false, "event not in configured events"},
		{"filter does not match", NotificationConfig{ID: 3, Type: NotificationTypeWebhook, Enabled: true, Filter: `branch != "main"`}, false, "filter did not match"},
		{"unsupported channel", NotificationConfig{ID: 4, Type: NotificationTypeTeams, Enabled: true}, false, "no sender for type: teams"},
		{"success", NotificationConfig{ID: 5, Type: NotificationTypeWebhook, Enabled: true, Events: []EventType{EventBuildSuccess}, Filter: `status == "success"`}, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := service.SendNotification(ctx, &tc.config, data)
			if result.Success != tc.wantSuccess || result.Error != tc.wantError {
				t.Fatalf("SendNotification() = %+v", result)
			}
		})
	}
	select {
	case entry := <-repo.logged:
		if entry.ConfigID != 5 || entry.BuildID != data.BuildID || entry.Event != data.Event || !entry.Success {
			t.Fatalf("logged notification = %+v", entry)
		}
	case <-time.After(time.Second):
		t.Fatal("successful send did not write its notification log")
	}
}

func TestNotifyBuildIgnoresProjectConfigurationsOwnedByAnotherUser(t *testing.T) {
	service, repository := newNotificationTestService()
	repository.projectConfigs = []*NotificationConfig{
		{ID: 1, UserID: 8, ProjectID: intPointer(42), Type: NotificationTypeWebhook, Enabled: true, Events: []EventType{EventBuildSuccess}, Config: map[string]string{"url": "https://example.test/foreign"}},
		{ID: 2, UserID: 7, ProjectID: intPointer(42), Type: NotificationTypeWebhook, Enabled: true, Events: []EventType{EventBuildSuccess}, Config: map[string]string{"url": "https://example.test/owned"}},
	}
	results := service.NotifyBuild(context.Background(), 42, 7, &NotificationData{Event: EventBuildSuccess, BuildID: 1})
	if len(results) != 1 || results[0].ConfigID != 2 {
		t.Fatalf("NotifyBuild() results = %+v, want only owned config 2", results)
	}
}

func intPointer(value int) *int { return &value }

func TestNotificationFilterTemplatesAndSenderErrors(t *testing.T) {
	service, _ := newNotificationTestService()
	data := &NotificationData{Status: "failure", Branch: "release", ProjectName: "example", BuildNumber: 9}
	for _, tc := range []struct {
		filter string
		want   bool
	}{
		{`status == "success"`, false},
		{`status == "failure"`, true},
		{`branch == "main"`, false},
		{`branch != "main"`, true},
	} {
		got, err := service.evaluateFilter(tc.filter, data)
		if err != nil || got != tc.want {
			t.Errorf("evaluateFilter(%q) = (%t, %v), want (%t, nil)", tc.filter, got, err, tc.want)
		}
	}
	for _, filter := range []string{`metadata == "value"`, `status = "success"`, `branch == success`} {
		if got, err := service.evaluateFilter(filter, data); err == nil || got {
			t.Errorf("evaluateFilter(%q) = (%t, %v), want a rejected filter", filter, got, err)
		}
	}
	if got, err := service.evaluateFilter(`project_name == "example"`, data); err != nil || !got {
		t.Errorf("evaluateFilter(project_name) = (%t, %v), want true", got, err)
	}
	if !service.matchesEvent(nil, EventBuildFailure) || service.matchesEvent([]EventType{EventBuildSuccess}, EventBuildFailure) {
		t.Fatal("matchesEvent() did not honor an empty or explicit event list")
	}
	service.RegisterSender(testNotificationSender{err: errors.New("endpoint rejected request")})
	result := service.SendNotification(context.Background(), &NotificationConfig{ID: 9, Type: NotificationTypeWebhook, Enabled: true}, data)
	if result.Success || result.Error != "endpoint rejected request" {
		t.Fatalf("sender failure result = %+v", result)
	}
	rendered, err := service.RenderTemplate("email_subject", data)
	if err != nil || rendered == "" {
		t.Fatalf("RenderTemplate() = (%q, %v)", rendered, err)
	}
	custom, err := service.RenderCustomTemplate("{{.ProjectName}} #{{.BuildNumber}}", data)
	if err != nil || custom != "example #9" {
		t.Fatalf("RenderCustomTemplate() = (%q, %v)", custom, err)
	}
	if _, err := service.RenderTemplate("missing", data); err == nil {
		t.Fatal("RenderTemplate() accepted an unknown template")
	}
	if _, err := service.RenderCustomTemplate("{{", data); err == nil {
		t.Fatal("RenderCustomTemplate() accepted malformed template syntax")
	}
}

func TestBuildNotificationDataAndConfigJSON(t *testing.T) {
	started := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	data := BuildNotificationData(EventBuildSuccess, map[string]interface{}{
		"project_name": "site", "project_id": 3, "build_id": 8, "build_number": 11,
		"branch": "main", "commit": "123456789", "author": "dev", "status": "success",
		"duration": "1m", "started_at": started, "finished_at": started.Add(time.Minute),
		"url": "https://example.test/build/8", "logs_url": "https://example.test/build/8/log", "error": "",
		"build_id_wrong_type": "8",
	})
	if data.Event != EventBuildSuccess || data.ProjectName != "site" || data.ProjectID != 3 || data.BuildID != 8 || data.BuildNumber != 11 || data.CommitShort != "1234567" || !data.StartedAt.Equal(started) {
		t.Fatalf("BuildNotificationData() = %+v", data)
	}
	shortCommit := BuildNotificationData(EventBuildFailure, map[string]interface{}{"commit": "abc"})
	if shortCommit.CommitShort != "abc" || shortCommit.Metadata == nil {
		t.Fatalf("short commit/default metadata = %+v", shortCommit)
	}
	var config struct {
		Enabled bool   `json:"enabled"`
		Name    string `json:"name"`
	}
	if err := ParseConfigJSON(map[string]string{"enabled": "true", "name": "alerts"}, &config); err != nil || !config.Enabled || config.Name != "alerts" {
		t.Fatalf("ParseConfigJSON(valid) = %+v, %v", config, err)
	}
	if err := ParseConfigJSON(map[string]string{"enabled": "not-bool"}, &config); err == nil {
		t.Fatal("ParseConfigJSON() accepted invalid JSON value")
	}
}

func TestNotificationTemplateRenderErrorsAndCustomValues(t *testing.T) {
	service, _ := newNotificationTestService()
	data := &NotificationData{ProjectName: "site", BuildNumber: 4, Status: "success"}
	got, err := service.RenderTemplate("email_body", data)
	if err != nil || !strings.Contains(got, "site") || !strings.Contains(got, "Build success") {
		t.Fatalf("RenderTemplate() = %q, %v", got, err)
	}
	if _, err := service.RenderTemplate("missing", data); err == nil {
		t.Fatal("RenderTemplate() accepted an unknown template")
	}
	custom, err := service.RenderCustomTemplate("{{.ProjectName}} #{{.BuildNumber}}", data)
	if err != nil || custom != "site #4" {
		t.Fatalf("RenderCustomTemplate() = %q, %v", custom, err)
	}
	if _, err := service.RenderCustomTemplate("{{", data); err == nil {
		t.Fatal("RenderCustomTemplate() accepted malformed syntax")
	}
}
