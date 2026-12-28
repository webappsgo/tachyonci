package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	builds "github.com/webappsgo/tachyonci/src/build"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	projects "github.com/webappsgo/tachyonci/src/project"
)

func testWebhookHandler(t *testing.T, projectService *projects.Service, buildService *builds.Service, secret string) *Handler {
	t.Helper()
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return NewHandler(projectService, buildService, map[string]string{
		"github": secret, "gitlab": secret, "bitbucket": secret, "gitea": secret, "forgejo": secret,
	}, db)
}

func webhookRequest(method, target, body string) *http.Request {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
	}
	return request
}

func TestWebhookDeliveryPersistsBeforeProcessingAndSkipsDuplicates(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	handler := NewHandler(nil, nil, nil, db)
	var processed int
	process := func(w http.ResponseWriter, _ *http.Request) {
		processed++
		w.WriteHeader(http.StatusAccepted)
	}
	for i := 0; i < 2; i++ {
		request := webhookRequest(http.MethodPost, "/api/v1/webhooks/github", "{}")
		response := httptest.NewRecorder()
		handler.withDelivery(response, request, "github", "delivery-1", process)
		want := http.StatusAccepted
		if i == 1 {
			want = http.StatusOK
		}
		if response.Code != want {
			t.Fatalf("delivery %d status = %d, want %d", i+1, response.Code, want)
		}
	}
	if processed != 1 {
		t.Fatalf("processed count = %d, want one", processed)
	}
}

func TestWebhookQueueFailureRemovesDeliveryRecordAndReturnsRetryableStatus(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	handler := NewHandler(nil, nil, nil, db)
	request := webhookRequest(http.MethodPost, "/api/v1/webhooks/github", "{}")
	response := httptest.NewRecorder()
	handler.withDelivery(response, request, "github", "delivery-1", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Retry-After") != "60" {
		t.Fatalf("queue failure response = (%d, %q), want (503, 60)", response.Code, response.Header().Get("Retry-After"))
	}
	var count int
	if err := db.QueryRow(context.Background(), "SELECT COUNT(*) FROM webhook_deliveries WHERE provider = ? AND delivery_id = ?", "github", "delivery-1").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("queued delivery records after failure = %d, want zero", count)
	}
}

func TestCanonicalRepoURLMatchesProviderSpellings(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{" https://github.com/Owner/Repo.git ", "github.com/owner/repo"},
		{"https://git.example.test:8443/Owner/Repo.git?ref=main", "git.example.test/owner/repo"},
		{"git@github.com:Owner/Repo.git", "github.com/owner/repo"},
		{"ssh://git@git.example.test:2222/Owner/Repo.git#branch", "git.example.test/owner/repo"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := canonicalRepoURL(tc.input); got != tc.want {
			t.Errorf("canonicalRepoURL(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestBitbucketAndGiteaRejectUnsignedDeliveries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header string
		event  string
	}{
		{"bitbucket", "X-Event-Key", "repo:push"},
		{"gitea", "X-Gitea-Event", "push"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := webhookRequest(http.MethodPost, "/api/v1/webhooks/"+tc.name, `{}`)
			req.Header.Set(tc.header, tc.event)
			rec := httptest.NewRecorder()
			handler := testWebhookHandler(t, nil, nil, "secret")
			var auditedProvider, auditedReason string
			handler.SetRejectedDeliveryAuditor(func(_ context.Context, provider, reason string) {
				auditedProvider, auditedReason = provider, reason
			})
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("unsigned status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if rec.Body.Len() != 0 {
				t.Fatalf("unsigned response body = %q, want empty", rec.Body.String())
			}
			if auditedProvider != tc.name || auditedReason == "" {
				t.Fatalf("rejection audit = provider %q reason %q", auditedProvider, auditedReason)
			}
		})
	}
}

func TestVersionedWebhookPathMustMatchDetectedProvider(t *testing.T) {
	request := webhookRequest(http.MethodPost, "/api/v1/webhooks/gitlab", `{}`)
	request.Header.Set("X-GitHub-Event", "ping")
	response := httptest.NewRecorder()
	handler := testWebhookHandler(t, nil, nil, "secret")
	var auditedProvider, auditedReason string
	handler.SetRejectedDeliveryAuditor(func(_ context.Context, provider, reason string) {
		auditedProvider, auditedReason = provider, reason
	})
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("mismatched provider response = %d %q, want 404", response.Code, response.Body.String())
	}
	if auditedProvider != "gitlab" || auditedReason != "provider_mismatch" {
		t.Fatalf("rejection audit = provider %q reason %q", auditedProvider, auditedReason)
	}
}

func TestProviderSecretsCannotAuthenticateAnotherProvider(t *testing.T) {
	request := webhookRequest(http.MethodPost, "/api/v1/webhooks/gitlab", `{}`)
	request.Header.Set("X-GitLab-Event", "Push Hook")
	request.Header.Set("X-GitLab-Token", "github-only-secret")
	response := httptest.NewRecorder()
	handler := NewHandler(nil, nil, map[string]string{
		"github": "github-only-secret",
		"gitlab": "gitlab-only-secret",
	})
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || response.Body.Len() != 0 {
		t.Fatalf("cross-provider signature response = %d %q, want empty 401", response.Code, response.Body.String())
	}
}

func TestGitLabMergeRequestAndBitbucketPushTriggerBuilds(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(ctx, "INSERT INTO users(username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", "owner", "owner@example.test", "test-hash"); err != nil {
		t.Fatal(err)
	}
	projectService := projects.NewService(db)
	project, err := projectService.Create(ctx, 1, &projects.CreateProjectRequest{Name: "sample-project", RepositoryURL: "https://code.example.test/team/repo"})
	if err != nil {
		t.Fatal(err)
	}
	buildService := builds.NewService(db)
	handler := testWebhookHandler(t, projectService, buildService, "shared-secret")

	gitLabBody := `{"project":{"git_http_url":"https://code.example.test/team/repo.git"},"object_attributes":{"action":"open","iid":7,"title":"Add feature","source_branch":"feature","last_commit":{"id":"abc123"}}}`
	gitLab := webhookRequest(http.MethodPost, "/api/v1/webhooks/gitlab", gitLabBody)
	gitLab.Header.Set("X-GitLab-Event", "Merge Request Hook")
	gitLab.Header.Set("X-GitLab-Token", "shared-secret")
	gitLab.Header.Set("X-Gitlab-Event-UUID", "gitlab-delivery-1")
	gitLabResponse := httptest.NewRecorder()
	handler.ServeHTTP(gitLabResponse, gitLab)
	if gitLabResponse.Code != http.StatusAccepted {
		t.Fatalf("GitLab merge request status = %d, body=%q", gitLabResponse.Code, gitLabResponse.Body.String())
	}

	bitbucketBody := `{"repository":{"links":{"clone":[{"href":"https://code.example.test/team/repo.git"}]}},"push":{"changes":[{"new":{"type":"branch","name":"main"},"commits":[{"hash":"def456","message":"push commit"}]}]}}`
	mac := hmac.New(sha256.New, []byte("shared-secret"))
	_, _ = mac.Write([]byte(bitbucketBody))
	bitbucket := webhookRequest(http.MethodPost, "/api/v1/webhooks/bitbucket", bitbucketBody)
	bitbucket.Header.Set("X-Event-Key", "repo:push")
	bitbucket.Header.Set("X-Hub-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	bitbucket.Header.Set("X-Request-UUID", "bitbucket-delivery-1")
	bitbucketResponse := httptest.NewRecorder()
	handler.ServeHTTP(bitbucketResponse, bitbucket)
	if bitbucketResponse.Code != http.StatusAccepted {
		t.Fatalf("Bitbucket push status = %d, body=%q", bitbucketResponse.Code, bitbucketResponse.Body.String())
	}

	got, err := buildService.ListByProject(ctx, project.ID, 10)
	if err != nil || len(got) != 2 {
		t.Fatalf("ListByProject() = %d builds, %v; want 2", len(got), err)
	}
	if got[0].Trigger != builds.TriggerPR && got[1].Trigger != builds.TriggerPR {
		t.Fatalf("builds do not include a pull request trigger: %+v", got)
	}
	if got[0].Trigger != builds.TriggerPush && got[1].Trigger != builds.TriggerPush {
		t.Fatalf("builds do not include a push trigger: %+v", got)
	}
}

func TestGiteaSignedPushTriggersBuild(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(ctx, "INSERT INTO users(username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", "owner", "owner@example.test", "test-hash"); err != nil {
		t.Fatal(err)
	}
	projectService := projects.NewService(db)
	if _, err := projectService.Create(ctx, 1, &projects.CreateProjectRequest{Name: "sample-project", RepositoryURL: "https://code.example.test/team/repo"}); err != nil {
		t.Fatal(err)
	}
	buildService := builds.NewService(db)
	body := `{"ref":"refs/heads/main","repository":{"clone_url":"https://code.example.test/team/repo.git"},"head_commit":{"id":"abc123","message":"push"}}`
	mac := hmac.New(sha256.New, []byte("shared-secret"))
	_, _ = mac.Write([]byte(body))
	req := webhookRequest(http.MethodPost, "/api/v1/webhooks/gitea", body)
	req.Header.Set("X-Gitea-Event", "push")
	req.Header.Set("X-Gitea-Signature", hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("X-Gitea-Delivery", "gitea-delivery-1")
	rec := httptest.NewRecorder()
	testWebhookHandler(t, projectService, buildService, "shared-secret").ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("signed Gitea push status = %d, body=%q", rec.Code, rec.Body.String())
	}
}

func TestForgejoUsesItsOwnSignatureAndEventHeaders(t *testing.T) {
	secret := "forgejo-only-secret"
	body := `{}`
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(body))
	request := webhookRequest(http.MethodPost, "/api/v1/webhooks/forgejo", body)
	request.Header.Set("X-Forgejo-Event", "unsupported-event")
	request.Header.Set("X-Forgejo-Signature", hex.EncodeToString(mac.Sum(nil)))
	request.Header.Set("X-Forgejo-Delivery", "forgejo-delivery-1")
	response := httptest.NewRecorder()
	handler := testWebhookHandler(t, nil, nil, secret)
	handler.providerSecrets["gitea"] = "different-secret"
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "ignored") {
		t.Fatalf("valid Forgejo signature response = %d %q, want ignored event", response.Code, response.Body.String())
	}
}

func TestWebhookRequiresPOSTAndRejectsMissingOrInvalidGitHubSignature(t *testing.T) {
	handler := testWebhookHandler(t, nil, nil, "unit-test-secret")
	cases := []struct {
		name       string
		method     string
		event      string
		signature  string
		wantStatus int
	}{
		{"method", http.MethodGet, "", "", http.StatusMethodNotAllowed},
		{"missing signature", http.MethodPost, "ping", "", http.StatusUnauthorized},
		{"invalid signature", http.MethodPost, "ping", "sha256=00", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := webhookRequest(tc.method, "/api/v1/webhooks/github", `{"zen":"test"}`)
			if tc.event != "" {
				req.Header.Set("X-GitHub-Event", tc.event)
			}
			if tc.signature != "" {
				req.Header.Set("X-Hub-Signature-256", tc.signature)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantStatus == http.StatusUnauthorized && rec.Body.Len() != 0 {
				t.Fatalf("unauthorized response body = %q, want empty", rec.Body.String())
			}
		})
	}
}

func TestGitHubPingRequiresAndAcceptsValidHMAC(t *testing.T) {
	secret := "unit-test-secret"
	body := `{"zen":"test"}`
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(body))
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	req := webhookRequest(http.MethodPost, "/api/v1/webhooks/github", body)
	req.Header.Set("X-GitHub-Event", "ping")
	req.Header.Set("X-Hub-Signature-256", signature)
	req.Header.Set("X-GitHub-Delivery", "github-ping-1")
	rec := httptest.NewRecorder()
	testWebhookHandler(t, nil, nil, secret).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "pong") {
		t.Fatalf("valid ping response = %d %q", rec.Code, rec.Body.String())
	}

	req = webhookRequest(http.MethodPost, "/api/v1/webhooks/github", body)
	req.Header.Set("X-GitHub-Event", "ping")
	rec = httptest.NewRecorder()
	testWebhookHandler(t, nil, nil, "").ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned ping status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestWebhookUsesBodyHashWhenDeliveryIdentifierIsMissing(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	secret := "unit-test-secret"
	body := `{"zen":"test"}`
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(body))
	handler := NewHandler(nil, nil, map[string]string{"github": secret}, db)
	for attempt := 0; attempt < 2; attempt++ {
		request := webhookRequest(http.MethodPost, "/api/v1/webhooks/github", body)
		request.Header.Set("X-GitHub-Event", "ping")
		request.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("attempt %d response = %d %q, want 200", attempt+1, response.Code, response.Body.String())
		}
		if attempt == 0 && !strings.Contains(response.Body.String(), "pong") {
			t.Fatalf("first response = %q, want ping acknowledgment", response.Body.String())
		}
		if attempt == 1 && response.Body.Len() != 0 {
			t.Fatalf("duplicate response = %q, want empty body", response.Body.String())
		}
	}
	digest := sha256.Sum256([]byte(body))
	deliveryID := "sha256:" + hex.EncodeToString(digest[:])
	var count int
	if err := db.QueryRow(context.Background(), "SELECT COUNT(*) FROM webhook_deliveries WHERE provider = ? AND delivery_id = ?", "github", deliveryID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("body-hash delivery rows = %d, want one", count)
	}
}

func TestBitbucketUsesDataCenterRequestIDWhenCloudUUIDIsAbsent(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/bitbucket", strings.NewReader(`{}`))
	request.Header.Set("X-Request-Id", "data-center-delivery-1")
	if got := providerDeliveryID(request, "bitbucket"); got != "data-center-delivery-1" {
		t.Fatalf("Bitbucket delivery identifier = %q, want Data Center request id", got)
	}
	request.Header.Set("X-Request-UUID", "cloud-delivery-1")
	if got := providerDeliveryID(request, "bitbucket"); got != "cloud-delivery-1" {
		t.Fatalf("Bitbucket delivery identifier = %q, want Cloud request UUID", got)
	}
}

func TestWebhookProjectLookupDoesNotLogRepositoryCredentials(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var output bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previousOutput) })

	secret := "unit-test-secret"
	// trufflehog:ignore
	body := `{"ref":"refs/heads/main","repository":{"clone_url":"https://webhook-user:webhook-password@private.example/team/repo?token=private-query"},"head_commit":{"id":"abc123","message":"push"}}` // trufflehog:ignore
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(body))
	req := webhookRequest(http.MethodPost, "/api/v1/webhooks/github", body)
	req.Header.Set("X-GitHub-Event", "push")
	req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("X-GitHub-Delivery", "github-push-1")
	rec := httptest.NewRecorder()
	testWebhookHandler(t, projects.NewService(db), nil, secret).ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing project response = %d, want %d", rec.Code, http.StatusNotFound)
	}
	for _, sensitive := range []string{"webhook-user", "webhook-password", "private-query"} {
		if strings.Contains(output.String(), sensitive) {
			t.Fatalf("webhook log exposes repository credential material %q: %s", sensitive, output.String())
		}
	}
}

func TestWebhookRequiresJSONAndReturns413ForOversizedBody(t *testing.T) {
	cases := []struct {
		name        string
		contentType string
		body        string
		wantStatus  int
	}{
		{name: "missing content type", body: `{}`, wantStatus: http.StatusUnsupportedMediaType},
		{name: "unsupported content type", contentType: "text/plain", body: `{}`, wantStatus: http.StatusUnsupportedMediaType},
		{name: "oversized", contentType: "application/json", body: strings.Repeat("a", (1<<20)+1), wantStatus: http.StatusRequestEntityTooLarge},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", strings.NewReader(test.body))
			if test.contentType != "" {
				request.Header.Set("Content-Type", test.contentType)
			}
			response := httptest.NewRecorder()
			testWebhookHandler(t, nil, nil, "secret").ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", response.Code, test.wantStatus, response.Body.String())
			}
		})
	}
}
