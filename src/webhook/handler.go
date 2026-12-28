package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	builds "github.com/webappsgo/tachyonci/src/build"
	"github.com/webappsgo/tachyonci/src/database"
	projects "github.com/webappsgo/tachyonci/src/project"
)

// Handler handles webhook requests from various Git providers
type Handler struct {
	projectService  *projects.Service
	buildService    *builds.Service
	db              *database.Database
	auditRejected   func(context.Context, string, string)
	providerSecrets map[string]string
}

// SetRejectedDeliveryAuditor records failed signature checks without exposing
// the request body or signature value to the audit service.
func (h *Handler) SetRejectedDeliveryAuditor(audit func(context.Context, string, string)) {
	h.auditRejected = audit
}

// NewHandler creates a handler whose inbound secrets are isolated by provider.
func NewHandler(projectService *projects.Service, buildService *builds.Service, providerSecrets map[string]string, databases ...*database.Database) *Handler {
	secrets := make(map[string]string, len(providerSecrets))
	for provider, secret := range providerSecrets {
		secrets[provider] = secret
	}
	var db *database.Database
	if len(databases) > 0 {
		db = databases[0]
	}
	return &Handler{
		projectService:  projectService,
		buildService:    buildService,
		db:              db,
		providerSecrets: secrets,
	}
}

// webhookSecret returns only the secret registered for the selected provider.
func (h *Handler) webhookSecret(provider string) string {
	return h.providerSecrets[provider]
}

// ServeHTTP handles incoming webhook requests
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Only accept POST requests
	if r.Method != http.MethodPost {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnsupportedMediaType, "errors.content_type_unsupported")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusRequestEntityTooLarge, "errors.request_too_large")
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.payload_invalid")
		return
	}
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))

	// Detect provider
	provider := h.detectProvider(r)
	if pathProvider := providerFromPath(r.URL.Path); pathProvider != "" && pathProvider != provider {
		h.auditRejectedDelivery(r, pathProvider, "provider_mismatch")
		apiresponse.ErrorForStatus(w, http.StatusNotFound, "Webhook provider was not found")
		return
	}
	log.Printf("Received webhook from %s", provider)

	switch provider {
	case "github":
		h.handleGitHub(w, r)
	case "gitlab":
		h.handleGitLab(w, r)
	case "bitbucket":
		h.handleBitbucket(w, r)
	case "gitea":
		h.handleGitea(w, r)
	case "forgejo":
		h.handleForgejo(w, r)
	default:
		h.auditRejectedDelivery(r, provider, "unsupported_provider")
		apiresponse.ErrorForStatus(w, http.StatusNotFound, "Webhook provider was not found")
	}
}

func providerFromPath(requestPath string) string {
	const marker = "/webhooks/"
	index := strings.LastIndex(requestPath, marker)
	if index < 0 {
		return ""
	}
	provider := strings.TrimPrefix(requestPath[index+len(marker):], "/")
	if provider == "" || strings.Contains(provider, "/") {
		return "invalid"
	}
	return provider
}

// detectProvider detects the Git provider from headers
func (h *Handler) detectProvider(r *http.Request) string {
	if r.Header.Get("X-GitHub-Event") != "" {
		return "github"
	}
	if r.Header.Get("X-GitLab-Event") != "" {
		return "gitlab"
	}
	if r.Header.Get("X-Event-Key") != "" {
		return "bitbucket"
	}
	if r.Header.Get("X-Gitea-Event") != "" {
		return "gitea"
	}
	if r.Header.Get("X-Forgejo-Event") != "" {
		return "forgejo"
	}
	return "unknown"
}

// GitHubPushPayload represents a GitHub push webhook payload
type GitHubPushPayload struct {
	Ref        string `json:"ref"`
	Repository struct {
		CloneURL string `json:"clone_url"`
		HTMLURL  string `json:"html_url"`
	} `json:"repository"`
	HeadCommit struct {
		ID      string `json:"id"`
		Message string `json:"message"`
		Author  struct {
			Name  string `json:"name"`
			Email string `json:"email"`
		} `json:"author"`
	} `json:"head_commit"`
}

// GitHubPullRequestPayload represents a GitHub PR webhook payload
type GitHubPullRequestPayload struct {
	Action      string `json:"action"`
	PullRequest struct {
		Number int `json:"number"`
		Head   struct {
			Ref string `json:"ref"`
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			Ref string `json:"ref"`
		} `json:"base"`
	} `json:"pull_request"`
	Repository struct {
		CloneURL string `json:"clone_url"`
		HTMLURL  string `json:"html_url"`
	} `json:"repository"`
}

// handleGitHub handles GitHub webhooks
func (h *Handler) handleGitHub(w http.ResponseWriter, r *http.Request) {
	// Signature verification is mandatory. Treating a missing header as
	// "no secret configured" would let any caller skip verification entirely
	// by simply omitting the header.
	signature := r.Header.Get("X-Hub-Signature-256")
	if signature == "" {
		log.Printf("Rejected GitHub webhook with no X-Hub-Signature-256 header")
		h.rejectWebhookAuthentication(w, r, "github", "missing_signature")
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "Failed to read body")
		return
	}
	r.Body = io.NopCloser(strings.NewReader(string(body)))

	if !h.verifyGitHubSignature("github", signature, body) {
		log.Printf("Invalid GitHub signature")
		h.rejectWebhookAuthentication(w, r, "github", "invalid_signature")
		return
	}

	h.withDelivery(w, r, "github", providerDeliveryID(r, "github"), func(w http.ResponseWriter, r *http.Request) {
		event := r.Header.Get("X-GitHub-Event")
		log.Printf("GitHub event: %s", event)
		switch event {
		case "push":
			h.handleGitHubPush(w, r)
		case "pull_request":
			h.handleGitHubPullRequest(w, r)
		case "ping":
			apiresponse.Success(w, map[string]string{"status": "pong"})
		default:
			log.Printf("Unsupported GitHub event: %s", event)
			apiresponse.Success(w, map[string]string{"status": "ignored"})
		}
	})
}

func (h *Handler) handleGitHubPush(w http.ResponseWriter, r *http.Request) {
	var payload GitHubPushPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.payload_invalid")
		return
	}

	// Extract branch from ref (refs/heads/main -> main)
	branch := strings.TrimPrefix(payload.Ref, "refs/heads/")

	// Find project by repository URL
	ctx := r.Context()
	project, err := h.findProjectByURL(ctx, payload.Repository.CloneURL)
	if err != nil {
		log.Printf("Webhook repository did not match a registered project")
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.project_not_found")
		return
	}

	// Trigger build
	build, err := h.createBuild(ctx, project.ID, branch, payload.HeadCommit.ID, payload.HeadCommit.Message, payload.HeadCommit.Author.Name, builds.TriggerPush)
	if err != nil {
		log.Printf("Failed to create build: %v", err)
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_create_failed")
		return
	}

	log.Printf("Triggered build #%d for project %s (commit: %s)", build.BuildNumber, project.Name, build.CommitSHA)

	writeBuildAccepted(w, build)
}

func (h *Handler) handleGitHubPullRequest(w http.ResponseWriter, r *http.Request) {
	var payload GitHubPullRequestPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.payload_invalid")
		return
	}

	// Only trigger on opened and synchronized (new commits)
	if payload.Action != "opened" && payload.Action != "synchronize" {
		apiresponse.Success(w, map[string]string{"status": "ignored"})
		return
	}

	// Find project
	ctx := r.Context()
	project, err := h.findProjectByURL(ctx, payload.Repository.CloneURL)
	if err != nil {
		log.Printf("Webhook repository did not match a registered project")
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.project_not_found")
		return
	}

	// Trigger PR build
	build, err := h.createBuild(ctx, project.ID, payload.PullRequest.Head.Ref, payload.PullRequest.Head.SHA,
		fmt.Sprintf("PR #%d", payload.PullRequest.Number), "", builds.TriggerPR)
	if err != nil {
		log.Printf("Failed to create build: %v", err)
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_create_failed")
		return
	}

	log.Printf("Triggered PR build #%d for project %s (PR #%d)", build.BuildNumber, project.Name, payload.PullRequest.Number)

	writeBuildAccepted(w, build)
}

func (h *Handler) verifyGitHubSignature(provider, signature string, body []byte) bool {
	// Fail closed: with no secret configured there is nothing to verify
	// against, so no signature can be considered valid.
	secret := []byte(h.webhookSecret(provider))
	if len(secret) == 0 {
		log.Printf("Webhook signature verification failed: no webhook secret configured")
		return false
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	expectedMAC := mac.Sum(nil)
	expectedSignature := "sha256=" + hex.EncodeToString(expectedMAC)

	return hmac.Equal([]byte(signature), []byte(expectedSignature))
}

// GitLabPushPayload represents a GitLab push webhook payload
type GitLabPushPayload struct {
	Ref        string `json:"ref"`
	Repository struct {
		GitHTTPURL string `json:"git_http_url"`
	} `json:"repository"`
	Commits []struct {
		ID      string `json:"id"`
		Message string `json:"message"`
		Author  struct {
			Name  string `json:"name"`
			Email string `json:"email"`
		} `json:"author"`
	} `json:"commits"`
}

// handleGitLab handles GitLab webhooks
func (h *Handler) handleGitLab(w http.ResponseWriter, r *http.Request) {
	// Fail closed: a GitLab webhook is only trusted when its token matches the
	// configured secret. Compared in constant time to avoid a timing oracle.
	token := r.Header.Get("X-GitLab-Token")
	secret := h.webhookSecret("gitlab")
	if secret == "" || subtle.ConstantTimeCompare([]byte(token), []byte(secret)) != 1 {
		log.Printf("Rejected GitLab webhook with missing or invalid X-GitLab-Token")
		h.rejectWebhookAuthentication(w, r, "gitlab", "invalid_token")
		return
	}

	h.withDelivery(w, r, "gitlab", providerDeliveryID(r, "gitlab"), func(w http.ResponseWriter, r *http.Request) {
		event := r.Header.Get("X-GitLab-Event")
		log.Printf("GitLab event: %s", event)
		switch event {
		case "Push Hook":
			h.handleGitLabPush(w, r)
		case "Merge Request Hook":
			h.handleGitLabMergeRequest(w, r)
		default:
			log.Printf("Unsupported GitLab event: %s", event)
			apiresponse.Success(w, map[string]string{"status": "ignored"})
		}
	})
}

func (h *Handler) handleGitLabPush(w http.ResponseWriter, r *http.Request) {
	var payload GitLabPushPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.payload_invalid")
		return
	}

	// Extract branch
	branch := strings.TrimPrefix(payload.Ref, "refs/heads/")

	// Find project
	ctx := r.Context()
	project, err := h.findProjectByURL(ctx, payload.Repository.GitHTTPURL)
	if err != nil {
		log.Printf("Webhook repository did not match a registered project")
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.project_not_found")
		return
	}

	// Get last commit
	if len(payload.Commits) == 0 {
		apiresponse.Success(w, map[string]string{"status": "ignored"})
		return
	}
	lastCommit := payload.Commits[len(payload.Commits)-1]

	// Trigger build
	build, err := h.createBuild(ctx, project.ID, branch, lastCommit.ID, lastCommit.Message, lastCommit.Author.Name, builds.TriggerPush)
	if err != nil {
		log.Printf("Failed to create build: %v", err)
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_create_failed")
		return
	}

	log.Printf("Triggered build #%d for project %s", build.BuildNumber, project.Name)

	writeBuildAccepted(w, build)
}

func (h *Handler) handleGitLabMergeRequest(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Project struct {
			GitHTTPURL string `json:"git_http_url"`
		} `json:"project"`
		ObjectAttributes struct {
			Action       string `json:"action"`
			IID          int    `json:"iid"`
			Title        string `json:"title"`
			SourceBranch string `json:"source_branch"`
			LastCommit   struct {
				ID string `json:"id"`
			} `json:"last_commit"`
		} `json:"object_attributes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.payload_invalid")
		return
	}
	action := strings.ToLower(payload.ObjectAttributes.Action)
	if action != "open" && action != "update" && action != "reopen" {
		apiresponse.Success(w, map[string]string{"status": "ignored"})
		return
	}
	ctx := r.Context()
	project, err := h.findProjectByURL(ctx, payload.Project.GitHTTPURL)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.project_not_found")
		return
	}
	build, err := h.createBuild(ctx, project.ID, payload.ObjectAttributes.SourceBranch, payload.ObjectAttributes.LastCommit.ID,
		fmt.Sprintf("MR !%d: %s", payload.ObjectAttributes.IID, payload.ObjectAttributes.Title), "", builds.TriggerPR)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_create_failed")
		return
	}
	writeBuildAccepted(w, build)
}

// handleBitbucket handles Bitbucket webhooks
func (h *Handler) handleBitbucket(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	if err != nil || len(body) > 1<<20 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.payload_invalid")
		return
	}
	signature := r.Header.Get("X-Hub-Signature")
	if !h.verifyBitbucketSignature(signature, body) {
		h.rejectWebhookAuthentication(w, r, "bitbucket", "invalid_signature")
		return
	}
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	h.withDelivery(w, r, "bitbucket", providerDeliveryID(r, "bitbucket"), func(w http.ResponseWriter, r *http.Request) {
		event := r.Header.Get("X-Event-Key")
		log.Printf("Bitbucket event: %s", event)
		switch event {
		case "repo:push":
			h.handleBitbucketPush(w, r)
		case "pullrequest:created", "pullrequest:updated":
			h.handleBitbucketPullRequest(w, r)
		default:
			log.Printf("Unsupported Bitbucket event: %s", event)
			apiresponse.Success(w, map[string]string{"status": "ignored"})
		}
	})
}

func (h *Handler) verifyBitbucketSignature(signature string, body []byte) bool {
	secret := h.webhookSecret("bitbucket")
	if secret == "" || !strings.HasPrefix(signature, "sha256=") {
		return false
	}
	provided, err := hex.DecodeString(strings.TrimPrefix(signature, "sha256="))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return hmac.Equal(provided, mac.Sum(nil))
}

func (h *Handler) handleBitbucketPush(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Repository struct {
			Links struct {
				Clone []struct {
					Href string `json:"href"`
				} `json:"clone"`
			} `json:"links"`
		} `json:"repository"`
		Push struct {
			Changes []struct {
				New *struct {
					Type string `json:"type"`
					Name string `json:"name"`
				} `json:"new"`
				Commits []struct {
					Hash    string `json:"hash"`
					Message string `json:"message"`
				} `json:"commits"`
			} `json:"changes"`
		} `json:"push"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.payload_invalid")
		return
	}
	cloneURL := ""
	for _, clone := range payload.Repository.Links.Clone {
		if clone.Href != "" {
			cloneURL = clone.Href
			break
		}
	}
	project, err := h.findProjectByURL(r.Context(), cloneURL)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.project_not_found")
		return
	}
	for _, change := range payload.Push.Changes {
		if change.New == nil || change.New.Type != "branch" || len(change.Commits) == 0 {
			continue
		}
		last := change.Commits[len(change.Commits)-1]
		build, err := h.createBuild(r.Context(), project.ID, change.New.Name, last.Hash, last.Message, "", builds.TriggerPush)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_create_failed")
			return
		}
		writeBuildAccepted(w, build)
		return
	}
	apiresponse.Success(w, map[string]string{"status": "ignored"})
}

func (h *Handler) handleBitbucketPullRequest(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Repository struct {
			Links struct {
				Clone []struct {
					Href string `json:"href"`
				} `json:"clone"`
			} `json:"links"`
		} `json:"repository"`
		PullRequest struct {
			ID     int    `json:"id"`
			Title  string `json:"title"`
			Source struct {
				Branch struct {
					Name string `json:"name"`
				} `json:"branch"`
				Commit struct {
					Hash string `json:"hash"`
				} `json:"commit"`
			} `json:"source"`
		} `json:"pullrequest"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.payload_invalid")
		return
	}
	cloneURL := ""
	for _, clone := range payload.Repository.Links.Clone {
		if clone.Href != "" {
			cloneURL = clone.Href
			break
		}
	}
	project, err := h.findProjectByURL(r.Context(), cloneURL)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.project_not_found")
		return
	}
	build, err := h.createBuild(r.Context(), project.ID, payload.PullRequest.Source.Branch.Name,
		payload.PullRequest.Source.Commit.Hash,
		fmt.Sprintf("PR #%d: %s", payload.PullRequest.ID, payload.PullRequest.Title), "", builds.TriggerPR)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.build_create_failed")
		return
	}
	writeBuildAccepted(w, build)
}

func writeBuildAccepted(w http.ResponseWriter, build *builds.Build) {
	apiresponse.Write(w, http.StatusAccepted, map[string]any{"status": "success", "build_id": build.ID, "build_number": build.BuildNumber})
}

func (h *Handler) createBuild(ctx context.Context, projectID int, branch, commitSHA, message, author string, trigger builds.BuildTrigger) (*builds.Build, error) {
	build, err := h.buildService.Trigger(ctx, projectID, &builds.TriggerBuildRequest{
		Branch: branch, CommitSHA: commitSHA, Trigger: trigger,
	})
	if err != nil {
		return nil, err
	}
	if message != "" || author != "" {
		if err := h.buildService.UpdateCommit(ctx, build.ID, commitSHA, message, author); err != nil {
			return nil, err
		}
		build.CommitMessage = message
		build.CommitAuthor = author
	}
	return build, nil
}

// handleGitea handles Gitea webhooks
func (h *Handler) handleGitea(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.payload_invalid")
		return
	}
	if !h.verifyRawSignature("gitea", r.Header.Get("X-Gitea-Signature"), body) {
		h.rejectWebhookAuthentication(w, r, "gitea", "invalid_signature")
		return
	}
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	h.withDelivery(w, r, "gitea", providerDeliveryID(r, "gitea"), func(w http.ResponseWriter, r *http.Request) {
		event := r.Header.Get("X-Gitea-Event")
		log.Printf("Gitea event: %s", event)
		switch event {
		case "push":
			h.handleGitHubPush(w, r)
		case "pull_request":
			h.handleGitHubPullRequest(w, r)
		default:
			log.Printf("Unsupported Gitea event: %s", event)
			apiresponse.Success(w, map[string]string{"status": "ignored"})
		}
	})
}

func (h *Handler) handleForgejo(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.payload_invalid")
		return
	}
	if !h.verifyRawSignature("forgejo", r.Header.Get("X-Forgejo-Signature"), body) {
		h.rejectWebhookAuthentication(w, r, "forgejo", "invalid_signature")
		return
	}
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	h.withDelivery(w, r, "forgejo", providerDeliveryID(r, "forgejo"), func(w http.ResponseWriter, r *http.Request) {
		event := r.Header.Get("X-Forgejo-Event")
		log.Printf("Forgejo event: %s", event)
		switch event {
		case "push":
			h.handleGitHubPush(w, r)
		case "pull_request":
			h.handleGitHubPullRequest(w, r)
		default:
			log.Printf("Unsupported Forgejo event: %s", event)
			apiresponse.Success(w, map[string]string{"status": "ignored"})
		}
	})
}

func (h *Handler) rejectWebhookAuthentication(w http.ResponseWriter, r *http.Request, provider, reason string) {
	h.auditRejectedDelivery(r, provider, reason)
	w.WriteHeader(http.StatusUnauthorized)
}

type deliveryResponse struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func newDeliveryResponse() *deliveryResponse {
	return &deliveryResponse{header: make(http.Header)}
}

func providerDeliveryID(r *http.Request, provider string) string {
	switch provider {
	case "github":
		return r.Header.Get("X-GitHub-Delivery")
	case "gitlab":
		return r.Header.Get("X-Gitlab-Event-UUID")
	case "bitbucket":
		if id := r.Header.Get("X-Request-UUID"); id != "" {
			return id
		}
		return r.Header.Get("X-Request-Id")
	case "gitea":
		return r.Header.Get("X-Gitea-Delivery")
	case "forgejo":
		return r.Header.Get("X-Forgejo-Delivery")
	default:
		return ""
	}
}

func (w *deliveryResponse) Header() http.Header { return w.header }

func (w *deliveryResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *deliveryResponse) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(data)
}

func (h *Handler) withDelivery(w http.ResponseWriter, r *http.Request, provider, deliveryID string, process func(http.ResponseWriter, *http.Request)) {
	if strings.TrimSpace(deliveryID) == "" {
		var body []byte
		var err error
		if r.Body != nil {
			body, err = io.ReadAll(r.Body)
		}
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				apiresponse.ErrorForStatusKey(w, r, http.StatusRequestEntityTooLarge, "errors.request_too_large")
				return
			}
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.payload_invalid")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		digest := sha256.Sum256(body)
		deliveryID = "sha256:" + hex.EncodeToString(digest[:])
	}
	if len(deliveryID) > 255 {
		h.auditRejectedDelivery(r, provider, "invalid_delivery_id")
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "A valid provider delivery identifier is required")
		return
	}
	if h.db == nil {
		w.Header().Set("Retry-After", "60")
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "Webhook delivery storage is unavailable")
		return
	}
	recorded, err := h.db.RecordWebhookDelivery(r.Context(), provider, deliveryID, time.Now().UTC().Unix())
	if err != nil {
		w.Header().Set("Retry-After", "60")
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "Webhook delivery could not be recorded")
		return
	}
	if !recorded {
		w.WriteHeader(http.StatusOK)
		return
	}
	result := newDeliveryResponse()
	process(result, r)
	if result.status == 0 {
		result.status = http.StatusOK
	}
	if result.status >= http.StatusInternalServerError {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		if err := h.db.DeleteWebhookDelivery(cleanupCtx, provider, deliveryID); err != nil {
			log.Printf("Failed to remove unqueued webhook delivery record for %s", provider)
		}
		w.Header().Set("Retry-After", "60")
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "Webhook event could not be queued")
		return
	}
	for key, values := range result.header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(result.status)
	_, _ = w.Write(result.body.Bytes())
}

func (h *Handler) auditRejectedDelivery(r *http.Request, provider, reason string) {
	if h.auditRejected != nil {
		h.auditRejected(r.Context(), provider, reason)
	}
}

func (h *Handler) verifyRawSignature(provider, signature string, body []byte) bool {
	secret := h.webhookSecret(provider)
	if secret == "" || signature == "" {
		return false
	}
	provided, err := hex.DecodeString(strings.TrimPrefix(signature, "sha256="))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return hmac.Equal(provided, mac.Sum(nil))
}

// ErrProjectNotFound is returned when no project matches a webhook's repository
// URL.
var ErrProjectNotFound = errors.New("no project matches repository URL")

// canonicalRepoURL reduces a repository URL to "host/path" so the clone-URL
// spellings that refer to one repository all compare equal. A project may be
// registered as https://github.com/user/repo while the webhook delivers
// git@github.com:user/repo.git, so matching on the raw string would miss.
// Comparison is case-insensitive because hosts are case-insensitive and the
// forges this talks to treat owner and repository names that way too.
func canonicalRepoURL(repoURL string) string {
	s := strings.TrimSpace(repoURL)

	// scp-style SSH ("git@host:owner/repo") is not a URL, so convert the first
	// colon after the host into a path separator before any parsing.
	if !strings.Contains(s, "://") {
		if at := strings.Index(s, "@"); at >= 0 {
			s = s[at+1:]
		}
		s = strings.Replace(s, ":", "/", 1)
	} else {
		s = s[strings.Index(s, "://")+3:]
		if at := strings.Index(s, "@"); at >= 0 {
			s = s[at+1:]
		}
	}

	// Drop any port, query, or fragment so they cannot split a match.
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if host, rest, ok := strings.Cut(s, "/"); ok {
		if h, _, found := strings.Cut(host, ":"); found {
			host = h
		}
		s = host + "/" + rest
	}

	s = strings.TrimSuffix(s, "/")
	s = strings.TrimSuffix(s, ".git")
	s = strings.TrimSuffix(s, "/")

	return strings.ToLower(s)
}

// findProjectByURL finds the project whose repository URL refers to the same
// repository as repoURL.
func (h *Handler) findProjectByURL(ctx context.Context, repoURL string) (*projects.Project, error) {
	want := canonicalRepoURL(repoURL)
	if want == "" {
		return nil, ErrProjectNotFound
	}

	// There is no repository-URL index to query: the stored spelling and the
	// delivered spelling differ often enough that an equality lookup would miss
	// most matches, so candidates are canonicalised in Go instead.
	all, err := h.projectService.ListAll(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list projects: %w", err)
	}

	for _, p := range all {
		if canonicalRepoURL(p.RepositoryURL) == want {
			return p, nil
		}
	}

	return nil, ErrProjectNotFound
}
