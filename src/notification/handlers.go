package notification

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	users "github.com/webappsgo/tachyonci/src/user"
)

// Handler handles HTTP requests for notification operations
type Handler struct {
	service           *Service
	apiVersion        string
	projectAuthorizer func(context.Context, int, int) bool
}

func (h *Handler) SetProjectAuthorizer(authorizer func(context.Context, int, int) bool) {
	h.projectAuthorizer = authorizer
}

// NewHandler creates a new notification handler
func NewHandler(service *Service, apiVersions ...string) *Handler {
	apiVersion := "v1"
	if len(apiVersions) > 0 && strings.Trim(apiVersions[0], "/") != "" {
		apiVersion = strings.Trim(apiVersions[0], "/")
	}
	return &Handler{
		service: service, apiVersion: apiVersion,
	}
}

func (h *Handler) configPathPrefix() string { return "/api/" + h.apiVersion + "/notifications/" }

func (h *Handler) configIDFromPath(path string) (int, error) {
	prefix := h.configPathPrefix()
	if !strings.HasPrefix(path, prefix) {
		return 0, strconv.ErrSyntax
	}
	id := strings.TrimPrefix(path, prefix)
	if id == "" || strings.Contains(id, "/") {
		return 0, strconv.ErrSyntax
	}
	return strconv.Atoi(id)
}

func maskedConfig(config *NotificationConfig) *NotificationConfig {
	if config == nil {
		return nil
	}
	masked := *config
	masked.Config = make(map[string]string, len(config.Config))
	for key := range config.Config {
		masked.Config[key] = "xxxxx"
	}
	return &masked
}

func maskedConfigs(configs []*NotificationConfig) []*NotificationConfig {
	masked := make([]*NotificationConfig, 0, len(configs))
	for _, config := range configs {
		masked = append(masked, maskedConfig(config))
	}
	return masked
}

// ListConfigs lists all notification configurations for a user
func (h *Handler) ListConfigs(w http.ResponseWriter, r *http.Request) {
	// Get user ID from context (set by auth middleware)
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	configs, err := h.service.GetConfigsByUser(r.Context(), userID)
	if err != nil {
		log.Printf("Failed to get notification configs: %v", err)
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "Failed to retrieve notification configs")
		return
	}

	apiresponse.Write(w, http.StatusOK, maskedConfigs(configs))
}

// GetConfig retrieves a specific notification configuration
func (h *Handler) GetConfig(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract config ID from path
	configID, err := h.configIDFromPath(r.URL.Path)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.notification_config_id_invalid")
		return
	}

	config, err := h.service.GetConfig(r.Context(), configID)
	if err != nil {
		if errors.Is(err, ErrConfigNotFound) {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.notification_config_not_found")
			return
		}
		log.Printf("Failed to get notification config %d: %v", configID, err)
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notification_config_get_failed")
		return
	}

	// Verify user owns this config
	if config.UserID != userID {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.notification_config_not_found")
		return
	}

	apiresponse.Write(w, http.StatusOK, maskedConfig(config))
}

// CreateConfig creates a new notification configuration
func (h *Handler) CreateConfig(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	var config NotificationConfig
	if err := json.NewDecoder(r.Body).Decode(&config); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}

	// Set user ID
	config.UserID = userID

	// Validate configuration
	if config.Name == "" {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "Name is required")
		return
	}

	if config.Type == "" {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "Type is required")
		return
	}

	if config.Config == nil {
		config.Config = make(map[string]string)
	}

	if config.Events == nil {
		config.Events = []EventType{EventBuildSuccess, EventBuildFailure}
	}
	if config.ProjectID != nil && (h.projectAuthorizer == nil || !h.projectAuthorizer(r.Context(), *config.ProjectID, userID)) {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.project_not_found")
		return
	}

	// Create configuration
	if err := h.service.CreateConfig(r.Context(), &config); err != nil {
		log.Printf("Failed to create notification config: %v", err)
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "Failed to create notification config")
		return
	}

	apiresponse.Write(w, http.StatusCreated, maskedConfig(&config))
}

// UpdateConfig updates a notification configuration
func (h *Handler) UpdateConfig(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract config ID from path
	configID, err := h.configIDFromPath(r.URL.Path)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.notification_config_id_invalid")
		return
	}

	// Get existing config to verify ownership
	existing, err := h.service.GetConfig(r.Context(), configID)
	if err != nil {
		if errors.Is(err, ErrConfigNotFound) {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.notification_config_not_found")
			return
		}
		log.Printf("Failed to get notification config %d for update: %v", configID, err)
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notification_config_get_failed")
		return
	}

	if existing.UserID != userID {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.notification_config_not_found")
		return
	}

	// Parse update
	var config NotificationConfig
	if err := json.NewDecoder(r.Body).Decode(&config); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}

	// Preserve immutable fields
	config.ID = configID
	config.UserID = userID
	if config.Config == nil {
		config.Config = existing.Config
	} else {
		for key, value := range config.Config {
			if value == "xxxxx" {
				if oldValue, ok := existing.Config[key]; ok {
					config.Config[key] = oldValue
				}
			}
		}
	}

	// Update configuration
	if err := h.service.UpdateConfig(r.Context(), &config); err != nil {
		log.Printf("Failed to update notification config: %v", err)
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "Failed to update notification config")
		return
	}

	apiresponse.Write(w, http.StatusOK, maskedConfig(&config))
}

// DeleteConfig deletes a notification configuration
func (h *Handler) DeleteConfig(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract config ID from path
	configID, err := h.configIDFromPath(r.URL.Path)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.notification_config_id_invalid")
		return
	}

	// Get existing config to verify ownership
	existing, err := h.service.GetConfig(r.Context(), configID)
	if err != nil {
		if errors.Is(err, ErrConfigNotFound) {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.notification_config_not_found")
			return
		}
		log.Printf("Failed to get notification config %d for deletion: %v", configID, err)
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notification_config_get_failed")
		return
	}

	if existing.UserID != userID {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.notification_config_not_found")
		return
	}

	// Delete configuration
	if err := h.service.DeleteConfig(r.Context(), configID); err != nil {
		log.Printf("Failed to delete notification config: %v", err)
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "Failed to delete notification config")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// TestConfig sends a test notification
func (h *Handler) TestConfig(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	configID, err := h.configIDFromPath(strings.TrimSuffix(r.URL.Path, "/test"))
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.notification_config_id_invalid")
		return
	}
	config, err := h.service.GetConfig(r.Context(), configID)
	if err != nil {
		if errors.Is(err, ErrConfigNotFound) {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.notification_config_not_found")
			return
		}
		log.Printf("Failed to retrieve notification config %d for test: %v", configID, err)
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.notification_config_get_failed")
		return
	}
	if config.UserID != userID {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.notification_config_not_found")
		return
	}

	// Send test notification
	result := h.service.TestNotification(r.Context(), config)

	apiresponse.Write(w, http.StatusOK, result)
}

// GetProjectConfigs lists notification configurations for a specific project
func (h *Handler) GetProjectConfigs(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract project ID from path
	projectID, err := extractIDFromPath(r.URL.Path, "/api/v1/projects/")
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "Invalid project ID")
		return
	}
	if h.projectAuthorizer == nil || !h.projectAuthorizer(r.Context(), projectID, userID) {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusNotFound, "NOT_FOUND", "errors.project_not_found")
		return
	}

	all, err := h.service.GetConfigsByProject(r.Context(), projectID)
	if err != nil {
		log.Printf("Failed to get project notification configs: %v", err)
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "Failed to retrieve notification configs")
		return
	}

	// A NotificationConfig carries provider credentials in its Config map, so
	// only the owning user's configs may be returned. Filtering here rather
	// than returning 403 avoids disclosing whether the project exists.
	configs := make([]*NotificationConfig, 0, len(all))
	for _, cfg := range all {
		if cfg.UserID == userID {
			configs = append(configs, cfg)
		}
	}

	apiresponse.Success(w, configs)
}

// GetBuildLogs retrieves notification logs for a build
func (h *Handler) GetBuildLogs(w http.ResponseWriter, r *http.Request) {
	userID := getUserIDFromContext(r)
	if userID == 0 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}

	// Extract build ID from path
	buildID, err := extractIDFromPath(r.URL.Path, "/api/v1/builds/")
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.build_id_invalid")
		return
	}

	all, err := h.service.GetNotificationLogs(r.Context(), buildID)
	if err != nil {
		log.Printf("Failed to get notification logs for build %d: %v", buildID, err)
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "Failed to retrieve notification logs")
		return
	}

	// Each log belongs to a notification config; only surface the entries whose
	// config is owned by the requesting user. Config ownership is cached per
	// request so a build with many logs does not re-query the same config.
	owned := make(map[int]bool, len(all))
	logs := make([]*NotificationLog, 0, len(all))
	for _, entry := range all {
		isOwned, seen := owned[entry.ConfigID]
		if !seen {
			cfg, err := h.service.GetConfig(r.Context(), entry.ConfigID)
			if err != nil {
				log.Printf("Failed to resolve notification config %d: %v", entry.ConfigID, err)
				isOwned = false
			} else {
				isOwned = cfg.UserID == userID
			}
			owned[entry.ConfigID] = isOwned
		}
		if isOwned {
			logs = append(logs, entry)
		}
	}

	apiresponse.Success(w, logs)
}

// GetSupportedTypes returns a list of supported notification types
func (h *Handler) GetSupportedTypes(w http.ResponseWriter, r *http.Request) {
	types := map[string]interface{}{
		"types": []map[string]string{
			{"id": string(NotificationTypeSlack), "name": "Slack", "category": "chat"},
			{"id": string(NotificationTypeDiscord), "name": "Discord", "category": "chat"},
			{"id": string(NotificationTypeTeams), "name": "Microsoft Teams", "category": "chat"},
			{"id": string(NotificationTypeTelegram), "name": "Telegram", "category": "chat"},
			{"id": string(NotificationTypeMatrix), "name": "Matrix", "category": "chat"},
			{"id": string(NotificationTypeIRC), "name": "IRC", "category": "chat"},
			{"id": string(NotificationTypeMattermost), "name": "Mattermost", "category": "chat"},
			{"id": string(NotificationTypeEmail), "name": "Email", "category": "email"},
			{"id": string(NotificationTypeJira), "name": "JIRA", "category": "issue_tracking"},
			{"id": string(NotificationTypeGithub), "name": "GitHub Issues", "category": "issue_tracking"},
			{"id": string(NotificationTypeGitlab), "name": "GitLab Issues", "category": "issue_tracking"},
			{"id": string(NotificationTypeLinear), "name": "Linear", "category": "issue_tracking"},
			{"id": string(NotificationTypeAsana), "name": "Asana", "category": "issue_tracking"},
			{"id": string(NotificationTypeGithubStatus), "name": "GitHub Status", "category": "git_status"},
			{"id": string(NotificationTypeGitlabStatus), "name": "GitLab Status", "category": "git_status"},
			{"id": string(NotificationTypeBitbucketStatus), "name": "Bitbucket Status", "category": "git_status"},
			{"id": string(NotificationTypeGiteaStatus), "name": "Gitea Status", "category": "git_status"},
			{"id": string(NotificationTypePagerDuty), "name": "PagerDuty", "category": "incident"},
			{"id": string(NotificationTypeOpsGenie), "name": "OpsGenie", "category": "incident"},
			{"id": string(NotificationTypeVictorOps), "name": "VictorOps", "category": "incident"},
			{"id": string(NotificationTypeWebhook), "name": "Webhook", "category": "custom"},
			{"id": string(NotificationTypeScript), "name": "Script", "category": "custom"},
		},
	}

	apiresponse.Write(w, http.StatusOK, types)
}

// GetEventTypes returns a list of supported event types
func (h *Handler) GetEventTypes(w http.ResponseWriter, r *http.Request) {
	events := map[string]interface{}{
		"events": []map[string]string{
			{"id": string(EventBuildStarted), "name": "Build Started", "category": "build"},
			{"id": string(EventBuildSuccess), "name": "Build Success", "category": "build"},
			{"id": string(EventBuildFailure), "name": "Build Failure", "category": "build"},
			{"id": string(EventBuildCancelled), "name": "Build Cancelled", "category": "build"},
			{"id": string(EventDeployStarted), "name": "Deploy Started", "category": "deploy"},
			{"id": string(EventDeploySuccess), "name": "Deploy Success", "category": "deploy"},
			{"id": string(EventDeployFailure), "name": "Deploy Failure", "category": "deploy"},
			{"id": string(EventSecurityAlert), "name": "Security Alert", "category": "security"},
		},
	}

	apiresponse.Write(w, http.StatusOK, events)
}

// Helper functions

// extractIDFromPath extracts ID from URL path
func extractIDFromPath(path, prefix string) (int, error) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	prefixParts := strings.Split(strings.Trim(prefix, "/"), "/")
	if len(prefixParts) == 0 {
		return 0, strconv.ErrSyntax
	}
	resource := prefixParts[len(prefixParts)-1]
	for index := 2; index < len(parts)-1; index++ {
		if parts[index] == resource {
			return strconv.Atoi(parts[index+1])
		}
	}
	return 0, strconv.ErrSyntax
}

// getUserIDFromContext extracts user ID from request context
// In production, this would be set by the auth middleware
func getUserIDFromContext(r *http.Request) int {
	if user := users.GetUserFromContext(r.Context()); user != nil {
		return user.ID
	}
	return 0
}
