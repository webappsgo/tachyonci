package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

func (s *Server) sendWelcomeEmail(ctx context.Context, template, recipient, username string, request *http.Request) error {
	if s == nil || s.config == nil || !s.config.Server.Email.Enabled || !s.config.Server.Email.NotificationEmailDefaults["welcome"] {
		return nil
	}
	baseURL := s.authLifecycleBaseURL(request)
	if baseURL == "" || strings.TrimSpace(recipient) == "" {
		return fmt.Errorf("welcome email recipient or public URL is unavailable")
	}
	variables := map[string]string{"recipient_username": username}
	switch template {
	case "user_welcome":
		variables["login_url"] = baseURL + "/server/auth/login"
		variables["profile_url"] = baseURL + "/users/profile"
	case "admin_welcome":
		variables["admin_url"] = baseURL + "/server/" + s.config.Server.AdminPath
		variables["admin_username"] = username
	default:
		return fmt.Errorf("unsupported welcome email template %q", template)
	}
	return s.sendAuthLifecycleTemplate(ctx, template, recipient, variables, request)
}
