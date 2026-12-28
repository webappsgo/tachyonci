package server

import (
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	users "github.com/webappsgo/tachyonci/src/user"
)

const defaultServerTimeZone = "America/New_York"

func (s *Server) requestTimeZone(r *http.Request) string {
	userZone := ""
	if info, ok := overlayRequest(r); ok && info.kind == overlayRequestTor {
		return "UTC"
	}
	if account := users.GetUserFromContext(r.Context()); account != nil && !account.IsAdmin && s.userService != nil {
		if settings, err := s.userService.GetAccountSettings(r.Context(), account.ID); err == nil && settings.Timezone != nil {
			userZone = *settings.Timezone
		}
	}
	return resolveRequestTimeZone(userZone, strings.TrimSpace(os.Getenv("TZ")))
}

func (s *Server) requestDateTimeFormats(r *http.Request) (string, string) {
	if r != nil {
		if account := users.GetUserFromContext(r.Context()); account != nil && !account.IsAdmin && s.userService != nil {
			if settings, err := s.userService.GetSettings(r.Context(), account.ID); err == nil {
				return settings.DateFormat, settings.TimeFormat
			}
		}
		if account := admin.FromContext(r.Context()); account != nil && s.db != nil {
			if settings, err := s.getAdminUISettings(r.Context(), account.ID); err == nil {
				return settings.DateFormat, settings.TimeFormat
			}
		}
	}
	return "auto", "auto"
}

func resolveRequestTimeZone(userZone, serverZone string) string {
	if validTimeZone(userZone) {
		return userZone
	}
	if validTimeZone(serverZone) {
		return serverZone
	}
	return defaultServerTimeZone
}

func validTimeZone(zone string) bool {
	if strings.TrimSpace(zone) == "" {
		return false
	}
	_, err := time.LoadLocation(zone)
	return err == nil
}
