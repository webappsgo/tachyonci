package server

import (
	"context"
	"regexp"
	"strconv"
	"time"
)

var databaseNotificationSecret = regexp.MustCompile(`(?i)(password|passwd|pwd|user|username)=([^&\s]+)`)
var databaseNotificationURLSecret = regexp.MustCompile(`(?i)(://)[^/@\s]+@`)

// SanitizeDatabaseNotificationError removes URL userinfo and common credential
// fields before a connection error is shown to an administrator.
func SanitizeDatabaseNotificationError(err error) string {
	message := "database connection failed"
	if err != nil {
		message = err.Error()
	}
	message = databaseNotificationURLSecret.ReplaceAllString(message, "${1}xxxxx@")
	return databaseNotificationSecret.ReplaceAllString(message, "$1=xxxxx")
}

// NotifyDatabaseDegraded emits the database error event at the transition into
// local-mirror mode. Callers repeat it only at the configured repeat interval.
func (s *Server) NotifyDatabaseDegraded(ctx context.Context, since time.Time, cause error) error {
	message := SanitizeDatabaseNotificationError(cause)
	return s.NotifyAdministrators(ctx, "database_error", "Database connection problem", message,
		"/server/"+s.config.Server.AdminPath+"/health", "database_error", map[string]string{
			"error": message, "since": since.UTC().Format(time.RFC3339),
		})
}

// NotifyDatabaseRecovered emits the database recovery event after mirror sync
// has completed and remote operation is safe to resume.
func (s *Server) NotifyDatabaseRecovered(ctx context.Context, since time.Time, duration time.Duration, replayed, conflicts int64) error {
	return s.NotifyAdministrators(ctx, "database_recovered", "Database connection recovered", "The remote database recovered and synchronization completed.",
		"/server/"+s.config.Server.AdminPath+"/health", "database_recovered", map[string]string{
			"since": since.UTC().Format(time.RFC3339), "duration": duration.String(),
			"replayed": strconv.FormatInt(replayed, 10), "conflicts": strconv.FormatInt(conflicts, 10),
		})
}
