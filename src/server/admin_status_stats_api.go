package server

import (
	"net/http"
	"runtime"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

type adminStatusCheck struct {
	Status string `json:"status"`
	Code   string `json:"code"`
}

func statusCheckCode(name, status string) string {
	switch status {
	case "ok", "degraded", "error":
		return name + "_" + status
	default:
		return name + "_error"
	}
}

func (s *Server) handleAdminStatusAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
		return
	}
	if admin.FromContext(r.Context()) == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")

	startedAt := s.startedAt.UTC().Truncate(time.Second)
	if startedAt.IsZero() {
		startedAt = time.Now().UTC().Truncate(time.Second)
	}
	checks := runtimeHealthSnapshot{Database: "error", Cache: "ok", Disk: "ok", Scheduler: "ok"}
	if s.healthState != nil {
		checks = s.healthState.get()
	}
	items := []adminStatusCheck{
		{Status: normalizeAdminHealthStatus(checks.Database), Code: statusCheckCode("database", checks.Database)},
		{Status: normalizeAdminHealthStatus(checks.Cache), Code: statusCheckCode("cache", checks.Cache)},
		{Status: normalizeAdminHealthStatus(checks.Disk), Code: statusCheckCode("disk", checks.Disk)},
		{Status: normalizeAdminHealthStatus(checks.Scheduler), Code: statusCheckCode("scheduler", checks.Scheduler)},
	}
	if s.config.Cluster.Enabled {
		items = append(items, adminStatusCheck{Status: "degraded", Code: "cluster_degraded"})
	}
	if len(s.config.StartupHealthReasons) > 0 {
		items = append(items, adminStatusCheck{Status: "degraded", Code: "startup_degraded"})
	}
	if s.maintenance.Load() {
		items = append(items, adminStatusCheck{Status: "degraded", Code: "maintenance_degraded"})
	}
	if s.shuttingDown.Load() {
		items = append(items, adminStatusCheck{Status: "error", Code: "shutdown_error"})
	}
	health := "ok"
	for _, check := range items {
		if check.Status == "error" {
			health = "error"
			break
		}
		if check.Status == "degraded" {
			health = "degraded"
		}
	}
	apiresponse.Success(w, map[string]any{
		"version":        config.Version(),
		"started_at":     startedAt,
		"uptime_seconds": max(0, int64(time.Since(startedAt).Seconds())),
		"health":         health,
		"checks":         items,
	})
}

func normalizeAdminHealthStatus(status string) string {
	switch status {
	case "ok", "degraded", "error":
		return status
	default:
		return "error"
	}
}

func (s *Server) handleAdminStatsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
		return
	}
	if admin.FromContext(r.Context()) == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")

	var requestsTotal int64
	var requests24h int64
	var activeRequests int
	if s.requestStats != nil {
		requestsTotal, requests24h, activeRequests = s.requestStats.snapshot(time.Now())
	}
	var databaseConnections *int
	if stats, available := s.db.ConnectionStats(); available {
		inUse := stats.InUse
		databaseConnections = &inUse
	}
	var usersTotal *int
	if s.config.Server.UsersEnabled && s.userService != nil {
		if count, err := s.userService.Count(r.Context()); err == nil {
			usersTotal = &count
		}
	}
	var resourcesTotal *int64
	if s.projectService != nil && s.db != nil {
		var projectCount int64
		if err := s.db.Read(r.Context(), func(read database.ReadQuerier) error {
			return read.QueryRow("SELECT COUNT(*) FROM projects").Scan(&projectCount)
		}); err == nil {
			resourcesTotal = &projectCount
		}
	}
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	intervalEnd := time.Now().UTC().Truncate(time.Second)
	apiresponse.Success(w, map[string]any{
		"interval_timestamp":   intervalEnd,
		"interval_seconds":     int64(24 * time.Hour / time.Second),
		"requests_total":       requestsTotal,
		"requests_per_second":  float64(requests24h) / (24 * 60 * 60),
		"active_requests":      activeRequests,
		"goroutines":           runtime.NumGoroutine(),
		"memory_bytes":         memory.Alloc,
		"database_connections": databaseConnections,
		"users_total":          usersTotal,
		"organizations_total":  nil,
		"resources_total":      resourcesTotal,
	})
}
