package server

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

func (s *Server) handleInternalMetrics(w http.ResponseWriter, r *http.Request) {
	settings := s.currentMetricsConfig()
	if r.URL.Path == "/metrics" || strings.HasPrefix(r.URL.Path, "/metrics/") {
		if !settings.RootEnabled {
			http.NotFound(w, r)
			return
		}
	}
	service := metricsServiceFromPath(r.URL.Path)
	if service != "prometheus" && service != "grafana" && service != "loki" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if !s.authorizeMetricsService(w, r, service) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	switch service {
	case "prometheus":
		s.metricsExporter.SetOptions(settings.IncludeSystem, settings.IncludeRuntime)
		s.metricsHandler.ServeMetrics(w, r)
	case "grafana":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(grafanaDashboard())
	case "loki":
		s.serveLokiMetrics(w, r)
	default:
		localizedHTTPError(w, r, http.StatusNotFound, "errors.metrics_service_not_found")
	}
}
func metricsServiceFromPath(path string) string {
	trimmed := strings.Trim(path, "/")
	parts := strings.Split(trimmed, "/")
	for index, part := range parts {
		if part == "metrics" && index+1 < len(parts) {
			service := parts[index+1]
			if service == "prometheus" || service == "grafana" || service == "loki" {
				return service
			}
			return ""
		}
	}
	return "prometheus"
}

func (s *Server) authorizeMetricsService(w http.ResponseWriter, r *http.Request, service string) bool {
	metricsConfig := s.currentMetricsConfig()
	if !metricsConfig.Enabled {
		http.NotFound(w, r)
		return false
	}
	if metricsConfig.AllowUnauthenticated {
		return true
	}
	token := ""
	if value := r.Header.Get("Authorization"); value != "" {
		scheme, credential, ok := strings.Cut(value, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || credential == "" || strings.ContainsAny(credential, " \t\r\n") {
			w.Header().Set("WWW-Authenticate", `Bearer realm="tachyonci-metrics", error="invalid_request"`)
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		token = credential
	}
	expected := metricsConfig.Tokens[service]
	if token == "" || expected == "" || subtle.ConstantTimeCompare([]byte(token), []byte(expected)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="tachyonci-metrics"`)
		localizedHTTPError(w, r, http.StatusUnauthorized, "errors.metrics_authentication_required")
		return false
	}
	return true
}

type lokiDeliveryStatus struct {
	Enabled         bool       `json:"enabled"`
	State           string     `json:"state"`
	QueueDepth      int        `json:"queue_depth"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	LastFailureCode *string    `json:"last_failure_code"`
}

func (s *Server) serveLokiMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(lokiDeliveryStatus{State: "disabled"})
}

func grafanaDashboard() map[string]any {
	categories := []struct {
		Title string
		Expr  string
		Type  string
	}{
		{"API requests", "tachyonci_api_requests_total", "timeseries"},
		{"API errors", "tachyonci_api_errors_total", "stat"},
		{"API latency", "tachyonci_api_latency_seconds_avg", "timeseries"},
		{"Builds", "tachyonci_builds_running", "stat"},
		{"Build duration", "tachyonci_build_duration_seconds_avg", "timeseries"},
		{"Nodes", "tachyonci_nodes_online", "stat"},
		{"System CPU", "tachyonci_system_cpu_usage_percent", "gauge"},
		{"System memory", "tachyonci_system_memory_usage_bytes", "gauge"},
		{"Users", "tachyonci_users_total", "stat"},
		{"Security scans", "rate(tachyonci_security_scans_total[5m])", "timeseries"},
	}
	panels := make([]map[string]any, 0, len(categories))
	for index, category := range categories {
		panels = append(panels, map[string]any{
			"id": index + 1, "title": category.Title, "type": category.Type, "datasource": map[string]string{"type": "prometheus", "uid": "${DS_PROMETHEUS}"},
			"targets": []map[string]any{{"refId": "A", "expr": category.Expr, "legendFormat": "{{__name__}}"}},
			"gridPos": map[string]int{"h": 8, "w": 12, "x": (index % 2) * 12, "y": (index / 2) * 8},
		})
	}
	return map[string]any{
		"id": nil, "uid": "tachyonci-overview", "title": "TachyonCI Overview", "schemaVersion": 42, "version": 1, "refresh": "30s",
		"timezone": "browser", "time": map[string]string{"from": "now-6h", "to": "now"},
		"templating": map[string]any{"list": []map[string]any{{"name": "DS_PROMETHEUS", "type": "datasource", "query": "prometheus", "current": map[string]string{"text": "Prometheus", "value": "prometheus"}}}},
		"panels":     panels,
	}
}
