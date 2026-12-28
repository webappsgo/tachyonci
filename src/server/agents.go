package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	commonformat "github.com/webappsgo/tachyonci/src/common/format"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
)

func agentInstallCommand(serverURL, token string) string {
	return "printf '%s\\n' " + shellQuoteAgentCommand(token) + " | tachyonci-agent --server " + shellQuoteAgentCommand(serverURL) + " --token-file -"
}

func shellQuoteAgentCommand(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

type managedAgent struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Hostname          string            `json:"hostname"`
	OS                string            `json:"os"`
	Arch              string            `json:"arch"`
	Version           string            `json:"version"`
	Tags              []string          `json:"tags"`
	Labels            map[string]string `json:"labels"`
	Status            string            `json:"status"`
	HealthLevel       string            `json:"-"`
	Health            json.RawMessage   `json:"health,omitempty"`
	IPAddress         string            `json:"-"`
	DetailPath        string            `json:"-"`
	UptimeSeconds     int64             `json:"-"`
	IntervalSeconds   int64             `json:"-"`
	LastMetricAt      time.Time         `json:"-"`
	ConnectedAt       time.Time         `json:"-"`
	ConnectedDuration time.Duration     `json:"-"`
	CreatedAt         time.Time         `json:"created_at"`
	LastSeen          time.Time         `json:"last_seen"`
}

type agentOwner struct {
	Type    string
	ID      int
	Name    string
	AgentID string
}

type agentRegistrationRequest struct {
	Hostname        string            `json:"hostname"`
	DisplayName     string            `json:"display_name,omitempty"`
	OS              string            `json:"os"`
	Arch            string            `json:"arch"`
	Version         string            `json:"version"`
	Tags            []string          `json:"tags"`
	Labels          map[string]string `json:"labels"`
	IntervalSeconds int64             `json:"interval_seconds"`
}

type agentHealthRequest struct {
	Version         string  `json:"version"`
	UpdateAvailable *string `json:"update_available"`
	UpdateRequired  *string `json:"update_required"`
	UptimeSeconds   *int64  `json:"uptime_seconds"`
	IntervalSeconds int64   `json:"interval_seconds"`
}

type agentTokenRequest struct {
	Name       string   `json:"name"`
	Tags       []string `json:"tags"`
	Expiration string   `json:"expiration"`
}

const maxAgentReportSamples = 100

type agentReportRequest struct {
	Samples []agentReportSample `json:"samples"`
}

type agentReportSample struct {
	RecordedAt    string          `json:"recorded_at"`
	CPUPercent    *float64        `json:"cpu_percent,omitempty"`
	MemoryPercent *float64        `json:"memory_percent,omitempty"`
	MemoryUsed    *uint64         `json:"memory_used_bytes,omitempty"`
	MemoryTotal   *uint64         `json:"memory_total_bytes,omitempty"`
	DiskPercent   *float64        `json:"disk_percent,omitempty"`
	DiskUsed      *uint64         `json:"disk_used_bytes,omitempty"`
	DiskTotal     *uint64         `json:"disk_total_bytes,omitempty"`
	NetworkRX     *uint64         `json:"network_rx_bytes,omitempty"`
	NetworkTX     *uint64         `json:"network_tx_bytes,omitempty"`
	Load1         *float64        `json:"load_1,omitempty"`
	Load5         *float64        `json:"load_5,omitempty"`
	Load15        *float64        `json:"load_15,omitempty"`
	CustomMetrics json.RawMessage `json:"custom_metrics,omitempty"`
}

func (s *Server) handleAgentRegistration(w http.ResponseWriter, r *http.Request, expectedOwner string) {
	if r.Method != http.MethodPost {
		writeAgentJSON(w, http.StatusMethodNotAllowed, false, nil, "METHOD_NOT_ALLOWED", "only POST is supported")
		return
	}
	owner, err := s.authenticateAgentToken(r)
	if err != nil || owner.Type != expectedOwner {
		writeAgentJSON(w, http.StatusUnauthorized, false, nil, "TOKEN_INVALID", "agent token is invalid or expired")
		return
	}
	var request agentRegistrationRequest
	if !decodeAgentJSON(w, r, &request) {
		return
	}
	if !validAgentRegistration(request) {
		writeAgentJSON(w, http.StatusBadRequest, false, nil, "INVALID_REGISTRATION", "hostname, operating system, architecture, and version are required")
		return
	}
	var name string
	if err := s.agentScan(r.Context(), `SELECT name FROM managed_agents WHERE id = ? AND owner_type = ? AND owner_id = ?`, []any{owner.AgentID, owner.Type, owner.ID}, &name); err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeAgentJSON(w, http.StatusInternalServerError, false, nil, "DATABASE_ERROR", "agent could not be registered")
		return
	}
	if name == "" || name == "Agent "+owner.AgentID[:8] {
		name = ""
		if validAgentDisplayName(request.DisplayName) {
			available, checkErr := s.agentNameAvailable(r.Context(), owner, request.DisplayName, owner.AgentID)
			if checkErr != nil {
				writeAgentJSON(w, http.StatusInternalServerError, false, nil, "DATABASE_ERROR", "agent could not be registered")
				return
			}
			if available {
				name = strings.TrimSpace(request.DisplayName)
			}
		}
	}
	baseName := name
	if baseName == "" {
		baseName = shortAgentHostname(request.Hostname)
	}
	name, err = s.uniqueAgentName(r.Context(), owner, baseName, owner.AgentID)
	if err != nil {
		writeAgentJSON(w, http.StatusInternalServerError, false, nil, "DATABASE_ERROR", "agent could not be registered")
		return
	}
	tags, _ := json.Marshal(request.Tags)
	labels, _ := json.Marshal(request.Labels)
	now := time.Now().UTC()
	peerIP := agentPeerIP(r.RemoteAddr)
	err = s.db.WriteForTable(r.Context(), "managed_agents", func(tx *sql.Tx) error {
		query, err := resolveServerSQL(`SELECT id FROM managed_agents WHERE id = ? AND owner_type = ? AND owner_id = ?`, s.db.GetType())
		if err != nil {
			return err
		}
		var existing string
		err = tx.QueryRowContext(r.Context(), query, owner.AgentID, owner.Type, owner.ID).Scan(&existing)
		if err == sql.ErrNoRows {
			query, err = resolveServerSQL(`INSERT INTO managed_agents (id, owner_type, owner_id, name, hostname, os, arch, version, tags, labels, health_json, status, ip_address, interval_seconds, connected_at, created_at, last_seen, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', 'online', ?, ?, ?, ?, ?, ?)`, s.db.GetType())
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(r.Context(), query, owner.AgentID, owner.Type, owner.ID, name, request.Hostname, request.OS, request.Arch, request.Version, string(tags), string(labels), peerIP, request.IntervalSeconds, now.Unix(), now.Unix(), now.Unix(), now.Unix())
			return err
		}
		if err != nil {
			return err
		}
		query, err = resolveServerSQL(`UPDATE managed_agents SET name = ?, hostname = ?, os = ?, arch = ?, version = ?, tags = ?, labels = ?, status = 'online', ip_address = ?, interval_seconds = ?, connected_at = COALESCE(connected_at, ?), last_seen = ?, updated_at = ? WHERE id = ? AND owner_type = ? AND owner_id = ?`, s.db.GetType())
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(r.Context(), query, name, request.Hostname, request.OS, request.Arch, request.Version, string(tags), string(labels), peerIP, request.IntervalSeconds, now.Unix(), now.Unix(), now.Unix(), owner.AgentID, owner.Type, owner.ID)
		return err
	})
	if err != nil {
		writeAgentJSON(w, http.StatusConflict, false, nil, "AGENT_CONFLICT", "agent registration conflicts with an existing agent")
		return
	}
	_ = s.touchAgentToken(r, owner.AgentID)
	writeAgentJSON(w, http.StatusOK, true, map[string]any{"agent_id": owner.AgentID, "name": name, "scope": owner.Type, "server_time": now}, "", "")
}

func (s *Server) handleAgentHealth(w http.ResponseWriter, r *http.Request, expectedOwner string) {
	if strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/report") {
		s.handleAgentReport(w, r, expectedOwner)
		return
	}
	if r.Method != http.MethodPost {
		writeAgentJSON(w, http.StatusMethodNotAllowed, false, nil, "METHOD_NOT_ALLOWED", "only POST is supported")
		return
	}
	owner, err := s.authenticateAgentToken(r)
	if err != nil || owner.Type != expectedOwner {
		writeAgentJSON(w, http.StatusUnauthorized, false, nil, "TOKEN_INVALID", "agent token is invalid or expired")
		return
	}
	var health agentHealthRequest
	if !decodeAgentJSON(w, r, &health) {
		return
	}
	if !validAgentHeartbeat(health) {
		writeAgentJSON(w, http.StatusBadRequest, false, nil, "INVALID_REPORT", "health report is invalid")
		return
	}
	encoded, _ := json.Marshal(health)
	now := time.Now().UTC()
	peerIP := agentPeerIP(r.RemoteAddr)
	result, err := s.agentExec(r.Context(), "managed_agents", `UPDATE managed_agents SET status = 'online', version = ?, health_json = ?, ip_address = ?, uptime_seconds = ?, interval_seconds = ?, last_seen = ?, updated_at = ? WHERE id = ? AND owner_type = ? AND owner_id = ? AND status <> 'pending'`, health.Version, string(encoded), peerIP, *health.UptimeSeconds, health.IntervalSeconds, now.Unix(), now.Unix(), owner.AgentID, owner.Type, owner.ID)
	if err == nil {
		var changed int64
		changed, err = result.RowsAffected()
		if err == nil && changed == 0 {
			writeAgentJSON(w, http.StatusForbidden, false, nil, "AGENT_NOT_REGISTERED", "agent must register before reporting")
			return
		}
	}
	if err == nil {
		err = s.touchAgentToken(r, owner.AgentID)
	}
	if err != nil {
		writeAgentJSON(w, http.StatusInternalServerError, false, nil, "DATABASE_ERROR", "health report could not be stored")
		return
	}
	writeAgentJSON(w, http.StatusOK, true, map[string]any{"received": true, "server_time": now}, "", "")
}

func (s *Server) handleAgentReport(w http.ResponseWriter, r *http.Request, expectedOwner string) {
	if r.Method != http.MethodPost {
		writeAgentJSON(w, http.StatusMethodNotAllowed, false, nil, "METHOD_NOT_ALLOWED", "only POST is supported")
		return
	}
	owner, err := s.authenticateAgentToken(r)
	if err != nil || owner.Type != expectedOwner {
		writeAgentJSON(w, http.StatusUnauthorized, false, nil, "TOKEN_INVALID", "agent token is invalid or expired")
		return
	}
	var report agentReportRequest
	if !decodeAgentJSON(w, r, &report) {
		return
	}
	if len(report.Samples) > maxAgentReportSamples {
		writeAgentJSON(w, http.StatusBadRequest, false, nil, "INVALID_REPORT", "report exceeds the maximum sample batch size")
		return
	}
	type storedSample struct {
		at            int64
		recordedAt    string
		metrics       string
		customMetrics any
	}
	stored := make([]storedSample, 0, len(report.Samples))
	var previous time.Time
	for _, sample := range report.Samples {
		at, metrics, custom, valid := validateAgentReportSample(sample)
		if !valid || (!previous.IsZero() && at.Before(previous)) {
			writeAgentJSON(w, http.StatusBadRequest, false, nil, "INVALID_REPORT", "report samples are invalid or out of order")
			return
		}
		previous = at
		stored = append(stored, storedSample{at: at.Unix(), recordedAt: at.Format(time.RFC3339Nano), metrics: metrics, customMetrics: custom})
	}
	now := time.Now().UTC()
	peerIP := agentPeerIP(r.RemoteAddr)
	err = s.db.WriteForTable(r.Context(), "managed_agents", func(tx *sql.Tx) error {
		query, err := resolveServerSQL(`UPDATE managed_agents SET status = 'online', ip_address = ?, last_seen = ?, updated_at = ? WHERE id = ? AND owner_type = ? AND owner_id = ? AND status <> 'pending'`, s.db.GetType())
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(r.Context(), query, peerIP, now.Unix(), now.Unix(), owner.AgentID, owner.Type, owner.ID)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return sql.ErrNoRows
		}
		for _, sample := range stored {
			query, err := resolveServerSQL(`INSERT INTO managed_agent_metrics (agent_id, collected_at, metrics_json, recorded_at, custom_metrics) VALUES (?, ?, ?, ?, ?)`, s.db.GetType())
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(r.Context(), query, owner.AgentID, sample.at, sample.metrics, sample.recordedAt, sample.customMetrics); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		writeAgentJSON(w, http.StatusInternalServerError, false, nil, "DATABASE_ERROR", "report could not be stored")
		return
	}
	_ = s.touchAgentToken(r, owner.AgentID)
	writeAgentJSON(w, http.StatusOK, true, map[string]any{"received": len(stored), "server_time": now}, "", "")
}

func validateAgentReportSample(sample agentReportSample) (time.Time, string, any, bool) {
	at, err := time.Parse(time.RFC3339Nano, sample.RecordedAt)
	if err != nil {
		return time.Time{}, "", nil, false
	}
	_, offset := at.Zone()
	if offset != 0 {
		return time.Time{}, "", nil, false
	}
	for _, percentage := range []*float64{sample.CPUPercent, sample.MemoryPercent, sample.DiskPercent} {
		if percentage != nil && (*percentage < 0 || *percentage > 100 || math.IsNaN(*percentage) || math.IsInf(*percentage, 0)) {
			return time.Time{}, "", nil, false
		}
	}
	for _, load := range []*float64{sample.Load1, sample.Load5, sample.Load15} {
		if load != nil && (*load < 0 || math.IsNaN(*load) || math.IsInf(*load, 0)) {
			return time.Time{}, "", nil, false
		}
	}
	metrics := map[string]any{}
	if sample.CPUPercent != nil {
		metrics["cpu_percent"] = *sample.CPUPercent
	}
	if sample.MemoryPercent != nil {
		metrics["memory_percent"] = *sample.MemoryPercent
	}
	if sample.MemoryUsed != nil {
		metrics["memory_used_bytes"] = *sample.MemoryUsed
	}
	if sample.MemoryTotal != nil {
		metrics["memory_total_bytes"] = *sample.MemoryTotal
	}
	if sample.DiskPercent != nil {
		metrics["disk_percent"] = *sample.DiskPercent
	}
	if sample.DiskUsed != nil {
		metrics["disk_used_bytes"] = *sample.DiskUsed
	}
	if sample.DiskTotal != nil {
		metrics["disk_total_bytes"] = *sample.DiskTotal
	}
	if sample.NetworkRX != nil {
		metrics["network_rx_bytes"] = *sample.NetworkRX
	}
	if sample.NetworkTX != nil {
		metrics["network_tx_bytes"] = *sample.NetworkTX
	}
	if sample.Load1 != nil {
		metrics["load_1"] = *sample.Load1
	}
	if sample.Load5 != nil {
		metrics["load_5"] = *sample.Load5
	}
	if sample.Load15 != nil {
		metrics["load_15"] = *sample.Load15
	}
	var custom any
	if len(sample.CustomMetrics) > 0 {
		var object map[string]json.RawMessage
		if json.Unmarshal(sample.CustomMetrics, &object) != nil || object == nil {
			return time.Time{}, "", nil, false
		}
		custom = string(sample.CustomMetrics)
	}
	if len(metrics) == 0 && custom == nil {
		return time.Time{}, "", nil, false
	}
	encoded, err := json.Marshal(metrics)
	if err != nil {
		return time.Time{}, "", nil, false
	}
	return at.UTC(), string(encoded), custom, true
}

func (s *Server) handleAgentPolicy(w http.ResponseWriter, r *http.Request, expectedOwner string) {
	owner, err := s.authenticateAgentToken(r)
	if err != nil || owner.Type != expectedOwner {
		writeAgentJSON(w, http.StatusUnauthorized, false, nil, "TOKEN_INVALID", "agent token is invalid or expired")
		return
	}
	if raw := r.URL.Query().Get("after_seq"); raw != "" {
		sequence, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || sequence < 0 {
			writeAgentJSON(w, http.StatusBadRequest, false, nil, "INVALID_SEQUENCE", "after_seq must be a non-negative integer")
			return
		}
	}
	writeAgentJSON(w, http.StatusOK, true, []any{}, "", "")
}

func (s *Server) handleAgentManagementAPI(w http.ResponseWriter, r *http.Request, ownerType string) {
	owner, ok := s.managementAgentOwner(w, r, ownerType)
	if !ok {
		return
	}
	base := "/api/" + s.config.Server.APIVersion
	if ownerType == "admin" {
		base += "/server/" + s.config.Server.AdminPath + "/agents"
	} else {
		base += "/users/agents"
	}
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	if path == "" {
		s.handleAgentCollection(w, r, owner)
		return
	}
	parts := strings.Split(path, "/")
	if len(parts) == 1 {
		s.handleAgentResource(w, r, owner, parts[0])
		return
	}
	if len(parts) == 2 && parts[1] == "token" && r.Method == http.MethodPost {
		s.handleAgentTokenRotation(w, r, owner, parts[0])
		return
	}
	if len(parts) == 2 && parts[1] == "metrics" && r.Method == http.MethodGet {
		s.handleAgentMetrics(w, r, owner, parts[0])
		return
	}
	http.NotFound(w, r)
}

func (s *Server) handleAgentCollection(w http.ResponseWriter, r *http.Request, owner agentOwner) {
	switch r.Method {
	case http.MethodGet:
		agents, err := s.listManagedAgents(r, owner)
		if err != nil {
			writeAgentJSON(w, http.StatusInternalServerError, false, nil, "DATABASE_ERROR", "agents could not be loaded")
			return
		}
		writeAgentJSON(w, http.StatusOK, true, agents, "", "")
	case http.MethodPost:
		var request agentTokenRequest
		if !decodeAgentJSON(w, r, &request) {
			return
		}
		if !validAgentExpiration(request.Expiration) {
			writeAgentJSON(w, http.StatusBadRequest, false, nil, "INVALID_EXPIRATION", "expiration must be 1h, 24h, 7d, or never")
			return
		}
		id, err := newAgentID()
		if err != nil {
			writeAgentJSON(w, http.StatusInternalServerError, false, nil, "TOKEN_ERROR", "agent token could not be generated")
			return
		}
		name := strings.TrimSpace(request.Name)
		if name == "" {
			name = "Agent " + id[:8]
		}
		if len(name) > 255 || strings.ContainsAny(name, "\r\n\x00") {
			writeAgentJSON(w, http.StatusBadRequest, false, nil, "INVALID_AGENT", "agent name is invalid")
			return
		}
		name, err = s.uniqueAgentName(r.Context(), owner, name, "")
		if err != nil {
			writeAgentJSON(w, http.StatusInternalServerError, false, nil, "DATABASE_ERROR", "agent name could not be checked")
			return
		}
		tags, _ := json.Marshal(request.Tags)
		now := time.Now().Unix()
		_, err = s.agentExec(r.Context(), "managed_agents", `INSERT INTO managed_agents (id, owner_type, owner_id, name, hostname, os, arch, version, tags, labels, health_json, status, created_at, last_seen, updated_at) VALUES (?, ?, ?, ?, ?, '', '', '', ?, '{}', '{}', 'pending', ?, ?, ?)`, id, owner.Type, owner.ID, name, name, string(tags), now, now, now)
		if err != nil {
			writeAgentJSON(w, http.StatusConflict, false, nil, "AGENT_CONFLICT", "agent could not be created")
			return
		}
		token, expiry, err := s.createAgentToken(r, owner, id, request.Expiration)
		if err != nil {
			_, _ = s.agentExec(r.Context(), "managed_agents", `DELETE FROM managed_agents WHERE id = ? AND owner_type = ? AND owner_id = ?`, id, owner.Type, owner.ID)
			writeAgentJSON(w, http.StatusInternalServerError, false, nil, "TOKEN_ERROR", "agent token could not be stored")
			return
		}
		writeAgentJSON(w, http.StatusCreated, true, map[string]any{"agent_id": id, "name": name, "token": token, "expires_at": expiry, "install_command": agentInstallCommand(s.publicServerURL(r), token)}, "", "")
	default:
		w.Header().Set("Allow", "GET, POST")
		writeAgentJSON(w, http.StatusMethodNotAllowed, false, nil, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (s *Server) handleAgentResource(w http.ResponseWriter, r *http.Request, owner agentOwner, id string) {
	switch r.Method {
	case http.MethodGet:
		agent, err := s.getManagedAgent(r, owner, id)
		if err != nil {
			writeAgentJSON(w, http.StatusNotFound, false, nil, "AGENT_NOT_FOUND", "agent was not found")
			return
		}
		writeAgentJSON(w, http.StatusOK, true, agent, "", "")
	case http.MethodPatch:
		agent, err := s.getManagedAgent(r, owner, id)
		if err != nil {
			writeAgentJSON(w, http.StatusNotFound, false, nil, "AGENT_NOT_FOUND", "agent was not found")
			return
		}
		var request struct {
			Name string   `json:"name"`
			Tags []string `json:"tags"`
		}
		if !decodeAgentJSON(w, r, &request) {
			return
		}
		name := strings.TrimSpace(request.Name)
		if name != "" {
			if len(name) > 255 || strings.ContainsAny(name, "\r\n\x00") {
				writeAgentJSON(w, http.StatusBadRequest, false, nil, "INVALID_AGENT", "agent name is invalid")
				return
			}
			name, err = s.uniqueAgentName(r.Context(), owner, name, agent.ID)
			if err != nil {
				writeAgentJSON(w, http.StatusInternalServerError, false, nil, "DATABASE_ERROR", "agent name could not be checked")
				return
			}
		}
		_, err = s.agentExec(r.Context(), "managed_agents", `UPDATE managed_agents SET name = COALESCE(NULLIF(?, ''), name), tags = COALESCE(?, tags), updated_at = ? WHERE id = ? AND owner_type = ? AND owner_id = ?`, name, nullableJSON(request.Tags), time.Now().Unix(), agent.ID, owner.Type, owner.ID)
		if err != nil {
			writeAgentJSON(w, http.StatusNotFound, false, nil, "AGENT_NOT_FOUND", "agent was not found")
			return
		}
		writeAgentJSON(w, http.StatusOK, true, map[string]any{"updated": true}, "", "")
	case http.MethodDelete:
		agent, err := s.getManagedAgent(r, owner, id)
		if err != nil {
			writeAgentJSON(w, http.StatusNotFound, false, nil, "AGENT_NOT_FOUND", "agent was not found")
			return
		}
		var result sql.Result
		err = s.db.WriteForTable(r.Context(), "managed_agents", func(tx *sql.Tx) error {
			query, err := resolveServerSQL(`DELETE FROM tokens WHERE agent_id = ? AND owner_type = ? AND owner_id = ?`, s.db.GetType())
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(r.Context(), query, agent.ID, owner.Type, owner.ID); err != nil {
				return err
			}
			query, err = resolveServerSQL(`DELETE FROM managed_agents WHERE id = ? AND owner_type = ? AND owner_id = ?`, s.db.GetType())
			if err != nil {
				return err
			}
			result, err = tx.ExecContext(r.Context(), query, agent.ID, owner.Type, owner.ID)
			return err
		})
		if err != nil {
			writeAgentJSON(w, http.StatusInternalServerError, false, nil, "DATABASE_ERROR", "agent could not be removed")
			return
		}
		count, _ := result.RowsAffected()
		if count == 0 {
			writeAgentJSON(w, http.StatusNotFound, false, nil, "AGENT_NOT_FOUND", "agent was not found")
			return
		}
		writeAgentJSON(w, http.StatusOK, true, map[string]any{"removed": true}, "", "")
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		writeAgentJSON(w, http.StatusMethodNotAllowed, false, nil, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (s *Server) handleAgentTokenRotation(w http.ResponseWriter, r *http.Request, owner agentOwner, id string) {
	agent, err := s.getManagedAgent(r, owner, id)
	if err != nil {
		writeAgentJSON(w, http.StatusNotFound, false, nil, "AGENT_NOT_FOUND", "agent was not found")
		return
	}
	var request agentTokenRequest
	if r.ContentLength != 0 && !decodeAgentJSON(w, r, &request) {
		return
	}
	if !validAgentExpiration(request.Expiration) {
		writeAgentJSON(w, http.StatusBadRequest, false, nil, "INVALID_EXPIRATION", "expiration must be 1h, 24h, 7d, or never")
		return
	}
	token, expiry, err := s.createAgentToken(r, owner, agent.ID, request.Expiration)
	if err != nil {
		writeAgentJSON(w, http.StatusInternalServerError, false, nil, "TOKEN_ERROR", "agent token could not be rotated")
		return
	}
	writeAgentJSON(w, http.StatusOK, true, map[string]any{"token": token, "expires_at": expiry}, "", "")
}

func (s *Server) handleAgentMetrics(w http.ResponseWriter, r *http.Request, owner agentOwner, id string) {
	agent, err := s.getManagedAgent(r, owner, id)
	if err != nil {
		writeAgentJSON(w, http.StatusNotFound, false, nil, "AGENT_NOT_FOUND", "agent was not found")
		return
	}
	metrics := make([]map[string]any, 0)
	err = s.agentRows(r.Context(), `SELECT collected_at, metrics_json, recorded_at, custom_metrics FROM managed_agent_metrics WHERE agent_id = ? ORDER BY collected_at ASC LIMIT 100`, []any{agent.ID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var at int64
			var content, recordedAt string
			var customMetrics sql.NullString
			if err := rows.Scan(&at, &content, &recordedAt, &customMetrics); err != nil {
				return err
			}
			var value any
			if json.Unmarshal([]byte(content), &value) == nil {
				if recordedAt == "" {
					recordedAt = time.Unix(at, 0).UTC().Format(time.RFC3339)
				}
				entry := map[string]any{"recorded_at": recordedAt, "metrics": value}
				if customMetrics.Valid {
					var custom any
					if json.Unmarshal([]byte(customMetrics.String), &custom) == nil {
						entry["custom_metrics"] = custom
					}
				}
				metrics = append(metrics, entry)
			}
		}
		return rows.Err()
	})
	if err != nil {
		writeAgentJSON(w, http.StatusInternalServerError, false, nil, "DATABASE_ERROR", "agent metrics could not be loaded")
		return
	}
	writeAgentJSON(w, http.StatusOK, true, metrics, "", "")
}

func (s *Server) handleAgentBinary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeAgentJSON(w, http.StatusMethodNotAllowed, false, nil, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	owner, err := s.authenticateAgentToken(r)
	if err != nil {
		w.Header().Set("WWW-Authenticate", "Bearer realm=\"tachyonci-agent\"")
		writeAgentJSON(w, http.StatusUnauthorized, false, nil, "TOKEN_INVALID", "agent token is invalid or expired")
		return
	}
	apiRoot := "/api/" + s.config.Server.APIVersion
	if strings.TrimSpace(s.config.Server.APIVersion) == "" {
		apiRoot = "/api/v1"
	}
	adminBase := apiRoot + "/server/" + s.config.Server.AdminPath + "/agents/agent/binaries/"
	userBase := apiRoot + "/users/agents/agent/binaries/"
	ownerType := ""
	name := ""
	if strings.HasPrefix(r.URL.Path, adminBase) {
		ownerType = "admin"
		name = strings.TrimPrefix(r.URL.Path, adminBase)
	} else if strings.HasPrefix(r.URL.Path, userBase) {
		ownerType = "user"
		name = strings.TrimPrefix(r.URL.Path, userBase)
	}
	if ownerType == "" || owner.Type != ownerType || filepath.Base(name) != name || name == r.URL.Path || strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}
	directory := filepath.Join(paths.DataDir(), "agent")
	if release, ok := discoverBinaryVersions("agent", directory)[strings.TrimSuffix(strings.TrimPrefix(name, paths.ProjectName+"-agent-"), ".exe")]; ok && strings.HasPrefix(name, paths.ProjectName+"-agent-") {
		path := filepath.Join(directory, name)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
		w.Header().Set("X-Checksum-SHA256", release.SHA256)
		w.Header().Set("Cache-Control", "private, no-store")
		_ = s.touchAgentToken(r, owner.AgentID)
		http.ServeFile(w, r, path)
		return
	}
	http.NotFound(w, r)
}

func (s *Server) authenticateAgentToken(r *http.Request) (agentOwner, error) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return agentOwner{}, errors.New("missing bearer token")
	}
	token := parts[1]
	if len(token) != 36 || token[3:4] != "_" {
		return agentOwner{}, errors.New("invalid agent token")
	}
	prefixOwner := map[string]string{"adm": "admin", "usr": "user", "org": "org"}[token[:3]]
	if prefixOwner == "" {
		return agentOwner{}, errors.New("invalid agent token owner")
	}
	hash := sha256.Sum256([]byte(token))
	var owner agentOwner
	var expiry sql.NullInt64
	if err := s.agentScan(r.Context(), `SELECT owner_type, owner_id, agent_id, expires_at FROM tokens WHERE token_hash = ? AND scope = 'agent'`, []any{hex.EncodeToString(hash[:])}, &owner.Type, &owner.ID, &owner.AgentID, &expiry); err != nil {
		return agentOwner{}, errors.New("unknown agent token")
	}
	if owner.Type != prefixOwner || owner.ID < 1 || owner.AgentID == "" || expiry.Valid && time.Now().Unix() >= expiry.Int64 {
		return agentOwner{}, errors.New("expired or mismatched agent token")
	}
	return owner, nil
}

func (s *Server) createAgentToken(r *http.Request, owner agentOwner, agentID, expiration string) (string, time.Time, error) {
	token, err := newScopedAgentToken(owner.Type)
	if err != nil {
		return "", time.Time{}, err
	}
	var expires any
	var expiry time.Time
	switch expiration {
	case "", "24h":
		expiry = time.Now().UTC().Add(24 * time.Hour)
	case "1h":
		expiry = time.Now().UTC().Add(time.Hour)
	case "7d":
		expiry = time.Now().UTC().Add(7 * 24 * time.Hour)
	case "never":
	default:
		return "", time.Time{}, errors.New("unsupported agent token expiration")
	}
	if !expiry.IsZero() {
		expires = expiry.Unix()
	}
	hash := sha256.Sum256([]byte(token))
	err = s.db.WriteForTable(r.Context(), "tokens", func(tx *sql.Tx) error {
		query, err := resolveServerSQL(`DELETE FROM tokens WHERE agent_id = ? AND owner_type = ? AND owner_id = ? AND scope = 'agent'`, s.db.GetType())
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(r.Context(), query, agentID, owner.Type, owner.ID); err != nil {
			return err
		}
		query = `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope, agent_id, expires_at) VALUES (?, ?, ?, ?, ?, 'agent', ?, ?)`
		if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
			query = `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope, agent_id, expires_at) VALUES ($1, $2, $3, $4, $5, 'agent', $6, $7)`
		}
		query, err = resolveServerSQL(query, s.db.GetType())
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(r.Context(), query, owner.Type, owner.ID, "agent:"+agentID, hex.EncodeToString(hash[:]), token[:8], agentID, expires)
		return err
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return token, expiry, nil
}

func newScopedAgentToken(ownerType string) (string, error) {
	prefixes := map[string]string{"admin": "adm_", "user": "usr_", "org": "org_"}
	prefix, ok := prefixes[ownerType]
	if !ok {
		return "", errors.New("invalid token owner")
	}
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	secret := make([]byte, 32)
	buffer := make([]byte, 48)
	for offset := 0; offset < len(secret); {
		if _, err := rand.Read(buffer); err != nil {
			return "", err
		}
		for _, value := range buffer {
			if value >= 248 {
				continue
			}
			secret[offset] = alphabet[int(value)%len(alphabet)]
			offset++
			if offset == len(secret) {
				break
			}
		}
	}
	return prefix + string(secret), nil
}

func newAgentID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", value[0:4], value[4:6], value[6:8], value[8:10], value[10:16]), nil
}

func (s *Server) managementAgentOwner(w http.ResponseWriter, r *http.Request, ownerType string) (agentOwner, bool) {
	if ownerType == "admin" {
		account := admin.FromContext(r.Context())
		if account == nil {
			writeAgentJSON(w, http.StatusUnauthorized, false, nil, "UNAUTHORIZED", "administrator authentication required")
			return agentOwner{}, false
		}
		return agentOwner{Type: "admin", ID: account.ID, Name: account.Username}, true
	}
	user := users.GetUserFromContext(r.Context())
	if user == nil {
		writeAgentJSON(w, http.StatusUnauthorized, false, nil, "UNAUTHORIZED", "user authentication required")
		return agentOwner{}, false
	}
	return agentOwner{Type: "user", ID: user.ID, Name: user.Username}, true
}

func (s *Server) requireUserBearerAPI(next http.Handler) http.Handler {
	return s.userMiddleware.Authenticate(next)
}

func (s *Server) listManagedAgents(r *http.Request, owner agentOwner) ([]managedAgent, error) {
	result := make([]managedAgent, 0)
	err := s.agentRows(r.Context(), `SELECT id, name, hostname, os, arch, version, tags, labels, health_json, status, ip_address, uptime_seconds, interval_seconds, COALESCE((SELECT MAX(collected_at) FROM managed_agent_metrics WHERE agent_id = managed_agents.id), 0), COALESCE((SELECT metrics_json FROM managed_agent_metrics WHERE agent_id = managed_agents.id ORDER BY collected_at DESC LIMIT 1), ''), COALESCE(connected_at, 0), created_at, last_seen FROM managed_agents WHERE owner_type = ? AND owner_id = ? ORDER BY name`, []any{owner.Type, owner.ID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item managedAgent
			var tags, labels, health, latestMetrics string
			var latestMetric, connected, created, seen int64
			if err := rows.Scan(&item.ID, &item.Name, &item.Hostname, &item.OS, &item.Arch, &item.Version, &tags, &labels, &health, &item.Status, &item.IPAddress, &item.UptimeSeconds, &item.IntervalSeconds, &latestMetric, &latestMetrics, &connected, &created, &seen); err != nil {
				return err
			}
			_ = json.Unmarshal([]byte(tags), &item.Tags)
			_ = json.Unmarshal([]byte(labels), &item.Labels)
			item.Health = json.RawMessage(health)
			item.CreatedAt, item.LastSeen = time.Unix(created, 0).UTC(), time.Unix(seen, 0).UTC()
			if latestMetric > 0 {
				item.LastMetricAt = time.Unix(latestMetric, 0).UTC()
			}
			if connected > 0 {
				item.ConnectedAt = time.Unix(connected, 0).UTC()
				item.ConnectedDuration = time.Since(item.ConnectedAt)
			}
			if item.Status != "pending" && time.Since(item.LastSeen) > 90*time.Second {
				item.Status = "offline"
			}
			var metrics agentPageMetrics
			metricsPresent := json.Valid([]byte(latestMetrics))
			if metricsPresent {
				metricsPresent = json.Unmarshal([]byte(latestMetrics), &metrics) == nil
			}
			staleSample := item.LastMetricAt.IsZero()
			intervalSeconds := item.IntervalSeconds
			if intervalSeconds <= 0 || intervalSeconds > maxAgentIntervalSeconds {
				intervalSeconds = 30
			}
			if !staleSample {
				staleSample = time.Since(item.LastMetricAt) > time.Duration(intervalSeconds*3)*time.Second
			}
			item.HealthLevel = agentPageHealthLevel(item.Status, metricsPresent, metrics, staleSample)
			result = append(result, item)
		}
		return rows.Err()
	})
	return result, err
}

func agentPeerIP(remoteAddr string) string {
	addr, err := netip.ParseAddr(remoteAddr)
	if err != nil {
		host, _, splitErr := net.SplitHostPort(remoteAddr)
		if splitErr != nil {
			return ""
		}
		addr, err = netip.ParseAddr(host)
	}
	if err != nil {
		return ""
	}
	return addr.WithZone("").Unmap().String()
}

func (s *Server) agentNameAvailable(ctx context.Context, owner agentOwner, name, exceptID string) (bool, error) {
	var count int
	err := s.agentScan(ctx, `SELECT COUNT(*) FROM managed_agents WHERE owner_type = ? AND owner_id = ? AND LOWER(name) = LOWER(?) AND id <> ?`, []any{owner.Type, owner.ID, name, exceptID}, &count)
	return count == 0, err
}

func (s *Server) uniqueAgentName(ctx context.Context, owner agentOwner, baseName, exceptID string) (string, error) {
	baseName = strings.TrimSpace(baseName)
	if baseName == "" {
		baseName = "Agent"
	}
	for suffix := 1; ; suffix++ {
		candidate := baseName
		if suffix > 1 {
			ending := fmt.Sprintf("-%d", suffix)
			runes := []rune(baseName)
			for len(string(runes))+len(ending) > 255 {
				runes = runes[:len(runes)-1]
			}
			candidate = string(runes) + ending
		}
		available, err := s.agentNameAvailable(ctx, owner, candidate, exceptID)
		if err != nil || available {
			return candidate, err
		}
	}
}

func validAgentDisplayName(name string) bool {
	name = strings.TrimSpace(name)
	return name != "" && len([]rune(name)) <= 80 && !strings.ContainsAny(name, "\r\n\x00")
}

func shortAgentHostname(hostname string) string {
	hostname = strings.TrimSpace(hostname)
	if short, _, ok := strings.Cut(hostname, "."); ok {
		hostname = short
	}
	return hostname
}

func formatAgentDuration(duration time.Duration) string { return commonformat.Duration(duration, "en") }

func (s *Server) getManagedAgent(r *http.Request, owner agentOwner, id string) (managedAgent, error) {
	items, err := s.listManagedAgents(r, owner)
	if err != nil {
		return managedAgent{}, err
	}
	for _, item := range items {
		if item.ID == id || item.Name == id {
			return item, nil
		}
	}
	return managedAgent{}, sql.ErrNoRows
}

func (s *Server) touchAgentToken(r *http.Request, id string) error {
	if s.userService == nil {
		return nil
	}
	return s.userService.TouchAgentToken(r.Context(), id)
}

func (s *Server) agentScan(ctx context.Context, query string, args []any, destination ...any) error {
	return s.db.Read(ctx, func(read database.ReadQuerier) error {
		resolved, err := s.agentSQL(query)
		if err != nil {
			return err
		}
		return read.QueryRow(resolved, args...).Scan(destination...)
	})
}

func (s *Server) agentRows(ctx context.Context, query string, args []any, consume func(*sql.Rows) error) error {
	return s.db.Read(ctx, func(read database.ReadQuerier) error {
		resolved, err := s.agentSQL(query)
		if err != nil {
			return err
		}
		rows, err := read.Query(resolved, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		return consume(rows)
	})
}

func (s *Server) agentExec(ctx context.Context, table, query string, args ...any) (sql.Result, error) {
	var result sql.Result
	err := s.db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
		resolved, err := resolveServerSQL(query, s.db.GetType())
		if err != nil {
			return err
		}
		result, err = tx.ExecContext(ctx, resolved, args...)
		return err
	})
	return result, err
}

func (s *Server) agentSQL(query string) (string, error) {
	return resolveServerSQL(query, s.db.GetType())
}

func (s *Server) publicServerURL(r *http.Request) string {
	if absolute, ok := s.BuildAbsoluteURL(r, "/"); ok {
		return strings.TrimSuffix(absolute, "/")
	}
	if s == nil || s.config == nil {
		return ""
	}
	return ""
}

func validAgentRegistration(request agentRegistrationRequest) bool {
	for _, value := range []string{request.Hostname, request.OS, request.Arch, request.Version} {
		if strings.TrimSpace(value) == "" || len(value) > 255 || strings.ContainsAny(value, "\r\n\x00") {
			return false
		}
	}
	if len(request.Tags) > 100 || len(request.Labels) > 100 || request.IntervalSeconds <= 0 || request.IntervalSeconds > maxAgentIntervalSeconds {
		return false
	}
	return true
}

const maxAgentIntervalSeconds = int64((1<<63 - 1) / int64(time.Second) / 3)

func validAgentHeartbeat(health agentHealthRequest) bool {
	return health.Version != "" && health.UpdateAvailable != nil && health.UpdateRequired != nil && health.UptimeSeconds != nil && *health.UptimeSeconds >= 0 && *health.UptimeSeconds <= maxAgentDurationSeconds && health.IntervalSeconds > 0 && health.IntervalSeconds <= maxAgentIntervalSeconds
}

const maxAgentDurationSeconds = int64((1<<63 - 1) / int64(time.Second))

func validAgentExpiration(expiration string) bool {
	return expiration == "" || expiration == "1h" || expiration == "24h" || expiration == "7d" || expiration == "never"
}

func nullableJSON(value any) any {
	if value == nil {
		return nil
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	return string(encoded)
}

func decodeAgentJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeAgentJSON(w, http.StatusBadRequest, false, nil, "INVALID_JSON", "request body is invalid")
		return false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeAgentJSON(w, http.StatusBadRequest, false, nil, "INVALID_JSON", "request body must contain one JSON object")
		return false
	}
	return true
}

func writeAgentJSON(w http.ResponseWriter, status int, ok bool, data any, code, message string) {
	w.Header().Set("Cache-Control", "no-store")
	response := map[string]any{"ok": ok}
	if ok {
		response["data"] = data
	} else {
		response["error"], response["message"] = code, message
	}
	writePreferenceJSON(w, status, response)
}
