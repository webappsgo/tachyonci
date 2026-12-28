package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	users "github.com/webappsgo/tachyonci/src/user"
)

type agentPageData struct {
	PageData
	Mode           string
	Agents         []managedAgent
	OnlineAgents   int
	OfflineAgents  int
	PendingAgents  int
	SelectedAgent  *managedAgent
	AgentHealth    agentHealthRequest
	AgentMetrics   agentPageMetrics
	MetricsPresent bool
	Connection     string
	HealthLevel    string
	Uptime         time.Duration
	AgentTags      string
	AgentToken     string
	InstallCommand string
	ActionURL      string
	Notice         string
	Error          string
}

func (s *Server) handleAdminAgentsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		localizedHTTPError(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	owner := agentOwner{Type: "admin", ID: account.ID, Name: account.Username}
	s.renderAgentManagementPage(w, r, owner, &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}, true)
}

func (s *Server) handleUserAgentsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user := users.GetUserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	owner := agentOwner{Type: "user", ID: user.ID, Name: user.Username}
	s.renderAgentManagementPage(w, r, owner, &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}, false)
}

func (s *Server) renderAgentManagementPage(w http.ResponseWriter, r *http.Request, owner agentOwner, user *UserContext, isAdmin bool) {
	page := agentPageData{PageData: PageData{Active: "agents", User: user}, Mode: "list"}
	page.ActionURL = "/users/agents"
	if isAdmin {
		page.ActionURL = "/server/" + s.config.Server.AdminPath + "/agents"
	}
	if isAdmin {
		base := "/server/" + s.config.Server.AdminPath + "/agents"
		subpath := strings.Trim(strings.TrimPrefix(r.URL.EscapedPath(), base), "/")
		switch subpath {
		case "add":
			page.Mode = "add"
			page.ActionURL += "/add"
		case "remove":
			page.Mode = "remove"
			page.ActionURL += "/remove"
		case "":
		default:
			if strings.Contains(subpath, "/") {
				http.NotFound(w, r)
				return
			}
			if _, err := url.PathUnescape(subpath); err != nil {
				http.NotFound(w, r)
				return
			}
			page.Mode = "detail"
			page.ActionURL = base + "/" + subpath
		}
	}
	titleKey := "agent_page.title_list"
	switch page.Mode {
	case "add":
		titleKey = "agent_page.title_add"
	case "remove":
		titleKey = "agent_page.title_remove"
	case "detail":
		titleKey = "agent_page.title_detail"
	}
	page.Title = i18n.T(requestPageLanguage(r), titleKey)
	s.populatePageData(&page.PageData, r)
	page.NoIndex = true
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			page.Error = i18n.T(page.Lang, "agent_page.error_form_read")
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			page.Error = i18n.T(page.Lang, "agent_page.error_form_expired")
		} else {
			s.applyAgentPageAction(r, owner, &page)
		}
		if page.Error != "" {
			w.WriteHeader(http.StatusBadRequest)
		}
	} else if r.URL.Query().Get("saved") == "1" {
		page.Notice = i18n.T(page.Lang, "agent_page.notice_saved")
	}
	if page.Mode == "detail" || page.Mode == "confirm_remove" {
		id, err := url.PathUnescape(strings.TrimPrefix(page.ActionURL, "/server/"+s.config.Server.AdminPath+"/agents/"))
		if page.Mode == "confirm_remove" && page.SelectedAgent != nil {
			id = page.SelectedAgent.ID
		} else if err != nil {
			http.NotFound(w, r)
			return
		}
		selected := managedAgent{}
		if page.SelectedAgent != nil && page.Mode == "confirm_remove" {
			selected = *page.SelectedAgent
		} else if selected, err = s.getManagedAgent(r, owner, id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				http.NotFound(w, r)
				return
			}
			s.handleError(w, r, http.StatusInternalServerError, "Failed to load agent", err)
			return
		}
		page.SelectedAgent = &selected
		page.AgentTags = strings.Join(selected.Tags, ", ")
		if selected.Status != "pending" {
			selected.Status = "online"
			if time.Since(selected.LastSeen) > 90*time.Second {
				selected.Status = "offline"
			}
		}
		switch selected.Status {
		case "online":
			page.Connection = "Online"
		case "offline":
			page.Connection = "Offline"
		default:
			page.Connection = "Pending"
		}
		_ = json.Unmarshal(selected.Health, &page.AgentHealth)
		var latestMetrics string
		metricsErr := s.agentScan(r.Context(), `SELECT metrics_json FROM managed_agent_metrics WHERE agent_id = ? ORDER BY collected_at DESC LIMIT 1`, []any{selected.ID}, &latestMetrics)
		if metricsErr == nil {
			page.MetricsPresent = json.Valid([]byte(latestMetrics))
			if page.MetricsPresent {
				_ = json.Unmarshal([]byte(latestMetrics), &page.AgentMetrics)
			}
		} else if !errors.Is(metricsErr, sql.ErrNoRows) {
			s.handleError(w, r, http.StatusInternalServerError, "Failed to load agent metrics", metricsErr)
			return
		}
		staleSample := selected.LastMetricAt.IsZero()
		intervalSeconds := selected.IntervalSeconds
		if intervalSeconds <= 0 || intervalSeconds > maxAgentIntervalSeconds {
			intervalSeconds = 30
		}
		if !staleSample {
			staleSample = time.Since(selected.LastMetricAt) > time.Duration(intervalSeconds*3)*time.Second
		}
		page.HealthLevel = agentPageHealthLevel(selected.Status, page.MetricsPresent, page.AgentMetrics, staleSample)
		if selected.UptimeSeconds >= 0 && selected.UptimeSeconds <= maxAgentDurationSeconds {
			page.Uptime = time.Duration(selected.UptimeSeconds) * time.Second
		}
	}
	agents, err := s.listManagedAgents(r, owner)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to load agents", err)
		return
	}
	page.Agents = agents
	for _, agent := range agents {
		switch agent.Status {
		case "online":
			page.OnlineAgents++
		case "offline":
			page.OfflineAgents++
		case "pending":
			page.PendingAgents++
		}
	}
	if isAdmin {
		for index := range page.Agents {
			page.Agents[index].DetailPath = url.PathEscape(page.Agents[index].Name)
		}
	}
	layout := "layout/public.tmpl"
	if isAdmin {
		layout = "layout/admin.tmpl"
	}
	if err := s.templateRenderer.Render(w, layout, "admin/agents.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func agentPageHealthLevel(status string, hasMetrics bool, metrics agentPageMetrics, staleSample bool) string {
	if status == "offline" {
		return "Error"
	}
	if !hasMetrics || staleSample {
		return "Warn"
	}
	if metrics.CPUPercent >= 95 || metrics.MemoryPercent >= 95 || metrics.DiskPercent >= 95 {
		return "Error"
	}
	if metrics.CPUPercent >= 80 || metrics.MemoryPercent >= 80 || metrics.DiskPercent >= 80 {
		return "Warn"
	}
	return "Good"
}

type agentPageMetrics struct {
	CPUPercent       float64 `json:"cpu_percent"`
	MemoryPercent    float64 `json:"memory_percent"`
	MemoryUsedBytes  uint64  `json:"memory_used_bytes"`
	MemoryTotalBytes uint64  `json:"memory_total_bytes"`
	DiskPercent      float64 `json:"disk_percent"`
	DiskUsedBytes    uint64  `json:"disk_used_bytes"`
	DiskTotalBytes   uint64  `json:"disk_total_bytes"`
	NetworkRXBytes   uint64  `json:"network_rx_bytes"`
	NetworkTXBytes   uint64  `json:"network_tx_bytes"`
	Load1            float64 `json:"load_1"`
	Load5            float64 `json:"load_5"`
	Load15           float64 `json:"load_15"`
}

func (s *Server) applyAgentPageAction(r *http.Request, owner agentOwner, page *agentPageData) {
	action := r.FormValue("action")
	if (action == "create" || action == "rotate") && !validAgentExpiration(r.FormValue("expiration")) {
		page.Error = i18n.T(page.Lang, "agent_page.error_expiration")
		return
	}
	if action == "select_remove" {
		if page.Mode != "remove" {
			page.Error = i18n.T(page.Lang, "agent_page.error_action")
			return
		}
		selected, err := s.getManagedAgent(r, owner, r.FormValue("agent_id"))
		if err != nil {
			page.Error = i18n.T(page.Lang, "agent_page.error_not_found")
			return
		}
		page.SelectedAgent = &selected
		page.Mode = "confirm_remove"
		return
	}
	if action == "delete" {
		if page.Mode != "remove" || r.FormValue("confirm") != "yes" {
			page.Error = i18n.T(page.Lang, "agent_page.error_action")
			return
		}
		id := r.FormValue("agent_id")
		missing := false
		err := s.db.WriteForTable(r.Context(), "managed_agents", func(tx *sql.Tx) error {
			query, err := resolveServerSQL(`DELETE FROM tokens WHERE agent_id = ? AND owner_type = ? AND owner_id = ? AND scope = 'agent'`, s.db.GetType())
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(r.Context(), query, id, owner.Type, owner.ID); err != nil {
				return err
			}
			query, err = resolveServerSQL(`DELETE FROM managed_agents WHERE id = ? AND owner_type = ? AND owner_id = ?`, s.db.GetType())
			if err != nil {
				return err
			}
			result, err := tx.ExecContext(r.Context(), query, id, owner.Type, owner.ID)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err != nil {
				return err
			}
			missing = count == 0
			if missing {
				return sql.ErrNoRows
			}
			return nil
		})
		if err != nil {
			if missing {
				page.Error = i18n.T(page.Lang, "agent_page.error_not_found")
			} else {
				page.Error = i18n.T(page.Lang, "agent_page.error_remove")
			}
			return
		}
		page.Notice = i18n.T(page.Lang, "agent_page.notice_removed")
		page.Mode = "remove"
		return
	}
	if action == "rotate" {
		id := r.FormValue("agent_id")
		if _, err := s.getManagedAgent(r, owner, id); err != nil {
			page.Error = i18n.T(page.Lang, "agent_page.error_not_found")
			return
		}
		token, _, err := s.createAgentToken(r, owner, id, r.FormValue("expiration"))
		if err != nil {
			page.Error = i18n.T(page.Lang, "agent_page.error_rotate")
			return
		}
		page.AgentToken = token
		page.InstallCommand = agentInstallCommand(s.publicServerURL(r), token)
		page.Notice = i18n.T(page.Lang, "agent_page.notice_rotated")
		return
	}
	if action == "update" {
		id := r.FormValue("agent_id")
		if _, err := s.getManagedAgent(r, owner, id); err != nil {
			page.Error = i18n.T(page.Lang, "agent_page.error_not_found")
			return
		}
		tagsJSON, err := json.Marshal(splitAgentTags(r.FormValue("tags")))
		if err != nil {
			page.Error = i18n.T(page.Lang, "agent_page.error_tags")
			return
		}
		result, err := s.agentExec(r.Context(), "managed_agents", `UPDATE managed_agents SET tags = ?, updated_at = ? WHERE id = ? AND owner_type = ? AND owner_id = ?`, string(tagsJSON), time.Now().Unix(), id, owner.Type, owner.ID)
		if err != nil {
			page.Error = i18n.T(page.Lang, "agent_page.error_settings")
			return
		}
		count, _ := result.RowsAffected()
		if count == 0 {
			page.Error = i18n.T(page.Lang, "agent_page.error_not_found")
			return
		}
		page.Notice = i18n.T(page.Lang, "agent_page.notice_saved")
		return
	}
	if action != "create" {
		page.Error = i18n.T(page.Lang, "agent_page.error_action")
		return
	}
	id, err := newAgentID()
	if err != nil {
		page.Error = i18n.T(page.Lang, "agent_page.error_generate")
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = "Agent " + id[:8]
	}
	if len(name) > 255 || strings.ContainsAny(name, "\r\n\x00") {
		page.Error = i18n.T(page.Lang, "agent_page.error_name")
		return
	}
	name, err = s.uniqueAgentName(r.Context(), owner, name, "")
	if err != nil {
		page.Error = i18n.T(page.Lang, "agent_page.error_name_check")
		return
	}
	tags := splitAgentTags(r.FormValue("tags"))
	tagsJSON, _ := json.Marshal(tags)
	now := time.Now().Unix()
	_, err = s.agentExec(r.Context(), "managed_agents", `INSERT INTO managed_agents (id, owner_type, owner_id, name, hostname, os, arch, version, tags, labels, health_json, status, created_at, last_seen, updated_at) VALUES (?, ?, ?, ?, ?, '', '', '', ?, '{}', '{}', 'pending', ?, ?, ?)`, id, owner.Type, owner.ID, name, name, string(tagsJSON), now, now, now)
	if err != nil {
		page.Error = i18n.T(page.Lang, "agent_page.error_name_create")
		return
	}
	token, _, err := s.createAgentToken(r, owner, id, r.FormValue("expiration"))
	if err != nil {
		_, _ = s.agentExec(r.Context(), "managed_agents", `DELETE FROM managed_agents WHERE id = ? AND owner_type = ? AND owner_id = ?`, id, owner.Type, owner.ID)
		page.Error = i18n.T(page.Lang, "agent_page.error_token_store")
		return
	}
	page.AgentToken = token
	page.InstallCommand = agentInstallCommand(s.publicServerURL(r), token)
	page.Notice = i18n.T(page.Lang, "agent_page.notice_token_once")
}

func splitAgentTags(raw string) []string {
	tags := make([]string, 0)
	seen := make(map[string]struct{})
	for _, tag := range strings.Split(raw, ",") {
		tag = strings.TrimSpace(tag)
		if tag == "" || len(tag) > 64 {
			continue
		}
		if _, exists := seen[tag]; !exists {
			seen[tag] = struct{}{}
			tags = append(tags, tag)
		}
	}
	return tags
}
