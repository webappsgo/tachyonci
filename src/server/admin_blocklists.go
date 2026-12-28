package server

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/blocklist"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

// AdminBlocklistSource is the status and source metadata shown in the admin UI.
type AdminBlocklistSource struct {
	ID          string `json:"id"`
	Name        string `json:"-"`
	Type        string `json:"type"`
	URL         string `json:"url"`
	Format      string `json:"format"`
	Enabled     bool   `json:"enabled"`
	RuleCount   int    `json:"rule_count"`
	FileSize    int64  `json:"file_size"`
	LastUpdated string `json:"last_updated"`
	LastError   string `json:"last_error"`
	Health      string `json:"health"`
	Builtin     bool   `json:"builtin"`
}

func (s *Server) handleAdminBlocklists(w http.ResponseWriter, r *http.Request, account *UserContext) {
	lang := requestPageLanguage(r)
	data := AdminSectionPageData{
		PageData:          PageData{Title: i18n.T(lang, "admin.blocklists_page.title"), Active: "blocklists", User: account},
		Description:       i18n.T(lang, "admin.blocklists_page.description"),
		BlocklistsSection: true,
	}
	if s.config != nil {
		settings := s.config.Server.Blocklists
		data.BlocklistsEnabled = settings.Enabled
		data.BlocklistsAutoUpdate = settings.AutoUpdate
		data.BlocklistsAction = settings.Action
		data.BlocklistsRejectMessage = settings.RejectMessage
		data.BlocklistsLogBlocked = settings.LogBlocked
		for _, source := range s.adminBlocklistSources() {
			data.BlocklistTotalRules += source.RuleCount
		}
		data.BlocklistBlockedToday = s.blockedRequestsLast24Hours(time.Now())
	}
	if r.Method == http.MethodGet && r.URL.Query().Get("ip") != "" {
		data.BlocklistIP = strings.TrimSpace(r.URL.Query().Get("ip"))
		if _, err := netip.ParseAddr(data.BlocklistIP); err != nil {
			data.Error = i18n.T(lang, "admin.blocklists_page.error_invalid_ip")
		} else {
			data.BlocklistChecked = true
			if s.blocklistManager != nil {
				data.BlocklistMatches, _ = s.blocklistManager.MatchIPDetails(data.BlocklistIP)
			}
		}
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = i18n.T(lang, "admin.blocklists_page.error_form_read")
			w.WriteHeader(http.StatusBadRequest)
		} else if s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = i18n.T(lang, "admin.blocklists_page.error_form_expired")
			w.WriteHeader(http.StatusBadRequest)
		} else {
			action := r.FormValue("action")
			relativePath := strings.TrimPrefix(r.URL.Path, "/server/"+s.config.Server.AdminPath)
			switch {
			case relativePath == "/network/blocklists/sources":
				action = "add_source"
			case strings.HasPrefix(relativePath, "/network/blocklists/sources/"):
				name := strings.TrimPrefix(relativePath, "/network/blocklists/sources/")
				if strings.HasSuffix(name, "/remove") {
					name = strings.TrimSuffix(name, "/remove")
					action = "remove_source"
				} else {
					action = "toggle_source"
				}
				r.Form.Set("action", action)
				r.Form.Set("id", name)
				if action == "toggle_source" {
					enabled := ""
					for _, value := range r.PostForm["enabled"] {
						if value == "on" {
							enabled = "on"
							break
						}
					}
					r.Form.Set("enabled", enabled)
				}
			case relativePath == "/network/blocklists/update":
				action = "update_all"
			case strings.HasPrefix(relativePath, "/network/blocklists/update/"):
				action = "update_source"
				r.Form.Set("id", strings.TrimPrefix(relativePath, "/network/blocklists/update/"))
			}
			switch action {
			case "check":
				data.BlocklistIP = strings.TrimSpace(r.FormValue("ip"))
				if _, err := netip.ParseAddr(data.BlocklistIP); err != nil {
					data.Error = i18n.T(lang, "admin.blocklists_page.error_invalid_ip")
				} else {
					data.BlocklistChecked = true
					if s.blocklistManager != nil {
						data.BlocklistMatches, _ = s.blocklistManager.MatchIPDetails(data.BlocklistIP)
					}
				}
			case "save_settings":
				settings := s.config.Server.Blocklists
				settings.Enabled = r.FormValue("enabled") == "on"
				settings.AutoUpdate = r.FormValue("auto_update") == "on"
				settings.LogBlocked = r.FormValue("log_blocked") == "on"
				settings.Action = r.FormValue("action_mode")
				settings.RejectMessage = r.FormValue("reject_message")
				if err := config.SetBlocklistsConfig(settings); err != nil {
					data.Error = err.Error()
				} else {
					s.config.Server.Blocklists = settings
					s.startBlocklistUpdateIfNeeded()
					data.Notice = i18n.T(lang, "admin.blocklists_page.saved")
				}
			case "add_source":
				source := blocklist.Source{ID: r.FormValue("id"), Type: r.FormValue("type"), URL: r.FormValue("url"), Format: r.FormValue("format"), Enabled: r.FormValue("enabled") != "0"}
				if source.Format == "" {
					source.Format = "auto"
				}
				settings := s.config.Server.Blocklists
				settings.ExtraSources = append(settings.ExtraSources, source)
				if s.blocklistManager == nil {
					data.Error = i18n.T(lang, "admin.blocklists_page.error_unavailable")
				} else if err := blocklist.ValidateSource(source); err != nil {
					data.Error = err.Error()
				} else if err := s.blocklistManager.AddSource(source); err != nil {
					data.Error = err.Error()
				} else if err := config.SetBlocklistsConfig(settings); err != nil {
					_ = s.blocklistManager.RemoveSource(source.ID)
					data.Error = err.Error()
				} else {
					s.config.Server.Blocklists = settings
					s.startBlocklistUpdateIfNeeded()
					data.Notice = i18n.T(lang, "admin.blocklists_page.source_added")
				}
			case "remove_source", "toggle_source":
				id := r.FormValue("id")
				if id == blocklist.BuiltinID {
					data.Error = i18n.T(lang, "admin.blocklists_page.error_builtin")
				} else if r.FormValue("action") == "remove_source" && r.FormValue("confirm") != id {
					data.Error = i18n.T(lang, "admin.blocklists_page.error_confirm_remove")
				} else if r.FormValue("action") == "remove_source" && s.blocklistManager == nil {
					data.Error = i18n.T(lang, "admin.blocklists_page.error_unavailable")
				} else {
					settings := s.config.Server.Blocklists
					found := false
					var previous blocklist.Source
					for index := range settings.ExtraSources {
						if settings.ExtraSources[index].ID != id {
							continue
						}
						found = true
						previous = settings.ExtraSources[index]
						if r.FormValue("action") == "remove_source" {
							settings.ExtraSources = append(settings.ExtraSources[:index], settings.ExtraSources[index+1:]...)
						} else {
							settings.ExtraSources[index].Enabled = r.FormValue("enabled") == "on"
							settings.ExtraSources[index].URL = strings.TrimSpace(r.FormValue("url"))
							settings.ExtraSources[index].Format = r.FormValue("format")
							if settings.ExtraSources[index].Format == "" {
								settings.ExtraSources[index].Format = "auto"
							}
						}
						break
					}
					if !found {
						data.Error = i18n.T(lang, "admin.blocklists_page.error_source_missing")
					} else if r.FormValue("action") == "remove_source" && s.blocklistManager != nil && s.blocklistManager.RemoveSource(id) != nil {
						data.Error = i18n.T(lang, "admin.blocklists_page.error_source_missing")
					} else if r.FormValue("action") != "remove_source" && s.blocklistManager == nil {
						data.Error = i18n.T(lang, "admin.blocklists_page.error_unavailable")
					} else if r.FormValue("action") != "remove_source" && blocklist.ValidateSource(settings.ExtraSources[indexOfSource(settings.ExtraSources, id)]) != nil {
						data.Error = i18n.T(lang, "admin.blocklists_page.error_invalid_source")
					} else if r.FormValue("action") != "remove_source" && s.blocklistManager.ConfigureSource(settings.ExtraSources[indexOfSource(settings.ExtraSources, id)]) != nil {
						data.Error = i18n.T(lang, "admin.blocklists_page.error_source_missing")
					} else if err := config.SetBlocklistsConfig(settings); err != nil {
						if r.FormValue("action") == "remove_source" && s.blocklistManager != nil {
							_ = s.blocklistManager.AddSource(previous)
						} else if s.blocklistManager != nil {
							_ = s.blocklistManager.ConfigureSource(previous)
						}
						data.Error = err.Error()
					} else {
						s.config.Server.Blocklists = settings
						s.startBlocklistUpdateIfNeeded()
						data.Notice = i18n.T(lang, "admin.blocklists_page.source_saved")
					}
				}
			case "update_all", "update_source":
				if s.blocklistManager == nil {
					data.Error = "Blocklist storage is unavailable."
				} else {
					sources := s.config.Server.Blocklists.ExtraSources
					if r.FormValue("action") == "update_all" {
						sources = append([]blocklist.Source{{ID: blocklist.BuiltinID, Type: "ip", URL: blocklist.BuiltinURL, Enabled: true}}, sources...)
					} else {
						id := r.FormValue("id")
						if id == blocklist.BuiltinID {
							sources = []blocklist.Source{{ID: blocklist.BuiltinID, Type: "ip", URL: blocklist.BuiltinURL, Enabled: true}}
						} else {
							filtered := sources[:0]
							for _, source := range sources {
								if source.ID == id {
									filtered = append(filtered, source)
								}
							}
							sources = filtered
						}
					}
					if len(sources) == 0 {
						data.Error = "The selected blocklist source is not configured."
					} else {
						for _, source := range sources {
							if !source.Enabled {
								continue
							}
							if err := s.blocklistManager.UpdateWithForce(r.Context(), source, true); err != nil {
								data.Error = i18n.TranslateFormat(lang, "admin.blocklists_page.error_update", map[string]string{"source": source.ID, "error": err.Error()})
								break
							}
						}
						if data.Error == "" {
							data.Notice = i18n.T(lang, "admin.blocklists_page.update_succeeded")
						}
					}
				}
			default:
				data.Error = i18n.T(lang, "admin.blocklists_page.error_invalid_action")
			}
			if data.Error != "" {
				w.WriteHeader(http.StatusBadRequest)
			}
		}
	}
	data.BlocklistSources = s.adminBlocklistSources()
	if r.Method == http.MethodGet && r.URL.Query().Get("saved") == "1" {
		data.Notice = i18n.T(lang, "admin.blocklists_page.saved")
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) adminBlocklistSources() []AdminBlocklistSource {
	if s.blocklistManager == nil {
		return nil
	}
	configured := make(map[string]blocklist.Source, len(s.config.Server.Blocklists.ExtraSources)+1)
	configured[blocklist.BuiltinID] = blocklist.Source{ID: blocklist.BuiltinID, Type: "ip", URL: blocklist.BuiltinURL, Enabled: true}
	for _, source := range s.config.Server.Blocklists.ExtraSources {
		configured[source.ID] = source
	}
	statuses := s.blocklistManager.Statuses()
	result := make([]AdminBlocklistSource, 0, len(statuses))
	for _, status := range statuses {
		source := configured[status.ID]
		updated := "Never"
		if status.LastUpdated != nil {
			updated = status.LastUpdated.UTC().Format(time.RFC3339)
		}
		result = append(result, AdminBlocklistSource{
			ID: status.ID, Name: status.ID, Type: status.Type, URL: source.URL, Format: source.Format, Enabled: status.Enabled,
			RuleCount: status.RuleCount, FileSize: status.FileSize, LastUpdated: updated,
			LastError: status.LastError, Health: status.Health, Builtin: status.ID == blocklist.BuiltinID,
		})
		if result[len(result)-1].Format == "" {
			result[len(result)-1].Format = "auto"
		}
	}
	return result
}

func (s *Server) registerAdminBlocklistRoutes(api string) {
	base := api + "/server/" + s.config.Server.AdminPath + "/network/blocklists"
	handler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminBlocklistsAPI))
	for _, route := range []struct{ method, path, summary string }{
		{http.MethodGet, base, "List blocklist sources and settings"},
		{http.MethodPatch, base, "Update blocklist settings"},
		{http.MethodPost, base + "/sources", "Add a blocklist source"},
		{http.MethodPatch, base + "/sources/{id}", "Update a blocklist source"},
		{http.MethodDelete, base + "/sources/{id}", "Remove a blocklist source"},
		{http.MethodPost, base + "/update", "Update all blocklist sources"},
		{http.MethodPost, base + "/update/{id}", "Update one blocklist source"},
		{http.MethodGet, base + "/stats", "Read aggregate blocklist statistics"},
		{http.MethodGet, base + "/check/{ip}", "Check an IP against blocklists"},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Handler: http.HandlerFunc(handler.ServeHTTP),
		})
	}
}

func (s *Server) handleAdminBlocklistsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/network/blocklists"
	if (r.Method == http.MethodGet && (r.URL.Path == base || r.URL.Path == base+"/")) || (r.Method == http.MethodPatch && (r.URL.Path == base || r.URL.Path == base+"/")) {
		if r.Method == http.MethodPatch {
			var request struct {
				Enabled       bool   `json:"enabled"`
				AutoUpdate    bool   `json:"auto_update"`
				Action        string `json:"action"`
				RejectMessage string `json:"reject_message"`
				LogBlocked    bool   `json:"log_blocked"`
			}
			if !decodeLifecycleJSON(w, r, &request) {
				return
			}
			settings := s.config.Server.Blocklists
			settings.Enabled, settings.AutoUpdate = request.Enabled, request.AutoUpdate
			settings.Action, settings.RejectMessage, settings.LogBlocked = request.Action, request.RejectMessage, request.LogBlocked
			if err := config.SetBlocklistsConfig(settings); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
				return
			}
			s.config.Server.Blocklists = settings
			s.startBlocklistUpdateIfNeeded()
		}
		apiresponse.Success(w, map[string]any{
			"enabled": s.config.Server.Blocklists.Enabled, "auto_update": s.config.Server.Blocklists.AutoUpdate,
			"action": s.config.Server.Blocklists.Action, "reject_message": s.config.Server.Blocklists.RejectMessage,
			"log_blocked": s.config.Server.Blocklists.LogBlocked, "sources": s.adminBlocklistSources(),
			"total_rules": totalAdminBlocklistRules(s.adminBlocklistSources()), "blocked_today": s.blockedRequestsLast24Hours(time.Now()),
		})
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == base+"/stats" {
		sources := s.adminBlocklistSources()
		totalRules, active := 0, 0
		var latest *time.Time
		for _, source := range sources {
			totalRules += source.RuleCount
			if source.Enabled && source.Health == "healthy" {
				active++
			}
			if source.LastUpdated != "Never" {
				if updated, err := time.Parse(time.RFC3339, source.LastUpdated); err == nil && (latest == nil || updated.After(*latest)) {
					copy := updated
					latest = &copy
				}
			}
		}
		apiresponse.Success(w, map[string]any{"enabled": s.config.Server.Blocklists.Enabled, "total_sources": len(sources), "active_sources": active, "total_rules": totalRules, "last_updated": latest, "blocked_today": s.blockedRequestsLast24Hours(time.Now())})
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, base+"/check/") {
		value := strings.TrimPrefix(r.URL.Path, base+"/check/")
		ip, err := netip.ParseAddr(value)
		if err != nil {
			apiresponse.ErrorKey(w, r, "VALIDATION_FAILED", "admin.allowlist.error_invalid_ip")
			return
		}
		matches, matchedRange := []string{}, ""
		if s.blocklistManager != nil {
			matches, matchedRange = s.blocklistManager.MatchIPDetails(ip.String())
		}
		apiresponse.Success(w, map[string]any{"ip": ip.String(), "blocked": len(matches) != 0, "matched_lists": matches, "matched_range": matchedRange})
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == base+"/sources" {
		var request struct {
			ID      string `json:"id"`
			Type    string `json:"type"`
			URL     string `json:"url"`
			Format  string `json:"format"`
			Enabled *bool  `json:"enabled"`
		}
		if !decodeLifecycleJSON(w, r, &request) {
			return
		}
		enabled := true
		if request.Enabled != nil {
			enabled = *request.Enabled
		}
		source := blocklist.Source{ID: request.ID, Type: request.Type, URL: request.URL, Format: request.Format, Enabled: enabled}
		if source.Format == "" {
			source.Format = "auto"
		}
		if err := blocklist.ValidateSource(source); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
			return
		}
		if s.blocklistManager == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.blocklist_storage_unavailable")
			return
		}
		settings := s.config.Server.Blocklists
		for _, configured := range settings.ExtraSources {
			if configured.ID == source.ID {
				apiresponse.ErrorForStatus(w, http.StatusConflict, "blocklist source already exists")
				return
			}
		}
		settings.ExtraSources = append(settings.ExtraSources, source)
		if err := s.blocklistManager.AddSource(source); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusConflict, err.Error())
			return
		}
		if err := config.SetBlocklistsConfig(settings); err != nil {
			_ = s.blocklistManager.RemoveSource(source.ID)
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.config.Server.Blocklists = settings
		s.startBlocklistUpdateIfNeeded()
		for _, view := range s.adminBlocklistSources() {
			if view.ID == source.ID {
				apiresponse.Write(w, http.StatusCreated, view)
				return
			}
		}
		return
	}
	if strings.HasPrefix(r.URL.Path, base+"/sources/") {
		id := strings.TrimPrefix(r.URL.Path, base+"/sources/")
		if id == "" || strings.Contains(id, "/") {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.blocklist_source_not_found")
			return
		}
		if id == blocklist.BuiltinID {
			apiresponse.ErrorForStatus(w, http.StatusForbidden, "the built-in blocklist source is immutable")
			return
		}
		settings := s.config.Server.Blocklists
		index := -1
		for i, source := range settings.ExtraSources {
			if source.ID == id {
				index = i
				break
			}
		}
		if index < 0 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.blocklist_source_not_found")
			return
		}
		if s.blocklistManager == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.blocklist_storage_unavailable")
			return
		}
		switch r.Method {
		case http.MethodPatch:
			var request struct {
				Type    *string `json:"type"`
				URL     *string `json:"url"`
				Enabled *bool   `json:"enabled"`
				Format  *string `json:"format"`
			}
			if !decodeLifecycleJSON(w, r, &request) {
				return
			}
			source := settings.ExtraSources[index]
			if request.Type != nil {
				source.Type = *request.Type
			}
			if request.URL != nil {
				source.URL = *request.URL
			}
			if request.Enabled != nil {
				source.Enabled = *request.Enabled
			}
			if request.Format != nil {
				source.Format = *request.Format
			}
			if err := blocklist.ValidateSource(source); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
				return
			}
			if err := s.blocklistManager.ConfigureSource(source); err != nil {
				status := http.StatusInternalServerError
				if errors.Is(err, blocklist.ErrInvalidSourceData) {
					status = http.StatusUnprocessableEntity
				}
				apiresponse.ErrorForStatus(w, status, err.Error())
				return
			}
			settings.ExtraSources[index] = source
			if err := config.SetBlocklistsConfig(settings); err != nil {
				_ = s.blocklistManager.ConfigureSource(s.config.Server.Blocklists.ExtraSources[index])
				apiresponse.ErrorForStatus(w, http.StatusInternalServerError, err.Error())
				return
			}
			s.config.Server.Blocklists = settings
			s.startBlocklistUpdateIfNeeded()
			for _, view := range s.adminBlocklistSources() {
				if view.ID == id {
					apiresponse.Success(w, view)
					return
				}
			}
		case http.MethodDelete:
			settings.ExtraSources = append(settings.ExtraSources[:index], settings.ExtraSources[index+1:]...)
			if err := config.SetBlocklistsConfig(settings); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusInternalServerError, err.Error())
				return
			}
			if s.blocklistManager != nil {
				if err := s.blocklistManager.RemoveSource(id); err != nil {
					apiresponse.ErrorForStatus(w, http.StatusInternalServerError, err.Error())
					return
				}
			}
			s.config.Server.Blocklists = settings
			apiresponse.Write(w, http.StatusNoContent, nil)
		default:
			w.Header().Set("Allow", "PATCH, DELETE")
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		}
		return
	}
	if r.Method == http.MethodPost && (r.URL.Path == base+"/update" || strings.HasPrefix(r.URL.Path, base+"/update/")) {
		if s.blocklistManager == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.blocklist_storage_unavailable")
			return
		}
		force := false
		if r.Body != nil && r.ContentLength != 0 {
			var request struct {
				Force *bool `json:"force"`
			}
			if !decodeLifecycleJSON(w, r, &request) {
				return
			}
			force = request.Force != nil && *request.Force
		}
		sources := s.config.Server.Blocklists.ExtraSources
		if r.URL.Path == base+"/update" {
			sources = append([]blocklist.Source{{ID: blocklist.BuiltinID, Type: "ip", URL: blocklist.BuiltinURL, Enabled: true}}, sources...)
		} else {
			id := strings.TrimPrefix(r.URL.Path, base+"/update/")
			if id == blocklist.BuiltinID {
				sources = []blocklist.Source{{ID: blocklist.BuiltinID, Type: "ip", URL: blocklist.BuiltinURL, Enabled: true}}
			} else {
				var found bool
				for _, source := range sources {
					if source.ID == id {
						sources, found = []blocklist.Source{source}, true
						break
					}
				}
				if !found {
					apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.blocklist_source_not_found")
					return
				}
			}
		}
		results := make([]map[string]any, 0, len(sources))
		for _, source := range sources {
			if source.Enabled {
				result := map[string]any{"name": source.ID, "status": "success"}
				if err := s.blocklistManager.UpdateWithForce(r.Context(), source, force); err != nil {
					code, message := "fetch_failed", "The source could not be updated."
					if errors.Is(err, blocklist.ErrUpdateTooSoon) {
						code, message = "freshness_interval", "The source was updated recently."
					}
					result["status"], result["error_code"], result["message"] = "error", code, message
				}
				results = append(results, result)
			}
		}
		apiresponse.Success(w, map[string]any{"started": true, "results": results})
		return
	}
	w.Header().Set("Allow", "GET, POST")
	apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
}

func totalAdminBlocklistRules(sources []AdminBlocklistSource) int {
	total := 0
	for _, source := range sources {
		total += source.RuleCount
	}
	return total
}

func indexOfSource(sources []blocklist.Source, id string) int {
	for index, source := range sources {
		if source.ID == id {
			return index
		}
	}
	return -1
}
