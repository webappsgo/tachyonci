package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"runtime"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/cli"
	"github.com/webappsgo/tachyonci/src/config"
)

func (s *Server) registerAdminUpdateRoutes(api string) {
	base := api + "/server/" + s.config.Server.AdminPath + "/updates"
	handler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminUpdatesAPI))
	for _, route := range []struct{ method, path, summary string }{
		{http.MethodGet, base, "Read server update status and settings"},
		{http.MethodPatch, base, "Update server update settings"},
		{http.MethodPost, base + "/check", "Check for server updates"},
		{http.MethodPost, base + "/apply", "Apply a staged server update"},
		{http.MethodPost, base + "/dismiss", "Dismiss an available server update"},
		{http.MethodPost, api + "/server/" + s.config.Server.AdminPath + "/restart", "Restart the server"},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Handler: http.HandlerFunc(handler.ServeHTTP),
		})
	}
}

func (s *Server) registerAdminUpdatePageRoutes(adminRoot string) {
	handler := s.requireServerAdmin(http.HandlerFunc(s.handleAdminUpdatePageAction))
	for _, action := range []string{"check", "apply", "dismiss"} {
		path := adminRoot + "/updates/" + action
		s.addRegisteredRoute(Route{
			Method: http.MethodPost, Kind: string(RouteClassPage), Path: path,
			OperationID: routeOperationID(http.MethodPost, path), Summary: "Perform an administrator update action",
			Auth: "operator", Handler: http.HandlerFunc(handler.ServeHTTP),
		})
	}
	path := adminRoot + "/restart"
	s.addRegisteredRoute(Route{
		Method: http.MethodPost, Kind: string(RouteClassPage), Path: path,
		OperationID: routeOperationID(http.MethodPost, path), Summary: "Restart the server from the administrator page",
		Auth: "operator", Handler: http.HandlerFunc(handler.ServeHTTP),
	})
}

func updateSettingsValue(settings config.UpdateConfig) map[string]any {
	return map[string]any{
		"branch": settings.Branch, "auto_install": settings.AutoInstall,
		"defer_days": settings.DeferDays, "cli_min_version": settings.CLIMinVersion,
		"agent_min_version": settings.AgentMinVersion,
	}
}

func (s *Server) handleAdminUpdatesAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	actor := admin.FromContext(r.Context())
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/updates"
	restartPath := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/restart"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == base:
		status, found, err := s.loadUpdateStatus(r.Context())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.settings_unavailable")
			return
		}
		var stagedVersion any
		pending := false
		if found && status.State == "staged" {
			stagedVersion, pending = status.AvailableVersion, true
		}
		settings := s.config.Server.Update
		apiresponse.Success(w, map[string]any{
			"current": config.Version(), "channel": settings.Branch, "staged": stagedVersion,
			"update_pending": pending, "settings": map[string]any{"update": updateSettingsValue(settings)},
		})
	case r.Method == http.MethodPatch && r.URL.Path == base:
		var body map[string]json.RawMessage
		if decodeAdminUpdateJSON(w, r, &body) != nil || body == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
			return
		}
		updateRaw, ok := body["update"]
		if !ok {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
			return
		}
		for key := range body {
			if key != "update" {
				apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
				return
			}
		}
		var patch map[string]json.RawMessage
		if len(updateRaw) == 0 || string(updateRaw) == "null" || json.Unmarshal(updateRaw, &patch) != nil || patch == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
			return
		}
		settings := s.config.Server.Update
		for key, raw := range patch {
			switch key {
			case "branch":
				if json.Unmarshal(raw, &settings.Branch) != nil {
					apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
					return
				}
			case "auto_install":
				if json.Unmarshal(raw, &settings.AutoInstall) != nil {
					apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
					return
				}
			case "defer_days":
				if json.Unmarshal(raw, &settings.DeferDays) != nil {
					apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
					return
				}
			case "cli_min_version":
				if json.Unmarshal(raw, &settings.CLIMinVersion) != nil {
					apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
					return
				}
			case "agent_min_version":
				if json.Unmarshal(raw, &settings.AgentMinVersion) != nil {
					apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
					return
				}
			default:
				apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
				return
			}
		}
		switch settings.Branch {
		case "stable", "beta", "devel":
		default:
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
			return
		}
		if err := config.SetUpdateConfig(settings); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
			return
		}
		s.config.Server.Update = settings
		apiresponse.Success(w, map[string]any{"settings": map[string]any{"update": updateSettingsValue(settings)}})
	case r.Method == http.MethodPost && r.URL.Path == base+"/check":
		release, err := cli.CheckForUpdate(r.Context(), config.Version(), s.config.Server.Update.Branch)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadGateway, "errors.proxy_upstream_unavailable")
			return
		}
		latest := ""
		if release != nil {
			latest = release.TagName
		}
		status := UpdateStatus{CurrentVersion: config.Version(), AvailableVersion: latest, Channel: s.config.Server.Update.Branch, State: "up_to_date"}
		if release != nil {
			status.PublishedAt, status.State = release.PublishedAt, "available"
		}
		if err := s.StoreUpdateStatus(r.Context(), status); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.settings_unavailable")
			return
		}
		_ = s.RecordUpdateAudit(r.Context(), "update.checked", latest, true, "manual=true")
		apiresponse.Success(w, map[string]any{"current": config.Version(), "latest": latest, "channel": status.Channel, "update_available": release != nil})
	case r.Method == http.MethodPost && r.URL.Path == base+"/apply":
		var request struct {
			Confirm string `json:"confirm"`
		}
		if decodeAdminUpdateJSON(w, r, &request) != nil || request.Confirm != "UPDATE" {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
			return
		}
		if !s.startedElevated || runtime.GOOS == "windows" {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusConflict, "NOT_ELEVATED", "errors.update_privilege_required")
			return
		}
		if s.updateRestartChannel == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.server_restart_unavailable")
			return
		}
		release, err := cli.CheckForUpdate(r.Context(), config.Version(), s.config.Server.Update.Branch)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadGateway, "errors.proxy_upstream_unavailable")
			return
		}
		if release == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusConflict, "errors.update_not_available")
			return
		}
		if _, err := cli.StageUpdate(r.Context(), *release); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadGateway, "errors.proxy_upstream_unavailable")
			return
		}
		status := UpdateStatus{CurrentVersion: config.Version(), AvailableVersion: release.TagName, Channel: s.config.Server.Update.Branch, PublishedAt: release.PublishedAt, State: "staged"}
		if err := s.StoreUpdateStatus(r.Context(), status); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.settings_unavailable")
			return
		}
		_ = s.RecordUpdateAudit(r.Context(), "update.staged", release.TagName, true, "manual=true")
		select {
		case s.updateRestartChannel <- struct{}{}:
		default:
		}
		apiresponse.Write(w, http.StatusAccepted, map[string]any{"staged": true, "version": release.TagName})
	case r.Method == http.MethodPost && r.URL.Path == base+"/dismiss":
		var request struct {
			Version string `json:"version"`
		}
		if decodeAdminUpdateJSON(w, r, &request) != nil || strings.TrimSpace(request.Version) == "" || len(request.Version) > 128 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
			return
		}
		settings, err := s.getAdminUISettings(r.Context(), actor.ID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.settings_unavailable")
			return
		}
		settings.UpdateDismissedVersion = strings.TrimSpace(request.Version)
		if err := s.saveAdminUISettings(r.Context(), actor.ID, settings); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.settings_unavailable")
			return
		}
		apiresponse.Success(w, map[string]any{"dismissed": settings.UpdateDismissedVersion})
	case r.Method == http.MethodPost && r.URL.Path == restartPath:
		var request struct {
			Confirm string `json:"confirm"`
		}
		if decodeAdminUpdateJSON(w, r, &request) != nil || request.Confirm != "RESTART" {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
			return
		}
		if s.updateRestartChannel == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.server_restart_unavailable")
			return
		}
		select {
		case s.updateRestartChannel <- struct{}{}:
		default:
		}
		apiresponse.Write(w, http.StatusAccepted, map[string]any{"restarting": true})
	default:
		w.Header().Set("Allow", "GET, PATCH, POST")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleAdminUpdatePageAction(w http.ResponseWriter, r *http.Request) {
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	adminRoot := "/server/" + s.config.Server.AdminPath + "/updates"
	switch strings.TrimPrefix(r.URL.Path, adminRoot+"/") {
	case "check":
		release, err := cli.CheckForUpdate(r.Context(), config.Version(), s.config.Server.Update.Branch)
		if err != nil {
			http.Redirect(w, r, adminRoot+"?error=check", http.StatusSeeOther)
			return
		}
		status := UpdateStatus{CurrentVersion: config.Version(), Channel: s.config.Server.Update.Branch, State: "up_to_date"}
		version := ""
		if release != nil {
			status.AvailableVersion, status.PublishedAt, status.State = release.TagName, release.PublishedAt, "available"
			version = release.TagName
		}
		if err := s.StoreUpdateStatus(r.Context(), status); err != nil {
			http.Redirect(w, r, adminRoot+"?error=save", http.StatusSeeOther)
			return
		}
		_ = s.RecordUpdateAudit(r.Context(), "update.checked", version, true, "manual=true")
		if version == "" {
			http.Redirect(w, r, adminRoot+"?checked=none", http.StatusSeeOther)
		} else {
			http.Redirect(w, r, adminRoot+"?checked=available", http.StatusSeeOther)
		}
	case "apply":
		if r.FormValue("confirm") != "UPDATE" {
			http.Redirect(w, r, adminRoot+"?error=confirm", http.StatusSeeOther)
			return
		}
		if !s.startedElevated || runtime.GOOS == "windows" {
			http.Redirect(w, r, adminRoot+"?error=not-elevated", http.StatusSeeOther)
			return
		}
		if s.updateRestartChannel == nil {
			http.Redirect(w, r, adminRoot+"?error=restart", http.StatusSeeOther)
			return
		}
		release, err := cli.CheckForUpdate(r.Context(), config.Version(), s.config.Server.Update.Branch)
		if err != nil || release == nil {
			http.Redirect(w, r, adminRoot+"?error=unavailable", http.StatusSeeOther)
			return
		}
		if _, err := cli.StageUpdate(r.Context(), *release); err != nil {
			http.Redirect(w, r, adminRoot+"?error=stage", http.StatusSeeOther)
			return
		}
		if err := s.StoreUpdateStatus(r.Context(), UpdateStatus{CurrentVersion: config.Version(), AvailableVersion: release.TagName, Channel: s.config.Server.Update.Branch, PublishedAt: release.PublishedAt, State: "staged"}); err != nil {
			http.Redirect(w, r, adminRoot+"?error=save", http.StatusSeeOther)
			return
		}
		_ = s.RecordUpdateAudit(r.Context(), "update.staged", release.TagName, true, "manual=true")
		select {
		case s.updateRestartChannel <- struct{}{}:
		default:
		}
		http.Redirect(w, r, adminRoot+"?staged=1", http.StatusSeeOther)
	case "restart":
		if r.FormValue("confirm") != "RESTART" {
			http.Redirect(w, r, adminRoot+"?error=confirm-restart", http.StatusSeeOther)
			return
		}
		if s.updateRestartChannel == nil {
			http.Redirect(w, r, adminRoot+"?error=restart", http.StatusSeeOther)
			return
		}
		select {
		case s.updateRestartChannel <- struct{}{}:
		default:
		}
		http.Redirect(w, r, adminRoot+"?restarting=1", http.StatusSeeOther)
	case "dismiss":
		status, found, err := s.loadUpdateStatus(r.Context())
		version := strings.TrimSpace(r.FormValue("version"))
		if err != nil || !found || version == "" || version != status.AvailableVersion {
			http.Redirect(w, r, adminRoot+"?error=dismiss", http.StatusSeeOther)
			return
		}
		settings, err := s.getAdminUISettings(r.Context(), int(account.ID))
		if err != nil {
			http.Redirect(w, r, adminRoot+"?error=save", http.StatusSeeOther)
			return
		}
		settings.UpdateDismissedVersion = version
		if err := s.saveAdminUISettings(r.Context(), int(account.ID), settings); err != nil {
			http.Redirect(w, r, adminRoot+"?error=save", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, adminRoot+"?dismissed=1", http.StatusSeeOther)
	default:
		w.Header().Set("Allow", "POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func decodeAdminUpdateJSON(w http.ResponseWriter, r *http.Request, target any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain one JSON value")
	}
	return nil
}
