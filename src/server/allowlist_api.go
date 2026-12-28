package server

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/ipallowlist"
)

func (s *Server) registerAdminSecurityRoutes(api string) {
	base := api + "/server/" + s.config.Server.AdminPath + "/security"
	register := func(method, path, summary string, handler http.HandlerFunc) {
		protected := s.adminMiddleware.RequireAdmin(handler)
		s.addRegisteredRoute(Route{
			Method: method, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(method, path), Summary: summary,
			Auth: "operator", Handler: http.HandlerFunc(protected.ServeHTTP),
		})
	}
	register(http.MethodGet, base+"/settings", "Read server security settings", s.handleAdminSecuritySettingsAPI)
	register(http.MethodPatch, base+"/settings", "Update server security settings", s.handleAdminSecuritySettingsAPI)
	register(http.MethodGet, base+"/ratelimit", "Read rate-limit settings", s.handleAdminRateLimitSettingsAPI)
	register(http.MethodPatch, base+"/ratelimit", "Update rate-limit settings", s.handleAdminRateLimitSettingsAPI)
	allowlist := base + "/allowlist"
	register(http.MethodGet, allowlist, "List trusted IP addresses and CIDRs", s.handleAllowlistAPI)
	register(http.MethodPost, allowlist, "Add a trusted IP address or CIDR", s.handleAllowlistAPI)
	register(http.MethodDelete, allowlist+"/{id}", "Remove a trusted IP address or CIDR", s.handleAllowlistEntryAPI)
	register(http.MethodGet, allowlist+"/check/{ip}", "Check whether an IP address is trusted", s.handleAllowlistCheckAPI)
	locked := base + "/locked-accounts"
	register(http.MethodGet, locked, "List locked user and administrator accounts", s.handleLockedAccountsAPI)
	register(http.MethodDelete, locked+"/{kind}/{id}", "Unlock a user or administrator account", s.handleUnlockAccountAPI)
}

func (s *Server) handleAllowlistAPI(w http.ResponseWriter, r *http.Request) {
	if s.ipAllowlist == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.ip_allowlist_unavailable")
		return
	}
	switch r.Method {
	case http.MethodGet:
		entries, err := s.ipAllowlist.List(r.Context())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.ip_allowlist_unavailable")
			return
		}
		apiresponse.Success(w, entries)
	case http.MethodPost:
		var request struct {
			CIDR string `json:"cidr"`
			Note string `json:"note,omitempty"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.ip_cidr_invalid")
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_json_object_required")
			return
		}
		actor := admin.FromContext(r.Context())
		addedBy := "config"
		if actor != nil {
			addedBy = actor.Username
		}
		entry, err := s.ipAllowlist.Add(r.Context(), ipallowlist.Entry{CIDR: request.CIDR, Description: request.Note, AddedBy: addedBy})
		if err != nil {
			if errors.Is(err, ipallowlist.ErrInvalidCIDR) || errors.Is(err, ipallowlist.ErrInvalidEntry) {
				apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.ip_cidr_invalid")
			} else if errors.Is(err, ipallowlist.ErrDuplicateCIDR) {
				apiresponse.ErrorWithStatusKey(w, r, http.StatusConflict, "CONFLICT", "errors.ip_allowlist_conflict")
			} else {
				apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.ip_allowlist_unavailable")
			}
			return
		}
		s.logAllowlistChange(r, "security.ip_allowlisted", entry, "added_by="+addedBy)
		apiresponse.Write(w, http.StatusCreated, entry)
	default:
		w.Header().Set("Allow", "GET, POST")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleAllowlistEntryAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodDelete)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	id := r.PathValue("id")
	if _, err := ipallowlist.CIDRForID(id); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.ip_allowlist_id_invalid")
		return
	}
	entries, err := s.ipAllowlist.List(r.Context())
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.allowlist_remove_failed")
		return
	}
	var removed *ipallowlist.Entry
	for i := range entries {
		if entries[i].ID == id {
			removed = &entries[i]
			break
		}
	}
	if err := s.ipAllowlist.Delete(r.Context(), id); err != nil {
		if errors.Is(err, ipallowlist.ErrEntryNotFound) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
		} else if errors.Is(err, ipallowlist.ErrConfigEntry) {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusConflict, "CONFLICT", "errors.ip_allowlist_conflict")
		} else {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.allowlist_remove_failed")
		}
		return
	}
	if removed != nil {
		s.logAllowlistChange(r, "security.ip_allowlist_removed", *removed, "removed_by="+adminActorName(r))
	}
	apiresponse.Write(w, http.StatusOK, map[string]string{"status": "removed"})
}

func adminActorName(r *http.Request) string {
	if account := admin.FromContext(r.Context()); account != nil {
		return account.Username
	}
	return "unknown"
}

func (s *Server) logAllowlistChange(r *http.Request, action string, entry ipallowlist.Entry, details string) {
	if s.auditService == nil {
		return
	}
	account := admin.FromContext(r.Context())
	username, actorID := "anonymous", ""
	var userID int64
	if account != nil {
		username, actorID, userID = account.Username, strconv.Itoa(account.ID), int64(account.ID)
	}
	event := &audit.AuditEvent{
		Timestamp: time.Now().UTC(), UserID: userID, Username: username, ActorType: "admin", ActorID: actorID,
		Action: action, Category: "security", Severity: "info", Resource: "ip_allowlist",
		Details:   "entry_id=" + entry.ID + " cidr=" + entry.CIDR + " description=" + entry.Description + " " + details,
		IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true,
	}
	if err := s.auditService.Log(r.Context(), event); err != nil {
		log.Printf("write allowlist audit event %s: %v", action, err)
	}
}

func (s *Server) handleAllowlistCheckAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	ip := r.PathValue("ip")
	entry, err := s.ipAllowlist.Check(r.Context(), ip)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.ip_cidr_invalid")
		return
	}
	response := map[string]any{"allowlisted": entry != nil}
	if entry != nil {
		response["cidr"] = entry.CIDR
		response["description"] = entry.Description
	}
	apiresponse.Success(w, response)
}
