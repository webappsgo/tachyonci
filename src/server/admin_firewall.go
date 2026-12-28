package server

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/ipblocklist"
)

func (s *Server) handleAdminFirewall(w http.ResponseWriter, r *http.Request, account *UserContext) {
	pagePath := "/server/" + s.config.Server.AdminPath + "/security/blocked-ips"
	blockedPath := pagePath
	data := AdminSectionPageData{
		PageData:             PageData{Title: "Blocked IPs", Active: "firewall", User: account},
		Description:          "Review active IP blocks and block history, and manage manual blocks.",
		FirewallSection:      true,
		IPBlockFirstDuration: s.config.Server.IPBlock.FirstDuration.String(),
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = "The submitted form could not be read."
		} else if s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = "The form expired. Reload the page and try again."
		} else {
			action := r.FormValue("action")
			switch r.URL.Path {
			case blockedPath:
				action = "add"
			case blockedPath + "/bulk":
				action = "unblock_selected"
				r.Form["selected_id"] = nil
				if s.ipBlocklist == nil {
					r.Form["selected_id"] = []string{"invalid"}
				} else {
					entries, err := s.ipBlocklist.List(r.Context())
					if err != nil {
						r.Form["selected_id"] = []string{"invalid"}
					}
					for _, address := range r.Form["ip"] {
						address = strings.ReplaceAll(address, "_", "/")
						for _, entry := range entries {
							if entry.IP == address || entry.CIDR == address {
								r.Form.Add("selected_id", strconv.FormatInt(entry.ID, 10))
								break
							}
						}
					}
					if len(r.Form["selected_id"]) == 0 {
						r.Form["selected_id"] = []string{"invalid"}
					}
				}
			case blockedPath + "/expired/delete":
				action = "purge_expired"
			default:
				if strings.HasPrefix(r.URL.Path, blockedPath+"/") {
					parts := strings.Split(strings.TrimPrefix(r.URL.Path, blockedPath+"/"), "/")
					if len(parts) == 2 && (parts[1] == "delete" || parts[1] == "extend" || parts[1] == "permanent") {
						action = "rule_action"
						address := strings.ReplaceAll(parts[0], "_", "/")
						id := int64(-1)
						if s.ipBlocklist != nil {
							if entries, err := s.ipBlocklist.List(r.Context()); err == nil {
								for _, entry := range entries {
									if entry.IP == address || entry.CIDR == address {
										id = entry.ID
										break
									}
								}
							}
						}
						ruleAction := parts[1]
						if ruleAction == "delete" {
							ruleAction = "remove"
						}
						r.Form.Set("rule_action", ruleAction+":"+strconv.FormatInt(id, 10))
					}
				}
			}
			if strings.HasPrefix(action, "rule_action:") {
				r.Form.Set("rule_action", strings.TrimPrefix(action, "rule_action:"))
				action = "rule_action"
			}
			switch action {
			case "add":
				if s.ipBlocklist == nil {
					data.Error = "Manual IP block storage is unavailable."
				} else {
					entry := ipblocklist.Entry{CIDR: strings.TrimSpace(r.FormValue("ip")), Type: ipblocklist.BlockTypePermanent, Reason: r.FormValue("reason"), BlockedBy: account.Username}
					if len(entry.Reason) > 500 {
						data.Error = "Enter a valid IP address or CIDR and a reason of at most 500 characters."
					}
					if durationText := strings.TrimSpace(r.FormValue("duration")); durationText != "" {
						duration, err := parseBlockedIPExtension(durationText)
						if err != nil {
							data.Error = "Enter a duration from 1 minute to 365 days."
						} else {
							entry.Type = ipblocklist.BlockTypeTemporary
							expires := time.Now().UTC().Add(duration)
							entry.ExpiresAt = &expires
						}
					}
					var added ipblocklist.Entry
					var err error
					if data.Error == "" {
						added, err = s.ipBlocklist.Add(r.Context(), entry)
					}
					if data.Error == "" && err != nil {
						data.Error = "Enter a valid IP address or CIDR and a reason of at most 500 characters."
					} else if data.Error == "" {
						s.auditManualIPBlockChange(r, account, "security.ip_blocked", added.ID, "cidr="+added.CIDR+" added")
						http.Redirect(w, r, pagePath+"?saved=1", http.StatusSeeOther)
						return
					}
				}
			case "rule_action":
				ruleAction, rawID, found := strings.Cut(strings.TrimSpace(r.FormValue("rule_action")), ":")
				id, parseErr := strconv.ParseInt(rawID, 10, 64)
				if !found || parseErr != nil || id < 1 || s.ipBlocklist == nil {
					data.Error = "Choose a valid firewall rule action."
				} else {
					entries, listErr := s.ipBlocklist.List(r.Context())
					var target *ipblocklist.Entry
					for index := range entries {
						if entries[index].ID == id {
							target = &entries[index]
							break
						}
					}
					if listErr != nil || target == nil {
						data.Error = "The firewall rule could not be found."
					} else {
						switch ruleAction {
						case "remove":
							if err := s.ipBlocklist.Delete(r.Context(), id); err != nil {
								data.Error = "The firewall rule could not be removed."
							} else {
								s.auditManualIPBlockChange(r, account, "security.ip_unblocked", id, "target="+target.IP+" removed")
							}
						case "permanent":
							if err := s.ipBlocklist.UpdateManualAction(r.Context(), id, ipblocklist.BlockTypePermanent, nil, account.Username); err != nil {
								data.Error = "The firewall rule could not be made permanent."
							} else {
								s.auditManualIPBlockChange(r, account, "security.ip_block_extended", id, "target="+target.IP+" made permanent")
							}
						case "extend":
							if target.ExpiresAt == nil {
								data.Error = "A permanent block does not need an expiry extension."
							} else {
								now := time.Now().UTC()
								base := *target.ExpiresAt
								if base.Before(now) {
									base = now
								}
								duration := s.config.Server.IPBlock.FirstDuration
								if requested := strings.TrimSpace(r.FormValue("duration")); requested != "" {
									parsed, err := parseBlockedIPExtension(requested)
									if err != nil {
										data.Error = "Enter an extension from 1 minute to 365 days."
									} else {
										duration = parsed
									}
								}
								if duration <= 0 {
									duration = time.Hour
								}
								maximum := now.Add(s.config.Server.IPBlock.MaxDuration)
								expires := base.Add(duration)
								if s.config.Server.IPBlock.MaxDuration > 0 && expires.After(maximum) {
									expires = maximum
								}
								if data.Error != "" {
									break
								}
								if err := s.ipBlocklist.UpdateManualAction(r.Context(), id, ipblocklist.BlockTypeExtended, &expires, account.Username); err != nil {
									data.Error = "The firewall rule could not be extended."
								} else {
									s.auditManualIPBlockChange(r, account, "security.ip_block_extended", id, "target="+target.IP+" expires="+expires.Format(time.RFC3339))
								}
							}
						default:
							data.Error = "Choose a valid firewall rule action."
						}
						if data.Error == "" {
							http.Redirect(w, r, pagePath+"?saved=1", http.StatusSeeOther)
							return
						}
					}
				}
			case "unblock_selected":
				if s.ipBlocklist == nil {
					data.Error = "Manual IP block storage is unavailable."
				} else {
					removed := 0
					for _, rawID := range r.Form["selected_id"] {
						id, err := strconv.ParseInt(strings.TrimSpace(rawID), 10, 64)
						if err != nil || id < 1 {
							data.Error = "Choose valid firewall rules."
							break
						}
						if err := s.ipBlocklist.Delete(r.Context(), id); err != nil && !errors.Is(err, ipblocklist.ErrEntryNotFound) {
							data.Error = "One or more firewall rules could not be removed."
							break
						}
						removed++
					}
					if data.Error == "" && removed == 0 {
						data.Error = "Select at least one block to remove."
					} else if data.Error == "" {
						s.auditManualIPBlockChange(r, account, "security.ip_unblocked", 0, fmt.Sprintf("bulk removal count=%d", removed))
						http.Redirect(w, r, pagePath+"?saved=1", http.StatusSeeOther)
						return
					}
				}
			case "purge_expired":
				if s.ipBlocklist == nil {
					data.Error = "Manual IP block storage is unavailable."
				} else if count, err := s.ipBlocklist.PurgeExpired(r.Context()); err != nil {
					data.Error = "Expired block history could not be purged."
				} else {
					s.auditManualIPBlockChange(r, account, "security.ip_unblocked", 0, fmt.Sprintf("expired history purged count=%d", count))
					http.Redirect(w, r, pagePath+"?saved=1", http.StatusSeeOther)
					return
				}
			default:
				data.Error = "Choose a valid blocked IP action."
			}
		}
		if data.Error != "" {
			w.WriteHeader(http.StatusBadRequest)
		}
	} else if r.URL.Query().Get("saved") == "1" {
		data.Notice = "Blocked IP list updated."
	}
	if s.ipBlocklist != nil {
		entries, err := s.ipBlocklist.List(r.Context())
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Unable to load firewall rules", err)
			return
		}
		data.FirewallRules = entries
		now := time.Now()
		for _, entry := range entries {
			if entry.ExpiresAt == nil || now.Before(*entry.ExpiresAt) {
				data.FirewallActiveRules = append(data.FirewallActiveRules, entry)
			} else {
				data.FirewallHistoryRules = append(data.FirewallHistoryRules, entry)
			}
		}
	}
	if r.Method == http.MethodGet && r.URL.Path == blockedPath+"/export" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=blocked-ips.csv")
		writer := csv.NewWriter(w)
		_ = writer.Write([]string{"ip", "cidr", "type", "reason", "blocked_at", "expires_at", "offense_count", "auto_blocked", "blocked_by"})
		for _, entry := range data.FirewallRules {
			expires := ""
			if entry.ExpiresAt != nil {
				expires = entry.ExpiresAt.UTC().Format(time.RFC3339)
			}
			_ = writer.Write([]string{entry.IP, entry.CIDR, string(entry.Type), entry.Reason, entry.BlockedAt.UTC().Format(time.RFC3339), expires, strconv.Itoa(entry.OffenseCount), strconv.FormatBool(entry.AutoBlocked), entry.BlockedBy})
		}
		writer.Flush()
		return
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) auditManualIPBlockChange(r *http.Request, account *UserContext, action string, ruleID int64, details string) {
	if s.auditService == nil {
		return
	}
	event := &audit.AuditEvent{
		Timestamp: time.Now().UTC(), Username: account.Username, UserID: account.ID,
		ActorType: "admin", ActorID: strconv.FormatInt(account.ID, 10), Action: action,
		Category: "security", Severity: "info", Resource: "ip_blocklist", ResourceID: ruleID,
		Details: fmt.Sprintf("%s actor=%s", details, account.Username), IPAddress: loginClientAddress(r),
		UserAgent: r.UserAgent(), Success: true,
	}
	if err := s.auditService.Log(r.Context(), event); err != nil {
		log.Printf("write firewall audit event %s: %v", action, err)
	}
}

// ScheduledIPBlockExpiry refreshes the active block index; expired entries remain in history.
func (s *Server) ScheduledIPBlockExpiry(ctx context.Context) error {
	if s.ipBlocklist == nil {
		return errors.New("IP block repository is unavailable")
	}
	return s.ipBlocklist.Refresh(ctx)
}

func (s *Server) persistAutomaticIPBlock(client string, duration time.Duration, offenseCount int) {
	if s == nil || s.ipBlocklist == nil || s.config == nil || !s.config.Server.IPBlock.Enabled {
		return
	}
	address, ok := normalizeIPValue(client)
	if !ok || isTrustedProxyAddress(address, s.config.Server.TrustedProxies) {
		return
	}
	if s.ipAllowlist != nil && s.ipAllowlist.Lookup().Contains(address) {
		return
	}
	if duration <= 0 {
		duration = time.Hour
	}
	now := time.Now().UTC()
	if s.config.Server.IPBlock.Escalation {
		entries, err := s.ipBlocklist.List(context.Background())
		if err != nil {
			log.Printf("load automatic IP block history for %s: %v", address, err)
		} else {
			previousOffenses := 0
			for _, prior := range entries {
				if prior.IP == address.String() && prior.AutoBlocked && !prior.BlockedAt.After(now) && now.Sub(prior.BlockedAt) <= 7*24*time.Hour && prior.OffenseCount > previousOffenses {
					previousOffenses = prior.OffenseCount
				}
			}
			if previousOffenses > 0 {
				offenseCount = previousOffenses + 1
				switch previousOffenses {
				case 1:
					duration = 4 * time.Hour
				case 2:
					duration = 24 * time.Hour
				default:
					duration = 7 * 24 * time.Hour
				}
			}
		}
	}
	if maximum := s.config.Server.IPBlock.MaxDuration; maximum > 0 && duration > maximum {
		duration = maximum
	}
	expires := now.Add(duration)
	blockType := ipblocklist.BlockTypeTemporary
	if duration > s.config.Server.IPBlock.FirstDuration {
		blockType = ipblocklist.BlockTypeExtended
	}
	entry, err := s.ipBlocklist.Add(context.Background(), ipblocklist.Entry{
		IP: address.String(), Type: blockType, Reason: "brute_force", ExpiresAt: &expires,
		OffenseCount: offenseCount, AutoBlocked: true,
	})
	if err != nil {
		log.Printf("persist automatic IP block for %s: %v", address, err)
		return
	}
	if s.auditService != nil {
		event := &audit.AuditEvent{
			Timestamp: time.Now().UTC(), Username: "system", ActorType: "system", ActorID: "system",
			Action: "security.ip_blocked", Category: "security", Severity: "warn",
			Resource: "ip_blocklist", ResourceID: entry.ID,
			Details:   fmt.Sprintf("ip=%s reason=brute_force duration=%s auto=true offenses=%d", address, duration, offenseCount),
			IPAddress: address.String(), Success: true,
		}
		if err := s.auditService.Log(context.Background(), event); err != nil {
			log.Printf("write automatic IP block audit event: %v", err)
		}
	}
}

func (s *Server) registerAdminFirewallRoutes(api string) {
	base := api + "/server/" + s.config.Server.AdminPath + "/security/blocked-ips"
	for _, route := range []struct {
		method, path, summary string
	}{
		{method: http.MethodGet, path: base, summary: "List blocked IP addresses"},
		{method: http.MethodPost, path: base, summary: "Manually block an IP address or CIDR"},
		{method: http.MethodDelete, path: base + "/expired", summary: "Remove expired IP blocks"},
		{method: http.MethodPost, path: base + "/bulk", summary: "Unblock multiple IP addresses"},
		{method: http.MethodGet, path: base + "/export", summary: "Export blocked IP addresses"},
		{method: http.MethodGet, path: base + "/{ip}", summary: "Read blocked IP details"},
		{method: http.MethodDelete, path: base + "/{ip}", summary: "Unblock an IP address"},
		{method: http.MethodPatch, path: base + "/{ip}", summary: "Extend or make an IP block permanent"},
	} {
		handler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminFirewallAPI))
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Handler: http.HandlerFunc(handler.ServeHTTP),
		})
	}
}

func (s *Server) handleAdminFirewallAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.ipBlocklist == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.blocklist_storage_unavailable")
		return
	}
	actor := admin.FromContext(r.Context())
	adminUser := &UserContext{Username: actor.Username, IsAdmin: true}
	if actor.ID > 0 {
		adminUser.ID = int64(actor.ID)
	}
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/security/blocked-ips"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == base:
		entries, err := s.ipBlocklist.List(r.Context())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.blocklist_storage_unavailable")
			return
		}
		apiresponse.Success(w, entries)
	case r.Method == http.MethodPost && r.URL.Path == base:
		var request struct {
			IP       string `json:"ip"`
			Reason   string `json:"reason"`
			Duration string `json:"duration"`
		}
		if err := decodeFirewallJSON(w, r, &request); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.ip_cidr_invalid")
			return
		}
		if strings.TrimSpace(request.IP) == "" {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.ip_cidr_invalid")
			return
		}
		reason := strings.TrimSpace(request.Reason)
		if reason == "" {
			reason = "manual"
		}
		if utf8.RuneCountInString(reason) > 500 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.ip_cidr_invalid")
			return
		}
		blockType := ipblocklist.BlockTypePermanent
		var expiresAt *time.Time
		if request.Duration != "" {
			duration, err := parseBlockedIPExtension(request.Duration)
			if err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.ip_cidr_invalid")
				return
			}
			expires := time.Now().UTC().Add(duration)
			expiresAt = &expires
			blockType = ipblocklist.BlockTypeTemporary
		}
		canonicalIP, canonicalCIDR, err := canonicalManualBlockTarget(request.IP)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.ip_cidr_invalid")
			return
		}
		existing, err := s.ipBlocklist.List(r.Context())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.blocklist_storage_unavailable")
			return
		}
		for _, item := range existing {
			if item.IP == canonicalIP && item.CIDR == canonicalCIDR && (item.ExpiresAt == nil || item.ExpiresAt.After(time.Now())) {
				apiresponse.ErrorForStatus(w, http.StatusConflict, "an active block already exists for this address")
				return
			}
		}
		entry, err := s.ipBlocklist.Add(r.Context(), ipblocklist.Entry{CIDR: request.IP, Type: blockType, Reason: reason, ExpiresAt: expiresAt, BlockedBy: actor.Username})
		if err != nil {
			if errors.Is(err, ipblocklist.ErrInvalidCIDR) || errors.Is(err, ipblocklist.ErrInvalidEntry) {
				apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.ip_cidr_invalid")
			} else {
				apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.blocklist_storage_unavailable")
			}
			return
		}
		s.auditManualIPBlockChange(r, adminUser, "security.ip_blocked", entry.ID, "cidr="+entry.CIDR+" added")
		apiresponse.Write(w, http.StatusCreated, entry)
	case r.Method == http.MethodDelete && r.URL.Path == base+"/expired":
		purged, err := s.ipBlocklist.PurgeExpired(r.Context())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.blocklist_storage_unavailable")
			return
		}
		apiresponse.Success(w, map[string]any{"purged": purged})
	case r.Method == http.MethodPost && r.URL.Path == base+"/bulk":
		var request struct {
			Action string   `json:"action"`
			IPs    []string `json:"ips"`
		}
		if err := decodeFirewallJSON(w, r, &request); err != nil || request.Action != "unblock" || len(request.IPs) < 1 || len(request.IPs) > 500 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
			return
		}
		result := struct {
			Unblocked int      `json:"unblocked"`
			NotFound  []string `json:"not_found"`
		}{NotFound: make([]string, 0)}
		for _, value := range request.IPs {
			target := strings.ReplaceAll(strings.TrimSpace(value), "_", "/")
			entry, err := s.ipBlocklist.Get(r.Context(), target)
			if errors.Is(err, ipblocklist.ErrEntryNotFound) {
				result.NotFound = append(result.NotFound, value)
				continue
			}
			if err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.ip_cidr_invalid")
				return
			}
			if err := s.ipBlocklist.Delete(r.Context(), entry.ID); err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.ip_unblock_failed")
				return
			}
			result.Unblocked++
			s.auditManualIPBlockChange(r, adminUser, "security.ip_unblocked", entry.ID, "target="+target+" removed")
		}
		apiresponse.Success(w, result)
	case r.Method == http.MethodGet && r.URL.Path == base+"/export":
		entries, err := s.ipBlocklist.List(r.Context())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.blocklist_storage_unavailable")
			return
		}
		format := r.URL.Query().Get("format")
		if format == "" {
			format = "csv"
		}
		if format == "json" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Content-Disposition", "attachment; filename=blocked-ips.json")
			_ = json.NewEncoder(w).Encode(entries)
			return
		}
		if format != "csv" {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=blocked-ips.csv")
		writeBlockedIPCSV(w, entries)
		return
	case r.Method == http.MethodGet && r.PathValue("ip") != "":
		target := strings.ReplaceAll(r.PathValue("ip"), "_", "/")
		entry, err := s.ipBlocklist.Get(r.Context(), target)
		if errors.Is(err, ipblocklist.ErrEntryNotFound) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.blocked_ip_not_found")
			return
		}
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.ip_cidr_invalid")
			return
		}
		apiresponse.Success(w, entry)
	case r.Method == http.MethodDelete && r.PathValue("ip") != "":
		target := strings.ReplaceAll(r.PathValue("ip"), "_", "/")
		entry, err := s.ipBlocklist.Get(r.Context(), target)
		if err != nil {
			if errors.Is(err, ipblocklist.ErrEntryNotFound) {
				apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.blocked_ip_not_found")
			} else {
				apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.ip_cidr_invalid")
			}
			return
		}
		if err := s.ipBlocklist.Delete(r.Context(), entry.ID); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.ip_unblock_failed")
			return
		}
		s.auditManualIPBlockChange(r, adminUser, "security.ip_unblocked", entry.ID, "target="+target+" removed")
		apiresponse.Success(w, map[string]any{"unblocked": target})
	case r.Method == http.MethodPatch && r.PathValue("ip") != "":
		var request struct {
			Extend    *string `json:"extend"`
			Permanent *bool   `json:"permanent"`
		}
		if err := decodeFirewallJSON(w, r, &request); err != nil || (request.Extend == nil) == (request.Permanent == nil) || (request.Permanent != nil && !*request.Permanent) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
			return
		}
		target := strings.ReplaceAll(r.PathValue("ip"), "_", "/")
		entry, err := s.ipBlocklist.Get(r.Context(), target)
		if errors.Is(err, ipblocklist.ErrEntryNotFound) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.blocked_ip_not_found")
			return
		}
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.ip_cidr_invalid")
			return
		}
		var expires *time.Time
		blockType := ipblocklist.BlockTypePermanent
		newExpiry := "never"
		if request.Extend != nil {
			duration, err := parseBlockedIPExtension(*request.Extend)
			if err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
				return
			}
			now := time.Now().UTC()
			base := now
			if entry.ExpiresAt != nil && entry.ExpiresAt.After(base) {
				base = *entry.ExpiresAt
			}
			value := base.Add(duration)
			expires = &value
			blockType = ipblocklist.BlockTypeExtended
			newExpiry = value.Format(time.RFC3339)
		}
		if err := s.ipBlocklist.UpdateManualAction(r.Context(), entry.ID, blockType, expires, actor.Username); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.blocklist_storage_unavailable")
			return
		}
		updated, err := s.ipBlocklist.Get(r.Context(), target)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.blocklist_storage_unavailable")
			return
		}
		s.auditManualIPBlockChange(r, adminUser, "security.ip_block_extended", entry.ID, "target="+target+" new_expiry="+newExpiry)
		apiresponse.Success(w, updated)
	default:
		w.Header().Set("Allow", "GET, POST, PATCH, DELETE")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func decodeFirewallJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain one JSON object")
	}
	return nil
}

func parseBlockedIPExtension(value string) (time.Duration, error) {
	if len(value) < 2 || strings.TrimSpace(value) != value {
		return 0, errors.New("extension must be 1 minute to 365 days")
	}
	unit := value[len(value)-1]
	if unit != 'm' && unit != 'h' && unit != 'd' {
		return 0, errors.New("extension must use m, h, or d")
	}
	amount, err := strconv.ParseInt(value[:len(value)-1], 10, 32)
	if err != nil || amount <= 0 {
		return 0, errors.New("extension must be 1 minute to 365 days")
	}
	var duration time.Duration
	switch unit {
	case 'm':
		duration = time.Duration(amount) * time.Minute
	case 'h':
		duration = time.Duration(amount) * time.Hour
	case 'd':
		duration = time.Duration(amount) * 24 * time.Hour
	}
	if duration < time.Minute || duration > 365*24*time.Hour {
		return 0, errors.New("extension must be 1 minute to 365 days")
	}
	return duration, nil
}

func canonicalManualBlockTarget(value string) (string, string, error) {
	if prefix, err := netip.ParsePrefix(strings.TrimSpace(value)); err == nil {
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return "", "", ipblocklist.ErrInvalidCIDR
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		if prefix.Bits() == prefix.Addr().BitLen() {
			return prefix.Addr().String(), "", nil
		}
		return prefix.Addr().String(), prefix.String(), nil
	}
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return "", "", ipblocklist.ErrInvalidCIDR
	}
	return address.Unmap().String(), "", nil
}

func writeBlockedIPCSV(w io.Writer, entries []ipblocklist.Entry) {
	writer := csv.NewWriter(w)
	_ = writer.Write([]string{"ip", "cidr", "type", "reason", "blocked_at", "expires_at", "offense_count", "auto_blocked", "blocked_by"})
	for _, entry := range entries {
		expires := ""
		if entry.ExpiresAt != nil {
			expires = entry.ExpiresAt.UTC().Format(time.RFC3339)
		}
		_ = writer.Write([]string{entry.IP, entry.CIDR, string(entry.Type), entry.Reason, entry.BlockedAt.UTC().Format(time.RFC3339), expires, strconv.Itoa(entry.OffenseCount), strconv.FormatBool(entry.AutoBlocked), entry.BlockedBy})
	}
	writer.Flush()
}
