package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
)

func (s *Server) handleAdminNetworkAPI(w http.ResponseWriter, r *http.Request) {
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		protocol := "http"
		if s.config.Server.TLSEnabled {
			protocol = "https"
		}
		var torStatus, i2pStatus any = map[string]any{"state": "unavailable"}, map[string]any{"state": "unavailable"}
		if s.torManager != nil {
			torStatus = s.torManager.Status()
		}
		if s.i2pManager != nil {
			i2pStatus = s.i2pManager.Status()
		}
		apiresponse.Success(w, map[string]any{"listeners": []map[string]any{{"address": s.config.Server.Host, "port": s.config.Server.Port, "protocol": protocol}}, "tls_enabled": protocol == "https", "trusted_proxies": s.config.Server.TrustedProxies.Additional, "tor": torStatus, "i2p": i2pStatus})
	case http.MethodPatch:
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var request struct {
			Address        string   `json:"address"`
			Port           int      `json:"port"`
			TrustedProxies []string `json:"trusted_proxies"`
		}
		if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.network_settings_invalid")
			return
		}
		oldAddress, oldPort := s.config.Server.Host, s.config.Server.Port
		if err := config.SetNetworkSettings(request.Address, request.Port, request.TrustedProxies); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.network_settings_rejected")
			return
		}
		s.config.Server.Host, s.config.Server.Port = strings.TrimSpace(request.Address), request.Port
		s.config.Server.TrustedProxies.Additional = append([]string(nil), request.TrustedProxies...)
		restartRequired := oldAddress != s.config.Server.Host || oldPort != s.config.Server.Port
		if s.auditService != nil {
			_ = s.auditService.Log(r.Context(), &audit.AuditEvent{Timestamp: time.Now().UTC(), UserID: int64(account.ID), Username: account.Username, ActorType: "admin", ActorID: account.Username, Action: "admin.network_settings_updated", Category: "admin", Severity: "warning", Resource: "server.network", Details: "restart_required=" + map[bool]string{true: "true", false: "false"}[restartRequired], IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true})
		}
		apiresponse.Success(w, map[string]bool{"saved": true, "restart_required": restartRequired})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleAdminNetworkPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	data := AdminSectionPageData{PageData: PageData{Title: "Network", Active: "network", User: account}, NetworkSection: true}
	for _, definition := range adminSectionDefinitions {
		if definition.Path == "/network" && definition.Entries != nil {
			data.Entries = definition.Entries(s)
			break
		}
	}
	data.NetworkAddress, data.NetworkPort = s.config.Server.Host, s.config.Server.Port
	data.NetworkTrustedProxies = strings.Join(s.config.Server.TrustedProxies.Additional, "\n")
	data.NoIndex = true
	if r.URL.Query().Get("saved") == "1" {
		data.Notice = "Network settings saved. Listener address and port changes take effect after restart."
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = "The submitted form could not be read."
		} else if !s.validateSetupFormCSRF(r) {
			s.rejectCSRF(w, r)
			return
		} else {
			port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
			proxies := strings.FieldsFunc(r.FormValue("trusted_proxies"), func(character rune) bool { return character == '\n' || character == ',' || character == '\r' })
			if err != nil {
				data.Error = "Enter a valid listener port."
			} else if err := config.SetNetworkSettings(r.FormValue("address"), port, proxies); err != nil {
				data.Error = "The network settings were rejected. Check the listener and trusted proxy values."
			} else {
				s.config.Server.Host, s.config.Server.Port = strings.TrimSpace(r.FormValue("address")), port
				s.config.Server.TrustedProxies.Additional = proxies
				if s.auditService != nil {
					_ = s.auditService.Log(r.Context(), &audit.AuditEvent{Timestamp: time.Now().UTC(), UserID: account.ID, Username: account.Username, ActorType: "admin", ActorID: account.Username, Action: "admin.network_settings_updated", Category: "admin", Severity: "warning", Resource: "server.network", Details: "network settings updated from admin page", IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true})
				}
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/network?saved=1", http.StatusSeeOther)
				return
			}
		}
		if data.Error != "" {
			w.WriteHeader(http.StatusBadRequest)
		}
	}
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	s.populatePageData(&data.PageData, r)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Network settings page could not be rendered", err)
	}
}

func (s *Server) handleAdminGeoIPAPI(w http.ResponseWriter, r *http.Request) {
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		var status any = map[string]any{}
		if s.geoIPService != nil {
			status = s.geoIPService.DatabaseInfo()
		}
		settings := cloneGeoIPConfig(s.config.Server.GeoIP)
		apiresponse.Success(w, map[string]any{
			"deny_countries": settings.DenyCountries, "allow_countries": settings.AllowCountries,
			"unknown_behavior": settings.UnknownBehavior, "tor_behavior": settings.TorBehavior,
			"content_restrictions": settings.ContentRestrictions, "presets": settings.Presets,
			"databases": status,
		})
	case http.MethodPatch:
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		decoder := json.NewDecoder(r.Body)
		var fields map[string]json.RawMessage
		if err := decoder.Decode(&fields); err != nil || fields == nil || decoder.Decode(&struct{}{}) != io.EOF {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.geoip_policy_invalid")
			return
		}
		allowed := map[string]bool{
			"deny_countries": true, "allow_countries": true, "unknown_behavior": true,
			"tor_behavior": true, "content_restrictions": true, "presets": true,
		}
		settings := cloneGeoIPConfig(s.config.Server.GeoIP)
		for key, raw := range fields {
			if !allowed[key] {
				apiresponse.ErrorWithStatusDetails(w, http.StatusBadRequest, "BAD_REQUEST", "unsupported GeoIP setting", map[string]string{"field": key})
				return
			}
			var err error
			if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
				apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid GeoIP setting", map[string]string{"field": key})
				return
			}
			switch key {
			case "deny_countries":
				err = json.Unmarshal(raw, &settings.DenyCountries)
			case "allow_countries":
				err = json.Unmarshal(raw, &settings.AllowCountries)
			case "unknown_behavior":
				err = json.Unmarshal(raw, &settings.UnknownBehavior)
				if err == nil && strings.TrimSpace(settings.UnknownBehavior) == "" {
					err = io.ErrUnexpectedEOF
				}
			case "tor_behavior":
				err = json.Unmarshal(raw, &settings.TorBehavior)
				if err == nil && strings.TrimSpace(settings.TorBehavior) == "" {
					err = io.ErrUnexpectedEOF
				}
			case "content_restrictions":
				err = json.Unmarshal(raw, &settings.ContentRestrictions)
			case "presets":
				err = json.Unmarshal(raw, &settings.Presets)
			}
			if err != nil {
				apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid GeoIP setting", map[string]string{"field": key})
				return
			}
		}
		settings, err := config.NormalizeGeoIPConfig(settings)
		if err != nil {
			field := "geoip"
			if name, _, found := strings.Cut(err.Error(), ":"); found {
				field = strings.TrimPrefix(name, "server.geoip.")
			}
			apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid GeoIP setting", map[string]string{"field": field})
			return
		}
		if err := config.SetGeoIPConfig(settings); err != nil {
			apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid GeoIP setting", map[string]string{"field": "geoip"})
			return
		}
		s.config.Server.GeoIP = settings
		if s.auditService != nil {
			_ = s.auditService.Log(r.Context(), &audit.AuditEvent{Timestamp: time.Now().UTC(), UserID: int64(account.ID), Username: account.Username, ActorType: "admin", ActorID: account.Username, Action: "admin.geoip_settings_saved", Category: "admin", Severity: "warning", Resource: "server.geoip", Details: "country deny/allow policy updated", IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true})
		}
		apiresponse.Success(w, map[string]bool{"saved": true})
	case http.MethodPost:
		if !s.geoIPUpdateInFlight.CompareAndSwap(false, true) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusConflict, "errors.geoip_update_in_progress")
			return
		}
		if s.geoIPService == nil {
			s.geoIPUpdateInFlight.Store(false)
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.geoip_service_unavailable")
			return
		}
		go func() {
			defer s.geoIPUpdateInFlight.Store(false)
			if err := s.ScheduledGeoIPUpdate(s.ctx); err != nil {
				log.Printf("WARN: queued GeoIP refresh failed: %v", err)
			}
		}()
		apiresponse.Write(w, http.StatusAccepted, map[string]bool{"queued": true})
	default:
		w.Header().Set("Allow", "GET, PATCH, POST")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func cloneGeoIPConfig(settings config.GeoIPConfig) config.GeoIPConfig {
	settings.DenyCountries = append([]string(nil), settings.DenyCountries...)
	settings.AllowCountries = append([]string(nil), settings.AllowCountries...)
	settings.ContentRestrictions = cloneGeoIPStringMap(settings.ContentRestrictions)
	settings.Presets = cloneGeoIPStringMap(settings.Presets)
	return settings
}

func cloneGeoIPStringMap(input map[string][]string) map[string][]string {
	if input == nil {
		return nil
	}
	result := make(map[string][]string, len(input))
	for key, values := range input {
		result[key] = append([]string(nil), values...)
	}
	return result
}
