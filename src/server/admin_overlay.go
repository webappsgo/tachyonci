package server

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/i2p"
	"github.com/webappsgo/tachyonci/src/tor"
)

const overlayUploadLimit = 4 << 20

type overlayPageData struct {
	AdminSectionPageData
	TorStatus tor.Status
	I2PStatus i2p.Status
	TorConfig config.TorConfig
	I2PConfig config.I2PConfig
	Vanity    tor.VanityStatus
	Error     string
	Notice    string
}

type torSettingsRequest struct {
	Enabled             *bool `json:"enabled"`
	UseNetwork          *bool `json:"use_network"`
	AllowUserPreference *bool `json:"allow_user_preference"`
}

func (r torSettingsRequest) config(current config.TorConfig) config.TorConfig {
	if r.Enabled != nil {
		current.Enabled = *r.Enabled
	}
	if r.UseNetwork != nil {
		current.UseNetwork = *r.UseNetwork
	}
	if r.AllowUserPreference != nil {
		current.AllowUserPreference = *r.AllowUserPreference
	}
	return current
}

type i2pSettingsRequest struct {
	Enabled          bool   `json:"enabled"`
	Expose           bool   `json:"expose"`
	Binary           string `json:"binary"`
	SAMAddress       string `json:"sam_address"`
	VirtualPort      int    `json:"virtual_port"`
	InboundLength    int    `json:"inbound_length"`
	OutboundLength   int    `json:"outbound_length"`
	InboundQuantity  int    `json:"inbound_quantity"`
	OutboundQuantity int    `json:"outbound_quantity"`
	SignatureType    int    `json:"signature_type"`
	BootstrapTimeout int    `json:"bootstrap_timeout"`
}

func (r i2pSettingsRequest) config() config.I2PConfig {
	return config.I2PConfig{Enabled: r.Enabled, Expose: r.Expose, Binary: r.Binary, SAMAddress: r.SAMAddress, VirtualPort: r.VirtualPort, InboundLength: r.InboundLength, OutboundLength: r.OutboundLength, InboundQuantity: r.InboundQuantity, OutboundQuantity: r.OutboundQuantity, SignatureType: r.SignatureType, BootstrapTimeout: r.BootstrapTimeout}
}

func (s *Server) handleAdminTorPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	data := overlayPageData{
		AdminSectionPageData: AdminSectionPageData{
			PageData:    PageData{Title: overlayText(r, "tor_title"), Active: "tor", User: account},
			Description: overlayText(r, "tor_description"),
			TorSection:  true,
		},
		TorConfig: s.config.Server.Tor,
	}
	if s.torManager != nil {
		data.TorStatus = s.torManager.Status()
		if vanity := s.torManager.Vanity(); vanity != nil {
			data.Vanity = vanity.Status()
		}
	}
	if r.Method == http.MethodGet && r.URL.Query().Get("action") == "accepted" {
		data.Notice = overlayText(r, "action_accepted")
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, overlayUploadLimit)
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			if err := r.ParseMultipartForm(overlayUploadLimit); err != nil {
				data.Error = overlayText(r, "error_file_read")
			} else if !s.validOverlayPageCSRF(r) {
				data.Error = overlayText(r, "error_form_expired")
			} else {
				s.handleTorPageAction(w, r, &data)
				if data.Error == "" {
					http.Redirect(w, r, r.URL.Path+"?action=accepted", http.StatusSeeOther)
					return
				}
			}
		} else if err := r.ParseForm(); err != nil {
			data.Error = overlayText(r, "error_form_read")
		} else if !s.validOverlayPageCSRF(r) {
			data.Error = overlayText(r, "error_form_expired")
		} else {
			s.handleTorPageAction(w, r, &data)
			if data.Error == "" {
				http.Redirect(w, r, r.URL.Path+"?action=accepted", http.StatusSeeOther)
				return
			}
		}
	}
	s.renderOverlayPage(w, r, &data)
}

func (s *Server) handleI2PPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	data := overlayPageData{
		AdminSectionPageData: AdminSectionPageData{
			PageData:    PageData{Title: overlayText(r, "i2p_title"), Active: "i2p", User: account},
			Description: overlayText(r, "i2p_description"),
			I2PSection:  true,
		},
		I2PConfig: s.config.Server.I2P,
	}
	if s.i2pManager != nil {
		data.I2PStatus = s.i2pManager.Status()
	}
	if r.Method == http.MethodGet && r.URL.Query().Get("action") == "accepted" {
		data.Notice = overlayText(r, "action_accepted")
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = overlayText(r, "error_form_read")
		} else if !s.validOverlayPageCSRF(r) {
			data.Error = overlayText(r, "error_form_expired")
		} else {
			s.handleI2PPageAction(w, r, &data)
			if data.Error == "" {
				http.Redirect(w, r, r.URL.Path+"?action=accepted", http.StatusSeeOther)
				return
			}
		}
	}
	s.renderOverlayPage(w, r, &data)
}

func (s *Server) renderOverlayPage(w http.ResponseWriter, r *http.Request, data *overlayPageData) {
	s.populatePageData(&data.PageData, r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) validOverlayPageCSRF(r *http.Request) bool {
	return s.csrfManager != nil && s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token"))
}

func overlayText(r *http.Request, key string) string {
	return i18n.T(requestPageLanguage(r), "admin.overlay."+key)
}

func overlayFieldText(language, field string) string {
	key := "admin.overlay.field_" + strings.ReplaceAll(field, " ", "_")
	return i18n.T(language, key)
}

func overlayFormError(r *http.Request, err error) string {
	language := requestPageLanguage(r)
	if field, ok := strings.CutSuffix(err.Error(), " must be a whole number"); ok {
		return i18n.TranslateFormat(language, "admin.overlay.error_integer", map[string]string{"field": overlayFieldText(language, field)})
	}
	if field, ok := strings.CutSuffix(err.Error(), " must be true or false"); ok {
		return i18n.TranslateFormat(language, "admin.overlay.error_tor_invalid", map[string]string{"field": overlayFieldText(language, field)})
	}
	return overlayText(r, "error_action_failed")
}

func overlayValidationError(r *http.Request, network string, err error) string {
	language := requestPageLanguage(r)
	field, _, ok := strings.Cut(err.Error(), ": ")
	if !ok {
		return overlayText(r, "error_action_failed")
	}
	return i18n.TranslateFormat(language, "admin.overlay.error_"+network+"_invalid", map[string]string{"field": overlayFieldText(language, field)})
}

func (s *Server) handleTorPageAction(w http.ResponseWriter, r *http.Request, data *overlayPageData) {
	if s.torManager == nil {
		data.Error = overlayText(r, "error_tor_unavailable")
		return
	}
	switch r.FormValue("action") {
	case "save":
		settings, err := parseTorForm(r, s.config.Server.Tor)
		if err != nil {
			data.Error = overlayFormError(r, err)
			return
		}
		if err := validateTor(settings); err != nil {
			data.Error = overlayValidationError(r, "tor", err)
			return
		}
		if err := config.SetTorConfig(settings); err != nil {
			data.Error = overlayText(r, "error_save")
			return
		}
		s.config.Server.Tor = settings
		go func() {
			logOverlayActionError("Tor configuration update", s.torManager.UpdateConfig(toTorConfig(settings)))
		}()
		s.auditOverlay(r, "overlay.tor_config_saved", "Tor runtime settings updated")
		data.Notice = overlayText(r, "tor_saved")
		data.TorConfig = settings
	case "restart":
		go func() { logOverlayActionError("Tor restart", s.torManager.Restart()) }()
		data.Notice = overlayText(r, "tor_restart_requested")
	case "regenerate":
		if r.FormValue("confirm_replace") != "on" {
			data.Error = overlayText(r, "error_confirm_tor_address")
			return
		}
		go func() {
			if _, err := s.torManager.RegenerateAddress(); err != nil {
				logOverlayActionError("Tor address regeneration", err)
			}
		}()
		s.auditOverlay(r, "overlay.tor_address_regenerated", "Tor hidden-service identity regeneration requested")
		data.Notice = overlayText(r, "tor_regeneration_started")
	case "vanity_start":
		vanity := s.torManager.Vanity()
		if vanity == nil {
			data.Error = overlayText(r, "error_vanity_unavailable")
			return
		}
		workers, err := parseOptionalInt(r.FormValue("workers"), 0)
		if err != nil {
			data.Error = overlayText(r, "error_workers_integer")
			return
		}
		status, err := vanity.Start(strings.TrimSpace(r.FormValue("prefix")), workers)
		if err != nil {
			data.Error = overlayText(r, "error_vanity_start")
			return
		}
		data.Vanity = status
		s.auditOverlay(r, "overlay.tor_vanity_started", "prefix="+strings.TrimSpace(r.FormValue("prefix")))
		data.Notice = overlayText(r, "vanity_started")
	case "vanity_cancel":
		if vanity := s.torManager.Vanity(); vanity != nil {
			vanity.Cancel()
		}
		s.auditOverlay(r, "overlay.tor_vanity_cancelled", "Tor vanity search cancellation requested")
		data.Notice = overlayText(r, "vanity_cancelled")
	case "vanity_apply":
		if r.FormValue("confirm_replace") != "on" {
			data.Error = overlayText(r, "error_confirm_tor_address")
			return
		}
		address := strings.TrimSpace(r.FormValue("address"))
		if !isTorOnionAddress(address) || !torCandidateExists(s.torManager.Vanity(), address) {
			data.Error = overlayText(r, "error_vanity_candidate")
			return
		}
		go func() {
			if _, err := s.torManager.ApplyVanity(address); err != nil {
				logOverlayActionError("Tor vanity address apply", err)
			}
		}()
		s.auditOverlay(r, "overlay.tor_vanity_applied", "candidate="+address)
		data.Notice = overlayText(r, "vanity_applied")
	case "import":
		if r.FormValue("confirm_replace") != "on" {
			data.Error = overlayText(r, "error_confirm_tor_import")
			return
		}
		files, err := readTorImportFiles(r)
		if err != nil {
			data.Error = overlayText(r, "error_key_upload")
			return
		}
		candidate, err := s.torManager.ImportFiles(files)
		if err != nil {
			data.Error = overlayText(r, "error_key_invalid")
			return
		}
		go func() {
			if _, err := s.torManager.ApplyVanity(candidate.Address); err != nil {
				logOverlayActionError("Tor key import", err)
			}
		}()
		s.auditOverlay(r, "overlay.tor_keys_imported", "address="+candidate.Address)
		data.Notice = overlayText(r, "tor_keys_imported")
	default:
		data.Error = overlayText(r, "error_tor_action")
	}
}

func isTorOnionAddress(address string) bool {
	if len(address) != 62 || !strings.HasSuffix(address, ".onion") {
		return false
	}
	for _, r := range strings.TrimSuffix(address, ".onion") {
		if (r < 'a' || r > 'z') && (r < '2' || r > '7') {
			return false
		}
	}
	return true
}

func torCandidateExists(vanity *tor.Vanity, address string) bool {
	if vanity == nil {
		return false
	}
	for _, candidate := range vanity.Status().Candidates {
		if candidate == address {
			return true
		}
	}
	return false
}

func (s *Server) handleI2PPageAction(w http.ResponseWriter, r *http.Request, data *overlayPageData) {
	if s.i2pManager == nil {
		data.Error = overlayText(r, "error_i2p_unavailable")
		return
	}
	switch r.FormValue("action") {
	case "save":
		settings, err := parseI2PForm(r, s.config.Server.I2P)
		if err != nil {
			data.Error = overlayFormError(r, err)
			return
		}
		if err := validateI2P(settings); err != nil {
			data.Error = overlayValidationError(r, "i2p", err)
			return
		}
		if err := config.SetI2PConfig(settings); err != nil {
			data.Error = overlayText(r, "error_save")
			return
		}
		s.config.Server.I2P = settings
		s.config.Server.I2PEnabled = settings.Enabled
		go func() { logOverlayActionError("I2P configuration update", s.i2pManager.Update(toI2PConfig(settings))) }()
		data.I2PConfig = settings
		data.Notice = overlayText(r, "i2p_saved")
	case "restart":
		go func() { logOverlayActionError("I2P restart", s.i2pManager.Restart()) }()
		data.Notice = overlayText(r, "i2p_restart_requested")
	case "regenerate":
		if r.FormValue("confirm_replace") != "on" {
			data.Error = overlayText(r, "error_confirm_i2p_address")
			return
		}
		go func() {
			if _, err := s.i2pManager.RegenerateAddress(); err != nil {
				logOverlayActionError("I2P address regeneration", err)
			}
		}()
		data.Notice = overlayText(r, "i2p_regeneration_started")
	default:
		data.Error = overlayText(r, "error_i2p_action")
	}
}

func parseTorForm(r *http.Request, current config.TorConfig) (config.TorConfig, error) {
	for _, field := range []struct {
		name   string
		target *bool
	}{{"enabled", &current.Enabled}, {"use_network", &current.UseNetwork}, {"allow_user_preference", &current.AllowUserPreference}} {
		value := r.FormValue(field.name)
		if value == "" {
			*field.target = false
			continue
		}
		parsed, err := config.ParseBool(value, false)
		if err != nil {
			return current, fmt.Errorf("%s must be true or false", strings.ReplaceAll(field.name, "_", " "))
		}
		*field.target = parsed
	}
	return current, nil
}

func formCheckbox(r *http.Request, name string) bool {
	for _, value := range r.Form[name] {
		if value == "on" || value == "true" || value == "1" {
			return true
		}
	}
	return false
}

func parseI2PForm(r *http.Request, current config.I2PConfig) (config.I2PConfig, error) {
	current.Enabled = r.FormValue("enabled") == "on"
	current.Expose = r.FormValue("expose") == "on"
	current.Binary = strings.TrimSpace(r.FormValue("binary"))
	current.SAMAddress = strings.TrimSpace(r.FormValue("sam_address"))
	intFields := []struct {
		name   string
		target *int
	}{{"virtual_port", &current.VirtualPort}, {"inbound_length", &current.InboundLength}, {"outbound_length", &current.OutboundLength}, {"inbound_quantity", &current.InboundQuantity}, {"outbound_quantity", &current.OutboundQuantity}, {"signature_type", &current.SignatureType}, {"bootstrap_timeout", &current.BootstrapTimeout}}
	for _, field := range intFields {
		value, err := strconv.Atoi(r.FormValue(field.name))
		if err != nil {
			return current, fmt.Errorf("%s must be a whole number", strings.ReplaceAll(field.name, "_", " "))
		}
		*field.target = value
	}
	return current, nil
}

func parseOptionalInt(value string, fallback int) (int, error) {
	if strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	return strconv.Atoi(value)
}

func validateTor(settings config.TorConfig) error {
	if violations := tor.Validate(toTorConfig(settings)); len(violations) != 0 {
		return fmt.Errorf("%s: %s", strings.ReplaceAll(violations[0].Field, "_", " "), violations[0].Message)
	}
	return nil
}

func validateI2P(settings config.I2PConfig) error {
	if violations := i2p.Validate(toI2PConfig(settings)); len(violations) != 0 {
		return fmt.Errorf("%s: %s", strings.ReplaceAll(violations[0].Field, "_", " "), violations[0].Message)
	}
	return nil
}

func toTorConfig(c config.TorConfig) tor.Config {
	return tor.Config{Enabled: c.Enabled, Binary: c.Binary, Expose: c.Expose, ContactEmail: c.ContactEmail, UseNetwork: c.UseNetwork, AllowUserPreference: c.AllowUserPreference, MaxCircuits: c.MaxCircuits, StartupTimeout: c.StartupTimeout, CircuitTimeout: c.CircuitTimeout, BootstrapTimeout: c.BootstrapTimeout, SafeLogging: c.SafeLogging, MaxStreamsPerCircuit: c.MaxStreamsPerCircuit, CloseCircuitOnStreamLimit: c.CloseCircuitOnStreamLimit, BandwidthRate: c.BandwidthRate, BandwidthBurst: c.BandwidthBurst, MaxMonthlyBandwidth: c.MaxMonthlyBandwidth, NumIntroPoints: c.NumIntroPoints, VirtualPort: c.VirtualPort}
}

func toI2PConfig(c config.I2PConfig) i2p.Config {
	return i2p.Config{Enabled: c.Enabled, Binary: c.Binary, SAMAddress: c.SAMAddress, VirtualPort: c.VirtualPort, InboundLength: c.InboundLength, OutboundLength: c.OutboundLength, InboundQuantity: c.InboundQuantity, OutboundQuantity: c.OutboundQuantity, SignatureType: c.SignatureType, BootstrapTimeout: c.BootstrapTimeout}
}

func (s *Server) registerAdminOverlayRoutes(api string) {
	torBase := api + "/server/" + s.config.Server.AdminPath + "/network/tor"
	i2pBase := api + "/server/" + s.config.Server.AdminPath + "/network/i2p"
	register := func(method, path, summary string, handler http.HandlerFunc) {
		s.addRegisteredRoute(Route{
			Method: method, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(method, path), Summary: summary, Auth: "operator",
			Handler: s.requireAdminUserAPI(handler).ServeHTTP,
		})
	}
	for _, route := range []struct {
		method  string
		suffix  string
		summary string
	}{
		{http.MethodGet, "", "Get administrator Tor settings and status"},
		{http.MethodPatch, "", "Update administrator Tor settings"},
		{http.MethodPost, "/validate", "Validate administrator Tor settings"},
		{http.MethodPost, "/restart", "Restart the Tor process"},
		{http.MethodPost, "/regenerate", "Regenerate the Tor onion address"},
		{http.MethodPost, "/import", "Import external Tor keys"},
		{http.MethodGet, "/vanity", "Get Tor vanity generation status"},
		{http.MethodPost, "/vanity", "Start Tor vanity generation"},
		{http.MethodDelete, "/vanity", "Cancel Tor vanity generation"},
		{http.MethodPost, "/vanity/apply", "Apply a Tor vanity address"},
	} {
		register(route.method, torBase+route.suffix, route.summary, s.handleAdminTorAPI)
	}
	for _, route := range []struct {
		method  string
		suffix  string
		summary string
	}{
		{http.MethodGet, "", "Get administrator I2P settings and status"},
		{http.MethodPatch, "", "Update administrator I2P settings"},
		{http.MethodPost, "/validate", "Validate administrator I2P settings"},
		{http.MethodPost, "/restart", "Restart the I2P provider"},
		{http.MethodPost, "/regenerate", "Regenerate the I2P address"},
	} {
		register(route.method, i2pBase+route.suffix, route.summary, s.handleAdminI2PAPI)
	}
}

func (s *Server) handleAdminTorAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/network/tor"
	path := strings.TrimPrefix(r.URL.Path, base)
	if path == "" {
		switch r.Method {
		case http.MethodGet:
			status := tor.Status{State: "unavailable"}
			vanity := tor.VanityStatus{State: "idle", Candidates: []string{}}
			if s.torManager != nil {
				status = s.torManager.Status()
				if value := s.torManager.Vanity(); value != nil {
					vanity = value.Status()
				}
			}
			apiresponse.Success(w, map[string]any{"status": torStatusResponse(status), "config": torConfigResponse(s.config.Server.Tor), "vanity": vanity})
		case http.MethodPatch:
			var input torSettingsRequest
			if !decodeLifecycleJSON(w, r, &input) {
				return
			}
			request := input.config(s.config.Server.Tor)
			if violations := tor.Validate(toTorConfig(request)); len(violations) > 0 {
				apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "Tor configuration is invalid", map[string]any{"errors": violations})
				return
			}
			if s.torManager == nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "admin.overlay.error_tor_unavailable")
				return
			}
			if err := config.SetTorConfig(request); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
				return
			}
			s.config.Server.Tor = request
			go func() {
				logOverlayActionError("Tor configuration update", s.torManager.UpdateConfig(toTorConfig(request)))
			}()
			s.auditOverlay(r, "overlay.tor_config_saved", "Tor runtime settings updated")
			apiresponse.Success(w, map[string]any{"message": "Configuration saved. Tor restarting...", "status": map[string]string{"state": "restarting"}})
		default:
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		}
		return
	}
	if path == "/validate" && r.Method == http.MethodPost {
		var input torSettingsRequest
		if !decodeLifecycleJSON(w, r, &input) {
			return
		}
		request := input.config(s.config.Server.Tor)
		violations := tor.Validate(toTorConfig(request))
		apiresponse.Success(w, map[string]any{"valid": len(violations) == 0, "errors": violations})
		return
	}
	if path == "/vanity" {
		if s.torManager == nil || s.torManager.Vanity() == nil {
			apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "vanity address generation is unavailable")
			return
		}
		vanity := s.torManager.Vanity()
		switch r.Method {
		case http.MethodGet:
			apiresponse.Success(w, vanity.Status())
		case http.MethodPost:
			var request struct {
				Prefix  string `json:"prefix"`
				Workers int    `json:"workers"`
			}
			if !decodeLifecycleJSON(w, r, &request) {
				return
			}
			if len(request.Prefix) < 1 || len(request.Prefix) > 6 {
				apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "errors.tor_prefix_invalid")
				return
			}
			for _, char := range request.Prefix {
				if (char < 'a' || char > 'z') && (char < '2' || char > '7') {
					apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "errors.tor_prefix_invalid")
					return
				}
			}
			status, err := vanity.Start(request.Prefix, request.Workers)
			if err != nil {
				if status.State == "running" {
					apiresponse.ErrorWithStatus(w, http.StatusConflict, "CONFLICT", err.Error())
				} else {
					apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
				}
				return
			}
			s.auditOverlay(r, "overlay.tor_vanity_started", "prefix="+request.Prefix)
			apiresponse.Write(w, http.StatusAccepted, status)
		case http.MethodDelete:
			vanity.Cancel()
			s.auditOverlay(r, "overlay.tor_vanity_cancelled", "Tor vanity search cancellation requested")
			apiresponse.Success(w, map[string]string{"state": vanity.Status().State})
		default:
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		}
		return
	}
	if s.torManager == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "admin.overlay.error_tor_unavailable")
		return
	}
	switch path {
	case "/restart":
		if r.Method != http.MethodPost {
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		go func() { logOverlayActionError("Tor restart", s.torManager.Restart()) }()
		s.auditOverlay(r, "overlay.tor_restarted", "Tor restart requested")
		apiresponse.Success(w, map[string]any{"message": "Tor restart requested", "status": map[string]string{"state": "restarting"}})
	case "/regenerate":
		if r.Method != http.MethodPost {
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		var request struct {
			Confirm bool `json:"confirm"`
		}
		if !decodeLifecycleJSON(w, r, &request) {
			return
		}
		if !request.Confirm {
			apiresponse.ErrorKey(w, r, "VALIDATION_FAILED", "admin.overlay.error_confirm_tor_address")
			return
		}
		go func() {
			if _, err := s.torManager.RegenerateAddress(); err != nil {
				logOverlayActionError("Tor address regeneration", err)
			}
		}()
		s.auditOverlay(r, "overlay.tor_address_regenerated", "Tor hidden-service identity regeneration requested")
		apiresponse.Success(w, map[string]any{"message": "Tor address regeneration started", "status": map[string]string{"state": "restarting"}})
	case "/vanity/apply":
		var request struct {
			Address string `json:"address"`
			Confirm bool   `json:"confirm"`
		}
		if r.Method != http.MethodPost {
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		if !decodeLifecycleJSON(w, r, &request) {
			return
		}
		if !request.Confirm || request.Address == "" {
			apiresponse.ErrorKey(w, r, "VALIDATION_FAILED", "errors.vanity_address_confirmation_required")
			return
		}
		if !isTorOnionAddress(request.Address) || !torCandidateExists(s.torManager.Vanity(), request.Address) {
			apiresponse.ErrorKey(w, r, "VALIDATION_FAILED", "errors.vanity_candidate_invalid")
			return
		}
		go func() {
			if _, err := s.torManager.ApplyVanity(request.Address); err != nil {
				logOverlayActionError("Tor vanity address apply", err)
			}
		}()
		s.auditOverlay(r, "overlay.tor_vanity_applied", "candidate="+request.Address)
		apiresponse.Success(w, map[string]any{"message": "Tor vanity address activation started", "status": map[string]string{"state": "restarting"}})
	case "/import":
		if r.Method != http.MethodPost {
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, overlayUploadLimit)
		if r.FormValue("confirm") != "true" {
			apiresponse.ErrorKey(w, r, "VALIDATION_FAILED", "admin.overlay.error_confirm_tor_address")
			return
		}
		files, err := readTorImportFiles(r)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid Tor key upload")
			return
		}
		candidate, err := s.torManager.ImportFiles(files)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid Tor key files")
			return
		}
		go func() {
			if _, err := s.torManager.ApplyVanity(candidate.Address); err != nil {
				logOverlayActionError("Tor key import", err)
			}
		}()
		s.auditOverlay(r, "overlay.tor_keys_imported", "address="+candidate.Address)
		apiresponse.Success(w, map[string]any{"message": "Imported Tor keys validated; restart started", "address": candidate.Address, "status": map[string]string{"state": "restarting"}})
	default:
		apiresponse.ErrorForStatus(w, http.StatusNotFound, "Tor endpoint not found")
	}
}

func (s *Server) handleAdminI2PAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/network/i2p"
	path := strings.TrimPrefix(r.URL.Path, base)
	if path == "" {
		switch r.Method {
		case http.MethodGet:
			status := i2p.Status{State: "disabled", Provider: "none"}
			if s.i2pManager != nil {
				status = s.i2pManager.Status()
			}
			apiresponse.Success(w, map[string]any{"status": i2pStatusResponse(status), "config": i2pConfigResponse(s.config.Server.I2P)})
		case http.MethodPatch:
			var input i2pSettingsRequest
			if !decodeLifecycleJSON(w, r, &input) {
				return
			}
			request := input.config()
			if violations := i2p.Validate(toI2PConfig(request)); len(violations) > 0 {
				apiresponse.ErrorWithDetails(w, "VALIDATION_FAILED", "I2P configuration is invalid", map[string]any{"errors": violations})
				return
			}
			if s.i2pManager == nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "admin.overlay.error_i2p_unavailable")
				return
			}
			if err := config.SetI2PConfig(request); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
				return
			}
			s.config.Server.I2P = request
			s.config.Server.I2PEnabled = request.Enabled
			go func() { logOverlayActionError("I2P configuration update", s.i2pManager.Update(toI2PConfig(request))) }()
			s.auditOverlay(r, "overlay.i2p_config_saved", "I2P runtime settings updated")
			apiresponse.Success(w, map[string]any{"message": "Configuration saved. I2P restarting...", "status": map[string]string{"state": "restarting"}})
		default:
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		}
		return
	}
	if path == "/validate" && r.Method == http.MethodPost {
		var input i2pSettingsRequest
		if !decodeLifecycleJSON(w, r, &input) {
			return
		}
		request := input.config()
		violations := i2p.Validate(toI2PConfig(request))
		apiresponse.Success(w, map[string]any{"valid": len(violations) == 0, "errors": violations})
		return
	}
	if s.i2pManager == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "admin.overlay.error_i2p_unavailable")
		return
	}
	switch path {
	case "/restart":
		if r.Method != http.MethodPost {
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		go func() { logOverlayActionError("I2P restart", s.i2pManager.Restart()) }()
		s.auditOverlay(r, "overlay.i2p_restarted", "I2P provider restart requested")
		apiresponse.Success(w, map[string]any{"message": "I2P restart requested", "status": map[string]string{"state": "starting"}})
	case "/regenerate":
		if r.Method != http.MethodPost {
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		var request struct {
			Confirm bool `json:"confirm"`
		}
		if !decodeLifecycleJSON(w, r, &request) {
			return
		}
		if !request.Confirm {
			apiresponse.ErrorKey(w, r, "VALIDATION_FAILED", "admin.overlay.error_confirm_i2p_address")
			return
		}
		go func() {
			if _, err := s.i2pManager.RegenerateAddress(); err != nil {
				logOverlayActionError("I2P address regeneration", err)
			}
		}()
		s.auditOverlay(r, "overlay.i2p_address_regenerated", "I2P destination regeneration requested")
		apiresponse.Success(w, map[string]any{"message": "I2P address regeneration started", "status": map[string]string{"state": "starting"}})
	default:
		apiresponse.ErrorForStatus(w, http.StatusNotFound, "I2P endpoint not found")
	}
}

func torStatusResponse(status tor.Status) map[string]any {
	return map[string]any{"state": status.State, "binary_path": status.BinaryPath, "binary_version": status.BinaryVersion, "onion_address": status.OnionAddress, "uptime_seconds": status.UptimeSeconds, "circuits_active": status.CircuitsActive}
}

func torConfigResponse(c config.TorConfig) map[string]any {
	return map[string]any{"enabled": c.Enabled, "use_network": c.UseNetwork, "allow_user_preference": c.AllowUserPreference}
}

func i2pConfigResponse(c config.I2PConfig) map[string]any {
	return map[string]any{"enabled": c.Enabled, "expose": c.Expose, "binary": c.Binary, "sam_address": c.SAMAddress, "virtual_port": c.VirtualPort, "inbound_length": c.InboundLength, "outbound_length": c.OutboundLength, "inbound_quantity": c.InboundQuantity, "outbound_quantity": c.OutboundQuantity, "signature_type": c.SignatureType, "bootstrap_timeout": c.BootstrapTimeout}
}

func i2pStatusResponse(status i2p.Status) map[string]any {
	return map[string]any{"state": status.State, "provider": status.Provider, "binary_path": status.BinaryPath, "sam_address": status.SAMAddress, "eepsite_address": status.Address, "uptime_seconds": status.UptimeSeconds}
}

func readTorImportFiles(r *http.Request) (map[string][]byte, error) {
	if r.MultipartForm == nil {
		if err := r.ParseMultipartForm(overlayUploadLimit); err != nil {
			return nil, err
		}
	}
	files := make(map[string][]byte)
	for _, headers := range r.MultipartForm.File {
		for _, header := range headers {
			if header.Size > overlayUploadLimit {
				return nil, errors.New("tor key upload is too large")
			}
			file, err := header.Open()
			if err != nil {
				return nil, err
			}
			content, readErr := io.ReadAll(io.LimitReader(file, overlayUploadLimit+1))
			closeErr := file.Close()
			if readErr != nil {
				return nil, readErr
			}
			if closeErr != nil {
				return nil, closeErr
			}
			if len(content) > overlayUploadLimit {
				return nil, errors.New("tor key upload is too large")
			}
			name := filepath.Base(header.Filename)
			if strings.EqualFold(filepath.Ext(name), ".zip") {
				if err := readTorKeyZip(content, files); err != nil {
					return nil, err
				}
				continue
			}
			if !allowedTorKeyName(name) {
				return nil, fmt.Errorf("unsupported Tor key file %q", name)
			}
			files[name] = content
		}
	}
	return files, nil
}

func readTorKeyZip(content []byte, files map[string][]byte) error {
	reader, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return errors.New("invalid Tor key archive")
	}
	for _, file := range reader.File {
		if file.FileInfo().IsDir() {
			continue
		}
		name := filepath.Base(file.Name)
		if !allowedTorKeyName(name) {
			continue
		}
		if file.UncompressedSize64 > overlayUploadLimit {
			return errors.New("tor key archive member is too large")
		}
		opened, err := file.Open()
		if err != nil {
			return err
		}
		data, readErr := io.ReadAll(io.LimitReader(opened, overlayUploadLimit+1))
		closeErr := opened.Close()
		if readErr != nil {
			return readErr
		}
		if closeErr != nil {
			return closeErr
		}
		if len(data) > overlayUploadLimit {
			return errors.New("tor key archive member is too large")
		}
		files[name] = data
	}
	return nil
}

func allowedTorKeyName(name string) bool {
	switch name {
	case "hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname":
		return true
	default:
		return false
	}
}

func logOverlayActionError(action string, err error) {
	if err != nil {
		log.Printf("WARN: %s failed: %v", action, err)
	}
}

func (s *Server) auditOverlay(r *http.Request, action, details string) {
	actor := admin.FromContext(r.Context())
	if actor == nil || s.auditService == nil {
		return
	}
	_ = s.auditService.LogAction(r.Context(), int64(actor.ID), actor.Username, action, "overlay_network", 0, details, true, nil)
}
