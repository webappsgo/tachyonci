package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	userpkg "github.com/webappsgo/tachyonci/src/user"
)

type securitySettingsData struct {
	PageData
	Settings config.AdminSecuritySettings
	Fields   map[string]string
	Errors   map[string]string
	Error    string
	Notice   string
}

type securitySettingsPatch struct {
	Limit  *securityRateLimitPatch `json:"limit"`
	Server *securityServerPatch    `json:"server"`
	Web    *securityWebPatch       `json:"web"`
}

type securityServerPatch struct {
	AdminPath *string                `json:"admin_path"`
	Security  *securityControlsPatch `json:"security"`
}

type securityRateLimitPatch struct {
	Read         *securityRateClassPatch    `json:"read"`
	Write        *securityRateClassPatch    `json:"write"`
	Health       *securityRateClassPatch    `json:"health"`
	Strict       *securityRateClassPatch    `json:"strict"`
	AuthFailures *securityAuthFailuresPatch `json:"auth_failures"`
	FileUpload   *securityRateClassPatch    `json:"file_upload"`
	GlobalBurst  *int                       `json:"global_burst"`
}

type securityAuthFailuresPatch struct {
	Requests       *int `json:"requests"`
	Window         *int `json:"window"`
	PrefixRequests *int `json:"prefix_requests"`
	GlobalRequests *int `json:"global_requests"`
}

type securityRateClassPatch struct {
	Requests *int `json:"requests"`
	Window   *int `json:"window"`
}

type securityControlsPatch struct {
	AccountLockout *securityLockoutPatch `json:"account_lockout"`
	IPBlock        *securityIPBlockPatch `json:"ip_block"`
}

type securityLockoutPatch struct {
	SoftAttempts      *int `json:"soft_lock_attempts"`
	SoftDuration      *int `json:"soft_lock_duration"`
	HardAttempts      *int `json:"hard_lock_attempts"`
	HardDuration      *int `json:"hard_lock_duration"`
	PermanentAttempts *int `json:"permanent_lock_attempts"`
	SoftWindow        *int `json:"soft_lock_window"`
	HardWindow        *int `json:"hard_lock_window"`
	PermanentWindow   *int `json:"permanent_lock_window"`
}

type securityIPBlockPatch struct {
	Enabled       *bool `json:"enabled"`
	Escalation    *bool `json:"escalation"`
	FirstDuration *int  `json:"first_duration"`
	MaxDuration   *int  `json:"max_duration"`
}

type securityWebPatch struct {
	CORS *string            `json:"cors"`
	CSP  *securityCSPPatch  `json:"csp"`
	HSTS *securityHSTSPatch `json:"hsts"`
}

type securityCSPPatch struct {
	Enabled *bool `json:"enabled"`
}

type securityHSTSPatch struct {
	Enabled           *bool `json:"enabled"`
	MaxAgeSeconds     *int  `json:"max_age_seconds"`
	IncludeSubdomains *bool `json:"include_subdomains"`
	Preload           *bool `json:"preload"`
}

func (s *Server) handleAdminSecuritySettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if admin.FromContext(r.Context()) == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		apiresponse.Success(w, map[string]any{"settings": securitySettingsValue(s.adminSecuritySettings())})
	case http.MethodPatch:
		patch, err := decodeSecuritySettingsPatch(w, r)
		if err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "VALIDATION_FAILED", "invalid security settings")
			return
		}
		settings := s.adminSecuritySettings()
		applySecuritySettingsPatch(&settings, patch)
		if err := config.SaveAdminSecuritySettings(settings); err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "security settings contain an invalid value")
			return
		}
		s.applyAdminSecuritySettings(settings)
		s.auditAdminSecuritySettings(r, patch)
		apiresponse.Success(w, map[string]any{"settings": securitySettingsValue(s.adminSecuritySettings())})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
	}
}

func decodeSecuritySettingsPatch(w http.ResponseWriter, r *http.Request) (securitySettingsPatch, error) {
	var patch securitySettingsPatch
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return patch, err
	}
	var raw any
	if err := json.Unmarshal(body, &raw); err != nil {
		return patch, err
	}
	if containsJSONNull(raw) {
		return patch, errors.New("null setting value")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&patch); err != nil {
		return patch, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return patch, errors.New("multiple JSON values")
	}
	if patch.Limit == nil && patch.Server == nil && patch.Web == nil {
		return patch, errors.New("empty patch")
	}
	return patch, nil
}

func (s *Server) handleAdminRateLimitSettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if admin.FromContext(r.Context()) == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		apiresponse.Success(w, map[string]any{"settings": securitySettingsValue(s.adminSecuritySettings())["limit"]})
	case http.MethodPatch:
		patch, err := decodeSecuritySettingsPatch(w, r)
		if err != nil || patch.Limit == nil || patch.Server != nil || patch.Web != nil {
			apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "VALIDATION_FAILED", "invalid rate-limit settings")
			return
		}
		settings := s.adminSecuritySettings()
		applySecuritySettingsPatch(&settings, patch)
		if err := config.SaveAdminSecuritySettings(settings); err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "rate-limit settings contain an invalid value")
			return
		}
		s.applyAdminSecuritySettings(settings)
		s.auditAdminSecuritySettings(r, patch)
		apiresponse.Success(w, map[string]any{"settings": securitySettingsValue(s.adminSecuritySettings())["limit"]})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
	}
}

func (s *Server) handleAdminRateLimitSettingsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	page := securitySettingsData{PageData: PageData{Title: "Rate Limiting", Active: "ratelimit", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}}, Settings: s.adminSecuritySettings()}
	if r.Method == http.MethodPost {
		page.Settings, page.Error, page.Errors = s.parseAdminRateLimitSettingsForm(w, r, page.Settings)
		if page.Error == "" {
			if err := config.SaveAdminSecuritySettings(page.Settings); err != nil {
				page.Error = i18n.T(requestPageLanguage(r), "admin.rate_limit_settings.error_validation")
				w.WriteHeader(http.StatusUnprocessableEntity)
			} else {
				s.applyAdminSecuritySettings(page.Settings)
				s.auditAdminSecuritySettings(r, securitySettingsPatch{Limit: &securityRateLimitPatch{}})
				page.Notice = i18n.T(requestPageLanguage(r), "admin.rate_limit_settings.saved")
			}
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
	}
	s.populatePageData(&page.PageData, r)
	page.Title = i18n.T(page.Lang, "admin.rate_limit_settings.title")
	page.Fields = rateLimitSettingsFormValues(page.Settings)
	if r.Method == http.MethodPost {
		for key, values := range r.PostForm {
			if len(values) == 1 {
				page.Fields[key] = values[0]
			}
		}
	}
	s.SetCSRFCookie(w, page.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/rate_limit_settings.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Rate limiting page could not be rendered", err)
	}
}

func (s *Server) parseAdminRateLimitSettingsForm(w http.ResponseWriter, r *http.Request, settings config.AdminSecuritySettings) (config.AdminSecuritySettings, string, map[string]string) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
		return settings, i18n.T(requestPageLanguage(r), "admin.rate_limit_settings.error_expired"), nil
	}
	values := rateLimitSettingsFormValues(settings)
	allowed := map[string]bool{"csrf_token": true}
	for key := range values {
		allowed[key] = true
	}
	for key, items := range r.PostForm {
		if !allowed[key] || len(items) != 1 {
			return settings, i18n.T(requestPageLanguage(r), "admin.rate_limit_settings.error_unknown"), nil
		}
	}
	checks := make(map[string]error, len(values))
	parse := func(key string, target *int) {
		value, err := strconv.Atoi(r.FormValue(key))
		if err == nil && (value < 1 || value > 1_000_000) {
			err = errors.New("outside supported range")
		}
		checks[key] = err
		if err == nil {
			*target = value
		}
	}
	parseWindow := func(key string, target *time.Duration) {
		value, err := strconv.Atoi(r.FormValue(key))
		if err == nil && (value < 1 || value > 86400) {
			err = errors.New("outside supported range")
		}
		checks[key] = err
		if err == nil {
			*target = time.Duration(value) * time.Second
		}
	}
	for key, target := range map[string]*int{
		"limit.read.requests": &settings.RateLimit.Read.Requests, "limit.write.requests": &settings.RateLimit.Write.Requests,
		"limit.health.requests": &settings.RateLimit.Health.Requests, "limit.strict.requests": &settings.RateLimit.Strict.Requests,
		"limit.auth_failures.requests":        &settings.RateLimit.AuthFailures.Requests,
		"limit.auth_failures.prefix_requests": &settings.RateLimit.AuthFailures.PrefixRequests,
		"limit.auth_failures.global_requests": &settings.RateLimit.AuthFailures.GlobalRequests,
		"limit.file_upload.requests":          &settings.RateLimit.FileUpload.Requests, "limit.global_burst": &settings.RateLimit.GlobalBurst,
	} {
		parse(key, target)
	}
	for key, target := range map[string]*time.Duration{
		"limit.read.window": &settings.RateLimit.Read.Window, "limit.write.window": &settings.RateLimit.Write.Window,
		"limit.health.window": &settings.RateLimit.Health.Window, "limit.strict.window": &settings.RateLimit.Strict.Window,
		"limit.auth_failures.window": &settings.RateLimit.AuthFailures.Window, "limit.file_upload.window": &settings.RateLimit.FileUpload.Window,
	} {
		parseWindow(key, target)
	}
	fieldErrors := make(map[string]string)
	for key, err := range checks {
		if err != nil {
			if id := securitySettingsFieldID(key); id != "" {
				fieldErrors[id] = i18n.T(requestPageLanguage(r), "admin.rate_limit_settings.error_number")
			}
		}
	}
	if len(fieldErrors) > 0 {
		return settings, i18n.T(requestPageLanguage(r), "admin.rate_limit_settings.error_invalid"), fieldErrors
	}
	return settings, "", nil
}

func rateLimitSettingsFormValues(settings config.AdminSecuritySettings) map[string]string {
	all := securitySettingsFormValues(settings)
	values := make(map[string]string, 15)
	for key, value := range all {
		if strings.HasPrefix(key, "limit.") {
			values[key] = value
		}
	}
	return values
}

func containsJSONNull(value any) bool {
	switch typed := value.(type) {
	case nil:
		return true
	case map[string]any:
		for _, child := range typed {
			if containsJSONNull(child) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if containsJSONNull(child) {
				return true
			}
		}
	}
	return false
}

func securitySettingsFromConfig(cfg *config.Config) config.AdminSecuritySettings {
	settings := config.AdminSecuritySettings{
		AdminPath: cfg.Server.AdminPath, RateLimit: cfg.Server.RateLimit,
		AccountLockout: cfg.Server.AccountLockout, IPBlock: cfg.Server.IPBlock,
		CORS: cfg.Server.CORS, CSPEnabled: cfg.Server.CSP.Enabled, HSTS: cfg.Server.HSTS,
	}
	if settings.AdminPath == "" {
		settings.AdminPath = "administration"
	}
	if settings.RateLimit == (config.RateLimitConfig{}) {
		settings.RateLimit = config.RateLimitConfig{
			Read:         config.RateLimitClassConfig{Requests: 120, Window: time.Minute},
			Write:        config.RateLimitClassConfig{Requests: 10, Window: time.Minute},
			Health:       config.RateLimitClassConfig{Requests: 120, Window: time.Minute},
			Strict:       config.RateLimitClassConfig{Requests: 10, Window: 15 * time.Minute},
			AuthFailures: config.AuthFailuresRateLimitConfig{Requests: 5, Window: 15 * time.Minute, PrefixRequests: 20, GlobalRequests: 1000},
			FileUpload:   config.RateLimitClassConfig{Requests: 10, Window: time.Hour},
			GlobalBurst:  240,
		}
	}
	if settings.RateLimit.Strict == (config.RateLimitClassConfig{}) {
		settings.RateLimit.Strict = config.RateLimitClassConfig{Requests: 10, Window: 15 * time.Minute}
	}
	if settings.RateLimit.AuthFailures == (config.AuthFailuresRateLimitConfig{}) {
		settings.RateLimit.AuthFailures = config.AuthFailuresRateLimitConfig{Requests: 5, Window: 15 * time.Minute, PrefixRequests: 20, GlobalRequests: 1000}
	}
	if settings.RateLimit.FileUpload == (config.RateLimitClassConfig{}) {
		settings.RateLimit.FileUpload = config.RateLimitClassConfig{Requests: 10, Window: time.Hour}
	}
	if settings.AccountLockout == (config.AccountLockoutConfig{}) {
		settings.AccountLockout = config.AccountLockoutConfig{
			SoftAttempts: 5, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute,
			HardAttempts: 10, HardWindow: time.Hour, HardDuration: time.Hour,
			PermanentAttempts: 15, PermanentWindow: 24 * time.Hour,
		}
	}
	if settings.IPBlock == (config.IPBlockConfig{}) {
		settings.IPBlock = config.IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: time.Hour, MaxDuration: 7 * 24 * time.Hour}
	}
	if settings.HSTS == (config.WebHSTSConfig{}) {
		settings.HSTS = config.WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000, IncludeSubdomains: true, Preload: true}
	}
	if !cfg.Server.CSPConfigured {
		settings.CSPEnabled = true
	}
	return settings
}

func (s *Server) adminSecuritySettings() config.AdminSecuritySettings {
	s.securitySettingsMu.RLock()
	defer s.securitySettingsMu.RUnlock()
	settings := securitySettingsFromConfig(s.config)
	if s.pendingAdminPath != "" {
		settings.AdminPath = s.pendingAdminPath
	}
	return settings
}

func securitySettingsValue(settings config.AdminSecuritySettings) map[string]any {
	seconds := func(value time.Duration) int { return int(value / time.Second) }
	return map[string]any{
		"limit": map[string]any{
			"read":          map[string]int{"requests": settings.RateLimit.Read.Requests, "window": seconds(settings.RateLimit.Read.Window)},
			"write":         map[string]int{"requests": settings.RateLimit.Write.Requests, "window": seconds(settings.RateLimit.Write.Window)},
			"health":        map[string]int{"requests": settings.RateLimit.Health.Requests, "window": seconds(settings.RateLimit.Health.Window)},
			"strict":        map[string]int{"requests": settings.RateLimit.Strict.Requests, "window": seconds(settings.RateLimit.Strict.Window)},
			"auth_failures": map[string]int{"requests": settings.RateLimit.AuthFailures.Requests, "window": seconds(settings.RateLimit.AuthFailures.Window), "prefix_requests": settings.RateLimit.AuthFailures.PrefixRequests, "global_requests": settings.RateLimit.AuthFailures.GlobalRequests},
			"file_upload":   map[string]int{"requests": settings.RateLimit.FileUpload.Requests, "window": seconds(settings.RateLimit.FileUpload.Window)},
			"global_burst":  settings.RateLimit.GlobalBurst,
		},
		"server": map[string]any{
			"admin_path": settings.AdminPath,
			"security": map[string]any{
				"account_lockout": map[string]int{
					"soft_lock_attempts": settings.AccountLockout.SoftAttempts, "soft_lock_duration": seconds(settings.AccountLockout.SoftDuration),
					"hard_lock_attempts": settings.AccountLockout.HardAttempts, "hard_lock_duration": seconds(settings.AccountLockout.HardDuration),
					"permanent_lock_attempts": settings.AccountLockout.PermanentAttempts,
					"soft_lock_window":        seconds(settings.AccountLockout.SoftWindow), "hard_lock_window": seconds(settings.AccountLockout.HardWindow),
					"permanent_lock_window": seconds(settings.AccountLockout.PermanentWindow),
				},
				"ip_block": map[string]any{
					"enabled": settings.IPBlock.Enabled, "escalation": settings.IPBlock.Escalation,
					"first_duration": seconds(settings.IPBlock.FirstDuration), "max_duration": seconds(settings.IPBlock.MaxDuration),
				},
			},
		},
		"web": map[string]any{
			"cors": settings.CORS, "csp": map[string]bool{"enabled": settings.CSPEnabled},
			"hsts": map[string]any{"enabled": settings.HSTS.Enabled, "max_age_seconds": settings.HSTS.MaxAgeSeconds, "include_subdomains": settings.HSTS.IncludeSubdomains, "preload": settings.HSTS.Preload},
		},
	}
}

func applySecuritySettingsPatch(settings *config.AdminSecuritySettings, patch securitySettingsPatch) {
	if rates := patch.Limit; rates != nil {
		applyRateClassPatch(&settings.RateLimit.Read, rates.Read)
		applyRateClassPatch(&settings.RateLimit.Write, rates.Write)
		applyRateClassPatch(&settings.RateLimit.Health, rates.Health)
		applyRateClassPatch(&settings.RateLimit.Strict, rates.Strict)
		applyRateClassPatch(&settings.RateLimit.FileUpload, rates.FileUpload)
		if rates.AuthFailures != nil {
			setInt(rates.AuthFailures.Requests, &settings.RateLimit.AuthFailures.Requests)
			if rates.AuthFailures.Window != nil {
				settings.RateLimit.AuthFailures.Window = time.Duration(*rates.AuthFailures.Window) * time.Second
			}
			setInt(rates.AuthFailures.PrefixRequests, &settings.RateLimit.AuthFailures.PrefixRequests)
			setInt(rates.AuthFailures.GlobalRequests, &settings.RateLimit.AuthFailures.GlobalRequests)
		}
		setInt(rates.GlobalBurst, &settings.RateLimit.GlobalBurst)
	}
	if patch.Server != nil {
		if patch.Server.AdminPath != nil {
			settings.AdminPath = *patch.Server.AdminPath
		}
		if security := patch.Server.Security; security != nil {
			if lockout := security.AccountLockout; lockout != nil {
				setInt(lockout.SoftAttempts, &settings.AccountLockout.SoftAttempts)
				setDurationSeconds(lockout.SoftDuration, &settings.AccountLockout.SoftDuration)
				setInt(lockout.HardAttempts, &settings.AccountLockout.HardAttempts)
				setDurationSeconds(lockout.HardDuration, &settings.AccountLockout.HardDuration)
				setInt(lockout.PermanentAttempts, &settings.AccountLockout.PermanentAttempts)
				setDurationSeconds(lockout.SoftWindow, &settings.AccountLockout.SoftWindow)
				setDurationSeconds(lockout.HardWindow, &settings.AccountLockout.HardWindow)
				setDurationSeconds(lockout.PermanentWindow, &settings.AccountLockout.PermanentWindow)
			}
			if block := security.IPBlock; block != nil {
				if block.Enabled != nil {
					settings.IPBlock.Enabled = *block.Enabled
				}
				if block.Escalation != nil {
					settings.IPBlock.Escalation = *block.Escalation
				}
				setDurationSeconds(block.FirstDuration, &settings.IPBlock.FirstDuration)
				setDurationSeconds(block.MaxDuration, &settings.IPBlock.MaxDuration)
			}
		}
	}
	if patch.Web != nil {
		if patch.Web.CORS != nil {
			settings.CORS = *patch.Web.CORS
		}
		if patch.Web.CSP != nil && patch.Web.CSP.Enabled != nil {
			settings.CSPEnabled = *patch.Web.CSP.Enabled
		}
		if patch.Web.HSTS != nil {
			if patch.Web.HSTS.Enabled != nil {
				settings.HSTS.Enabled = *patch.Web.HSTS.Enabled
			}
			if patch.Web.HSTS.MaxAgeSeconds != nil {
				settings.HSTS.MaxAgeSeconds = *patch.Web.HSTS.MaxAgeSeconds
			}
			if patch.Web.HSTS.IncludeSubdomains != nil {
				settings.HSTS.IncludeSubdomains = *patch.Web.HSTS.IncludeSubdomains
			}
			if patch.Web.HSTS.Preload != nil {
				settings.HSTS.Preload = *patch.Web.HSTS.Preload
			}
		}
	}
}

func applyRateClassPatch(target *config.RateLimitClassConfig, patch *securityRateClassPatch) {
	if patch == nil {
		return
	}
	setInt(patch.Requests, &target.Requests)
	if patch.Window != nil {
		target.Window = time.Duration(*patch.Window) * time.Second
	}
}

func setInt(value *int, target *int) {
	if value != nil {
		*target = *value
	}
}

func setDurationSeconds(value *int, target *time.Duration) {
	if value != nil {
		*target = time.Duration(*value) * time.Second
	}
}

func (s *Server) applyAdminSecuritySettings(settings config.AdminSecuritySettings) {
	s.securitySettingsMu.Lock()
	if settings.AdminPath == s.config.Server.AdminPath {
		s.pendingAdminPath = ""
	} else {
		s.pendingAdminPath = settings.AdminPath
	}
	s.config.Server.RateLimit = settings.RateLimit
	s.config.Server.AccountLockout = settings.AccountLockout
	s.config.Server.IPBlock = settings.IPBlock
	s.config.Server.CORS = settings.CORS
	s.config.Server.CSP.Enabled = settings.CSPEnabled
	s.config.Server.CSPConfigured = true
	s.config.Server.HSTS = settings.HSTS
	s.securitySettingsMu.Unlock()
	if s.loginLimiter != nil {
		var onBlock func(string, time.Duration, int)
		if settings.IPBlock.Enabled {
			onBlock = s.persistAutomaticIPBlock
		}
		s.loginLimiter.updatePolicy(settings.IPBlock, settings.RateLimit.AuthFailures, onBlock)
	}
	if s.userService != nil {
		lockout := settings.AccountLockout
		s.userService.SetAccountLockoutConfig(userpkg.LockoutConfig{
			SoftAttempts: lockout.SoftAttempts, SoftWindow: lockout.SoftWindow, SoftDuration: lockout.SoftDuration,
			HardAttempts: lockout.HardAttempts, HardWindow: lockout.HardWindow, HardDuration: lockout.HardDuration,
			PermanentAttempts: lockout.PermanentAttempts, PermanentWindow: lockout.PermanentWindow,
		})
	}
}

func (s *Server) auditAdminSecuritySettings(r *http.Request, patch securitySettingsPatch) {
	account := admin.FromContext(r.Context())
	if s.auditService == nil || account == nil {
		return
	}
	fields := make([]string, 0, 2)
	if patch.Limit != nil {
		fields = append(fields, "limit")
	}
	if patch.Server != nil {
		fields = append(fields, "server")
	}
	if patch.Web != nil {
		fields = append(fields, "web")
	}
	if err := s.auditService.Log(r.Context(), &audit.AuditEvent{
		Timestamp: time.Now().UTC(), UserID: int64(account.ID), Username: account.Username,
		ActorType: "admin", ActorID: account.Username, Action: "config.updated", Category: "security",
		Severity: "warning", Resource: "server.security.settings", Details: "updated groups=" + strings.Join(fields, ","),
		IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true,
	}); err != nil {
		log.Printf("write administrator audit event security.settings_updated: %v", err)
	}
}

func (s *Server) handleAdminSecuritySettingsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	page := securitySettingsData{PageData: PageData{Title: "Security Settings", Active: "security", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}}, Settings: s.adminSecuritySettings()}
	if r.Method == http.MethodPost {
		page.Settings, page.Error, page.Errors = s.parseAdminSecuritySettingsForm(w, r, page.Settings)
		if page.Error == "" {
			if err := config.SaveAdminSecuritySettings(page.Settings); err != nil {
				page.Error = i18n.T(requestPageLanguage(r), "admin.security_settings_page.error_validation")
				w.WriteHeader(http.StatusUnprocessableEntity)
			} else {
				s.applyAdminSecuritySettings(page.Settings)
				page.Notice = i18n.T(requestPageLanguage(r), "admin.security_settings_page.saved")
			}
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
	}
	s.populatePageData(&page.PageData, r)
	page.Title = i18n.T(page.Lang, "admin.security_settings_page.title")
	page.Fields = securitySettingsFormValues(page.Settings)
	if r.Method == http.MethodPost {
		for key, values := range r.PostForm {
			if len(values) == 1 {
				page.Fields[key] = values[0]
			}
		}
	}
	s.SetCSRFCookie(w, page.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/security_settings.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Security settings page could not be rendered", err)
	}
}

func (s *Server) parseAdminSecuritySettingsForm(w http.ResponseWriter, r *http.Request, settings config.AdminSecuritySettings) (config.AdminSecuritySettings, string, map[string]string) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
		return settings, i18n.T(requestPageLanguage(r), "admin.security_settings_page.error_expired"), nil
	}
	allowed := map[string]bool{"csrf_token": true}
	for key := range securitySettingsFormValues(settings) {
		allowed[key] = true
	}
	for key, values := range r.PostForm {
		if !allowed[key] || len(values) != 1 {
			return settings, i18n.T(requestPageLanguage(r), "admin.security_settings_page.error_unknown"), nil
		}
	}
	for key := range allowed {
		if key != "csrf_token" && len(r.PostForm[key]) != 1 {
			return settings, i18n.T(requestPageLanguage(r), "admin.security_settings_page.error_missing"), nil
		}
	}
	parseInt := func(key string, minimum, maximum int) (int, error) {
		value, err := strconv.Atoi(r.FormValue(key))
		if err != nil || value < minimum || value > maximum {
			return 0, errors.New("invalid integer")
		}
		return value, nil
	}
	parseBool := func(key string) (bool, error) {
		value, err := config.ParseBool(r.FormValue(key), false)
		if err != nil {
			return false, err
		}
		return value, nil
	}
	setDuration := func(key string, target *time.Duration) error {
		value, err := parseInt(key, 1, 9223372036)
		if err == nil {
			*target = time.Duration(value) * time.Second
		}
		return err
	}
	setInt := func(key string, target *int, minimum, maximum int) error {
		value, err := parseInt(key, minimum, maximum)
		if err == nil {
			*target = value
		}
		return err
	}
	type fieldCheck struct {
		name string
		err  error
	}
	checks := []fieldCheck{
		{"limit.read.requests", setInt("limit.read.requests", &settings.RateLimit.Read.Requests, 1, 1000000)},
		{"limit.write.requests", setInt("limit.write.requests", &settings.RateLimit.Write.Requests, 1, 1000000)},
		{"limit.health.requests", setInt("limit.health.requests", &settings.RateLimit.Health.Requests, 1, 1000000)},
		{"limit.strict.requests", setInt("limit.strict.requests", &settings.RateLimit.Strict.Requests, 1, 1000000)},
		{"limit.auth_failures.requests", setInt("limit.auth_failures.requests", &settings.RateLimit.AuthFailures.Requests, 1, 1000000)},
		{"limit.auth_failures.prefix_requests", setInt("limit.auth_failures.prefix_requests", &settings.RateLimit.AuthFailures.PrefixRequests, 1, 1000000)},
		{"limit.auth_failures.global_requests", setInt("limit.auth_failures.global_requests", &settings.RateLimit.AuthFailures.GlobalRequests, 1, 1000000)},
		{"limit.file_upload.requests", setInt("limit.file_upload.requests", &settings.RateLimit.FileUpload.Requests, 1, 1000000)},
		{"limit.global_burst", setInt("limit.global_burst", &settings.RateLimit.GlobalBurst, 1, 1000000)},
		{"server.security.account_lockout.soft_lock_attempts", setInt("server.security.account_lockout.soft_lock_attempts", &settings.AccountLockout.SoftAttempts, 1, 1000000)},
		{"server.security.account_lockout.soft_lock_duration", setDuration("server.security.account_lockout.soft_lock_duration", &settings.AccountLockout.SoftDuration)},
		{"server.security.account_lockout.hard_lock_attempts", setInt("server.security.account_lockout.hard_lock_attempts", &settings.AccountLockout.HardAttempts, 1, 1000000)},
		{"server.security.account_lockout.hard_lock_duration", setDuration("server.security.account_lockout.hard_lock_duration", &settings.AccountLockout.HardDuration)},
		{"server.security.account_lockout.permanent_lock_attempts", setInt("server.security.account_lockout.permanent_lock_attempts", &settings.AccountLockout.PermanentAttempts, 1, 1000000)},
		{"server.security.account_lockout.soft_lock_window", setDuration("server.security.account_lockout.soft_lock_window", &settings.AccountLockout.SoftWindow)},
		{"server.security.account_lockout.hard_lock_window", setDuration("server.security.account_lockout.hard_lock_window", &settings.AccountLockout.HardWindow)},
		{"server.security.account_lockout.permanent_lock_window", setDuration("server.security.account_lockout.permanent_lock_window", &settings.AccountLockout.PermanentWindow)},
		{"server.security.ip_block.first_duration", setDuration("server.security.ip_block.first_duration", &settings.IPBlock.FirstDuration)},
		{"server.security.ip_block.max_duration", setDuration("server.security.ip_block.max_duration", &settings.IPBlock.MaxDuration)},
		{"web.hsts.max_age_seconds", setInt("web.hsts.max_age_seconds", &settings.HSTS.MaxAgeSeconds, 0, 63072000)},
	}
	for _, item := range []struct {
		key    string
		target *time.Duration
	}{
		{"limit.read.window", &settings.RateLimit.Read.Window},
		{"limit.write.window", &settings.RateLimit.Write.Window},
		{"limit.health.window", &settings.RateLimit.Health.Window},
		{"limit.strict.window", &settings.RateLimit.Strict.Window},
		{"limit.auth_failures.window", &settings.RateLimit.AuthFailures.Window},
		{"limit.file_upload.window", &settings.RateLimit.FileUpload.Window},
	} {
		value, err := parseInt(item.key, 1, 86400)
		checks = append(checks, fieldCheck{name: item.key, err: err})
		if err == nil {
			*item.target = time.Duration(value) * time.Second
		}
	}
	booleans := []struct {
		key    string
		target *bool
	}{
		{"server.security.ip_block.enabled", &settings.IPBlock.Enabled}, {"server.security.ip_block.escalation", &settings.IPBlock.Escalation},
		{"web.csp.enabled", &settings.CSPEnabled}, {"web.hsts.enabled", &settings.HSTS.Enabled},
		{"web.hsts.include_subdomains", &settings.HSTS.IncludeSubdomains}, {"web.hsts.preload", &settings.HSTS.Preload},
	}
	for _, item := range booleans {
		value, err := parseBool(item.key)
		if err == nil {
			*item.target = value
		}
		checks = append(checks, fieldCheck{name: item.key, err: err})
	}
	fieldErrors := make(map[string]string)
	for _, check := range checks {
		if check.err != nil {
			if fieldID := securitySettingsFieldID(check.name); fieldID != "" {
				fieldErrors[fieldID] = i18n.T(requestPageLanguage(r), "admin.security_settings_page.error_number")
			}
		}
	}
	if len(fieldErrors) > 0 {
		return settings, i18n.T(requestPageLanguage(r), "admin.security_settings_page.error_correct_fields"), fieldErrors
	}
	settings.AdminPath = strings.TrimSpace(r.FormValue("server.admin_path"))
	settings.CORS = strings.TrimSpace(r.FormValue("web.cors"))
	return settings, "", nil
}

func securitySettingsFieldID(name string) string {
	ids := map[string]string{
		"limit.read.requests": "rate-read-requests", "limit.read.window": "rate-read-window",
		"limit.write.requests": "rate-write-requests", "limit.write.window": "rate-write-window",
		"limit.health.requests": "rate-health-requests", "limit.health.window": "rate-health-window",
		"limit.strict.requests": "rate-strict-requests", "limit.strict.window": "rate-strict-window",
		"limit.auth_failures.requests": "rate-auth-failures-requests", "limit.auth_failures.window": "rate-auth-failures-window",
		"limit.auth_failures.prefix_requests": "rate-auth-prefix", "limit.auth_failures.global_requests": "rate-auth-global",
		"limit.file_upload.requests": "rate-file-upload-requests", "limit.file_upload.window": "rate-file-upload-window",
		"limit.global_burst": "rate-global-burst",
		"server.security.account_lockout.soft_lock_attempts": "security-soft-attempts", "server.security.account_lockout.soft_lock_duration": "security-soft-duration",
		"server.security.account_lockout.soft_lock_window": "security-soft-window", "server.security.account_lockout.hard_lock_attempts": "security-hard-attempts",
		"server.security.account_lockout.hard_lock_duration": "security-hard-duration", "server.security.account_lockout.hard_lock_window": "security-hard-window",
		"server.security.account_lockout.permanent_lock_attempts": "security-permanent-attempts", "server.security.account_lockout.permanent_lock_window": "security-permanent-window",
		"server.security.ip_block.first_duration": "security-ip-first", "server.security.ip_block.max_duration": "security-ip-max",
		"web.hsts.max_age_seconds": "security-hsts-age",
	}
	return ids[name]
}

func securitySettingsFormValues(settings config.AdminSecuritySettings) map[string]string {
	seconds := func(value time.Duration) string { return strconv.Itoa(int(value / time.Second)) }
	return map[string]string{
		"server.admin_path":   settings.AdminPath,
		"limit.read.requests": strconv.Itoa(settings.RateLimit.Read.Requests), "limit.read.window": seconds(settings.RateLimit.Read.Window),
		"limit.write.requests": strconv.Itoa(settings.RateLimit.Write.Requests), "limit.write.window": seconds(settings.RateLimit.Write.Window),
		"limit.health.requests": strconv.Itoa(settings.RateLimit.Health.Requests), "limit.health.window": seconds(settings.RateLimit.Health.Window),
		"limit.strict.requests": strconv.Itoa(settings.RateLimit.Strict.Requests), "limit.strict.window": seconds(settings.RateLimit.Strict.Window),
		"limit.auth_failures.requests": strconv.Itoa(settings.RateLimit.AuthFailures.Requests), "limit.auth_failures.window": seconds(settings.RateLimit.AuthFailures.Window),
		"limit.auth_failures.prefix_requests": strconv.Itoa(settings.RateLimit.AuthFailures.PrefixRequests),
		"limit.auth_failures.global_requests": strconv.Itoa(settings.RateLimit.AuthFailures.GlobalRequests),
		"limit.file_upload.requests":          strconv.Itoa(settings.RateLimit.FileUpload.Requests), "limit.file_upload.window": seconds(settings.RateLimit.FileUpload.Window),
		"limit.global_burst": strconv.Itoa(settings.RateLimit.GlobalBurst),
		"server.security.account_lockout.soft_lock_attempts": strconv.Itoa(settings.AccountLockout.SoftAttempts), "server.security.account_lockout.soft_lock_duration": seconds(settings.AccountLockout.SoftDuration),
		"server.security.account_lockout.hard_lock_attempts": strconv.Itoa(settings.AccountLockout.HardAttempts), "server.security.account_lockout.hard_lock_duration": seconds(settings.AccountLockout.HardDuration),
		"server.security.account_lockout.permanent_lock_attempts": strconv.Itoa(settings.AccountLockout.PermanentAttempts),
		"server.security.account_lockout.soft_lock_window":        seconds(settings.AccountLockout.SoftWindow), "server.security.account_lockout.hard_lock_window": seconds(settings.AccountLockout.HardWindow),
		"server.security.account_lockout.permanent_lock_window": seconds(settings.AccountLockout.PermanentWindow),
		"server.security.ip_block.enabled":                      strconv.FormatBool(settings.IPBlock.Enabled), "server.security.ip_block.escalation": strconv.FormatBool(settings.IPBlock.Escalation),
		"server.security.ip_block.first_duration": seconds(settings.IPBlock.FirstDuration), "server.security.ip_block.max_duration": seconds(settings.IPBlock.MaxDuration),
		"web.cors": settings.CORS, "web.csp.enabled": strconv.FormatBool(settings.CSPEnabled),
		"web.hsts.enabled": strconv.FormatBool(settings.HSTS.Enabled), "web.hsts.max_age_seconds": strconv.Itoa(settings.HSTS.MaxAgeSeconds),
		"web.hsts.include_subdomains": strconv.FormatBool(settings.HSTS.IncludeSubdomains), "web.hsts.preload": strconv.FormatBool(settings.HSTS.Preload),
	}
}
