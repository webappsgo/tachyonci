package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/identity"
	users "github.com/webappsgo/tachyonci/src/user"
)

type authenticationProviderSummary struct {
	Type        identity.ProviderType `json:"type"`
	Name        string                `json:"name"`
	DisplayName string                `json:"display_name"`
	Enabled     bool                  `json:"enabled"`
}

type authenticationPasswordView struct {
	MinLength        int  `json:"min_length"`
	RequireUppercase bool `json:"require_uppercase"`
	RequireLowercase bool `json:"require_lowercase"`
	RequireNumber    bool `json:"require_number"`
	RequireSpecial   bool `json:"require_special"`
	MaxAgeDays       int  `json:"max_age_days"`
	HistoryCount     int  `json:"history_count"`
}

type authenticationMFAView struct {
	Enabled        bool     `json:"enabled"`
	Methods        []string `json:"methods"`
	TOTPAllowed    bool     `json:"-"`
	PasskeyAllowed bool     `json:"-"`
}

type authenticationSettingsView struct {
	Session struct {
		Admin struct {
			IdleTimeout string `json:"idle_timeout"`
		} `json:"admin"`
		User struct {
			IdleTimeout string `json:"idle_timeout"`
		} `json:"user"`
		ExtendOnActivity bool `json:"extend_on_activity"`
	} `json:"session"`
	Security struct {
		Password authenticationPasswordView `json:"password"`
		MFA      authenticationMFAView      `json:"mfa"`
	} `json:"security"`
	Providers map[string][]authenticationProviderSummary `json:"providers"`
}

type authenticationSettingsPatch struct {
	Session  *authenticationSessionPatch  `json:"session"`
	Security *authenticationSecurityPatch `json:"security"`
}

type authenticationSessionPatch struct {
	Admin            *authenticationSessionRolePatch `json:"admin"`
	User             *authenticationSessionRolePatch `json:"user"`
	ExtendOnActivity *bool                           `json:"extend_on_activity"`
}

type authenticationSessionRolePatch struct {
	IdleTimeout *string `json:"idle_timeout"`
}

type authenticationSecurityPatch struct {
	Password *authenticationPasswordPatch `json:"password"`
	MFA      *authenticationMFAPatch      `json:"mfa"`
}

type authenticationPasswordPatch struct {
	MinLength        *int  `json:"min_length"`
	RequireUppercase *bool `json:"require_uppercase"`
	RequireLowercase *bool `json:"require_lowercase"`
	RequireNumber    *bool `json:"require_number"`
	RequireSpecial   *bool `json:"require_special"`
	MaxAgeDays       *int  `json:"max_age_days"`
	HistoryCount     *int  `json:"history_count"`
}

type authenticationMFAPatch struct {
	Enabled *bool    `json:"enabled"`
	Methods []string `json:"methods"`
}

func (s *Server) authenticationSettingsView() authenticationSettingsView {
	var view authenticationSettingsView
	view.Session.Admin.IdleTimeout = s.config.Server.Session.Admin.IdleTimeout.String()
	view.Session.User.IdleTimeout = s.config.Server.Session.User.IdleTimeout.String()
	view.Session.ExtendOnActivity = s.config.Server.Session.ExtendOnActivity
	policy := s.config.Server.PasswordPolicy
	view.Security.Password = authenticationPasswordView{
		MinLength: policy.MinLength, RequireUppercase: policy.RequireUppercase, RequireLowercase: policy.RequireLowercase,
		RequireNumber: policy.RequireNumber, RequireSpecial: policy.RequireSpecial, MaxAgeDays: policy.MaxAgeDays,
		HistoryCount: policy.HistoryCount,
	}
	view.Security.MFA = authenticationMFAView{Enabled: s.config.Server.MFA.Enabled, Methods: append([]string(nil), s.config.Server.MFA.Methods...)}
	for _, method := range view.Security.MFA.Methods {
		view.Security.MFA.TOTPAllowed = view.Security.MFA.TOTPAllowed || method == "totp"
		view.Security.MFA.PasskeyAllowed = view.Security.MFA.PasskeyAllowed || method == "passkey"
	}
	view.Providers = map[string][]authenticationProviderSummary{
		"oidc": {}, "ldap": {}, "saml": {},
	}
	for _, kind := range []identity.ProviderType{identity.ProviderOIDC, identity.ProviderLDAP, identity.ProviderSAML} {
		for _, provider := range s.identityProviders.ListPublic(kind) {
			view.Providers[string(kind)] = append(view.Providers[string(kind)], authenticationProviderSummary{
				Type: provider.Type, Name: provider.Name, DisplayName: provider.DisplayName, Enabled: provider.Enabled,
			})
		}
	}
	return view
}

func (s *Server) handleAdminAuthenticationSettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if admin.FromContext(r.Context()) == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		apiresponse.Success(w, map[string]any{"settings": s.authenticationSettingsView()})
	case http.MethodPatch:
		patch, err := decodeAuthenticationSettingsPatch(w, r)
		if err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "VALIDATION_FAILED", "invalid authentication settings")
			return
		}
		account := admin.FromContext(r.Context())
		if patch.Security != nil && patch.Security.MFA != nil && patch.Security.MFA.Enabled != nil && *patch.Security.MFA.Enabled {
			if err := s.requireOwnAllowedMFAFactor(r, account, patch); err != nil {
				if errors.Is(err, errOwnMFARequired) {
					apiresponse.ErrorWithStatus(w, http.StatusConflict, "OWN_2FA_REQUIRED", "enroll an allowed second factor before requiring MFA")
				} else {
					apiresponse.ErrorWithStatus(w, http.StatusServiceUnavailable, "MFA_STATUS_FAILED", "administrator factor status is unavailable")
				}
				return
			}
		}
		_, err = s.applyAuthenticationSettings(r, patch, account)
		if err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "authentication settings contain an invalid value")
			return
		}
		apiresponse.Success(w, map[string]any{"settings": s.authenticationSettingsView(), "saved": true})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
	}
}

var errOwnMFARequired = errors.New("administrator has no allowed factor")
var errMFARequired = errors.New("administrator must retain an allowed factor")

func (s *Server) adminMFAAllows(method string) bool {
	for _, allowed := range s.config.Server.MFA.Methods {
		if allowed == method {
			return true
		}
	}
	return false
}

func (s *Server) adminHasAllowedMFAFactor(status admin.SecurityStatus) bool {
	if status.TOTPEnabled && s.adminMFAAllows("totp") {
		return true
	}
	if s.adminMFAAllows("passkey") {
		for _, passkey := range status.Passkeys {
			if passkey.Enabled {
				return true
			}
		}
	}
	return false
}

func (s *Server) adminMFAFactorRemovalAllowed(r *http.Request, account *admin.Account, method, credentialID string) (bool, error) {
	if !s.config.Server.MFA.Enabled || !s.adminMFAAllows(method) {
		return true, nil
	}
	status, err := s.adminService.GetSecurityStatus(r.Context(), account.ID)
	if err != nil {
		return false, err
	}
	if method == "totp" {
		status.TOTPEnabled = false
	} else if method == "passkey" {
		found := false
		for i := range status.Passkeys {
			if status.Passkeys[i].ID == credentialID {
				status.Passkeys[i].Enabled = false
				found = true
				break
			}
		}
		if !found {
			return true, nil
		}
	}
	return s.adminHasAllowedMFAFactor(status), nil
}

func (s *Server) requireOwnAllowedMFAFactor(r *http.Request, account *admin.Account, patch authenticationSettingsPatch) error {
	if account == nil || account.ID < 1 || s.adminService == nil {
		return errOwnMFARequired
	}
	methods := append([]string(nil), s.config.Server.MFA.Methods...)
	if patch.Security != nil && patch.Security.MFA != nil && patch.Security.MFA.Methods != nil {
		methods = append([]string(nil), patch.Security.MFA.Methods...)
	}
	status, err := s.adminService.GetSecurityStatus(r.Context(), account.ID)
	if err != nil {
		return err
	}
	for _, method := range methods {
		switch method {
		case "totp":
			if status.TOTPEnabled {
				return nil
			}
		case "passkey":
			for _, passkey := range status.Passkeys {
				if passkey.Enabled {
					return nil
				}
			}
		}
	}
	return errOwnMFARequired
}

func decodeAuthenticationSettingsPatch(w http.ResponseWriter, r *http.Request) (authenticationSettingsPatch, error) {
	var patch authenticationSettingsPatch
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
		return patch, errors.New("null authentication setting")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&patch); err != nil {
		return patch, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return patch, errors.New("multiple JSON values")
	}
	if patch.Session == nil && patch.Security == nil {
		return patch, errors.New("empty authentication settings patch")
	}
	return patch, nil
}

func (s *Server) applyAuthenticationSettings(r *http.Request, patch authenticationSettingsPatch, account *admin.Account) (config.AuthenticationSettings, error) {
	settings := config.AuthenticationSettings{
		Session: s.config.Server.Session, PasswordPolicy: s.config.Server.PasswordPolicy,
		MFA: config.MFAConfig{Enabled: s.config.Server.MFA.Enabled, Methods: append([]string(nil), s.config.Server.MFA.Methods...)},
	}
	changed := make([]string, 0, 12)
	if patch.Session != nil {
		if role := patch.Session.Admin; role != nil && role.IdleTimeout != nil {
			duration, err := parseAuthenticationIdleTimeout(*role.IdleTimeout, "session.admin.idle_timeout")
			if err != nil {
				return config.AuthenticationSettings{}, err
			}
			settings.Session.Admin.IdleTimeout = duration
			changed = append(changed, "session.admin.idle_timeout")
		}
		if role := patch.Session.User; role != nil && role.IdleTimeout != nil {
			duration, err := parseAuthenticationIdleTimeout(*role.IdleTimeout, "session.user.idle_timeout")
			if err != nil {
				return config.AuthenticationSettings{}, err
			}
			settings.Session.User.IdleTimeout = duration
			changed = append(changed, "session.user.idle_timeout")
		}
		if patch.Session.ExtendOnActivity != nil {
			settings.Session.ExtendOnActivity = *patch.Session.ExtendOnActivity
			changed = append(changed, "session.extend_on_activity")
		}
	}
	if patch.Security != nil {
		if policy := patch.Security.Password; policy != nil {
			applyAuthenticationPasswordPatch(&settings.PasswordPolicy, *policy, &changed)
		}
		if mfa := patch.Security.MFA; mfa != nil {
			if mfa.Enabled != nil {
				settings.MFA.Enabled = *mfa.Enabled
				changed = append(changed, "security.mfa.enabled")
			}
			if mfa.Methods != nil {
				settings.MFA.Methods = append([]string(nil), mfa.Methods...)
				changed = append(changed, "security.mfa.methods")
			}
		}
	}
	if len(changed) == 0 {
		return config.AuthenticationSettings{}, errors.New("empty authentication settings patch")
	}
	updated, err := config.SetAuthenticationSettings(settings)
	if err != nil {
		return config.AuthenticationSettings{}, err
	}
	s.config.Server.Session = updated.Session
	s.config.Server.PasswordPolicy = updated.PasswordPolicy
	s.config.Server.MFA = updated.MFA
	if s.userService != nil {
		s.userService.SetPasswordPolicy(users.PasswordPolicy{
			MinLength: updated.PasswordPolicy.MinLength, RequireUppercase: updated.PasswordPolicy.RequireUppercase,
			RequireLowercase: updated.PasswordPolicy.RequireLowercase, RequireNumber: updated.PasswordPolicy.RequireNumber,
			RequireSpecial: updated.PasswordPolicy.RequireSpecial, MaxAgeDays: updated.PasswordPolicy.MaxAgeDays,
			HistoryCount: updated.PasswordPolicy.HistoryCount,
		})
	}
	if s.authManager != nil {
		s.authManager.SetSessionLifetime(updated.Session.User.MaxAge, updated.Session.User.IdleTimeout, updated.Session.ExtendOnActivity)
	}
	if s.adminSessions != nil {
		s.adminSessions.SetSessionLifetime(updated.Session.Admin.MaxAge, updated.Session.Admin.IdleTimeout, updated.Session.ExtendOnActivity)
	}
	if s.auditService != nil && account != nil {
		_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "admin.authentication_settings_saved", "authentication", 0, strings.Join(changed, ","), true, nil)
	}
	return updated, nil
}

func applyAuthenticationPasswordPatch(policy *config.PasswordPolicyConfig, patch authenticationPasswordPatch, changed *[]string) {
	if patch.MinLength != nil {
		policy.MinLength = *patch.MinLength
		*changed = append(*changed, "security.password.min_length")
	}
	if patch.RequireUppercase != nil {
		policy.RequireUppercase = *patch.RequireUppercase
		*changed = append(*changed, "security.password.require_uppercase")
	}
	if patch.RequireLowercase != nil {
		policy.RequireLowercase = *patch.RequireLowercase
		*changed = append(*changed, "security.password.require_lowercase")
	}
	if patch.RequireNumber != nil {
		policy.RequireNumber = *patch.RequireNumber
		*changed = append(*changed, "security.password.require_number")
	}
	if patch.RequireSpecial != nil {
		policy.RequireSpecial = *patch.RequireSpecial
		*changed = append(*changed, "security.password.require_special")
	}
	if patch.MaxAgeDays != nil {
		policy.MaxAgeDays = *patch.MaxAgeDays
		*changed = append(*changed, "security.password.max_age_days")
	}
	if patch.HistoryCount != nil {
		policy.HistoryCount = *patch.HistoryCount
		*changed = append(*changed, "security.password.history_count")
	}
}

func parseAuthenticationIdleTimeout(raw, key string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasSuffix(raw, "d") {
		days, err := strconv.ParseInt(strings.TrimSuffix(raw, "d"), 10, 64)
		if err != nil || days < 1 || days > int64((1<<63-1)/int64(24*time.Hour)) {
			return 0, fmt.Errorf("%s: must be a positive duration", key)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	duration, err := time.ParseDuration(raw)
	if err != nil || duration <= 0 {
		return 0, fmt.Errorf("%s: must be a positive duration", key)
	}
	return duration, nil
}
