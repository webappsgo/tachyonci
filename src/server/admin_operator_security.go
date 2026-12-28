package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

type operatorSecurityPageData struct {
	PageData
	ActionPath  string
	Configured  bool
	AuthMethod  string
	TOTPEnabled bool
	HasPasskey  bool
	Issued      string
	Error       string
	Notice      string
}

func (s *Server) handleAdminOperatorSecurityPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		var err error
		account, err = s.adminMiddleware.SessionFromRequest(r)
		if err != nil {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
	}
	titleKey := "operator_security_page.title"
	if strings.HasSuffix(strings.TrimRight(r.URL.Path, "/"), "/security/settings") {
		titleKey = "operator_security_page.settings_title"
	}
	page := operatorSecurityPageData{
		PageData:   PageData{Active: "security", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}},
		ActionPath: "/server/" + s.config.Server.AdminPath + "/security/token/regenerate",
		Configured: s.operatorTokenConfigured(),
	}
	page.AuthMethod = ""
	if cookie, err := r.Cookie(admin.AdminCookieName); err == nil {
		if method, err := s.adminSessions.AuthenticationMethod(r.Context(), cookie.Value); err == nil {
			page.AuthMethod = method
		}
	}
	security, securityErr := s.adminService.GetSecurityStatus(r.Context(), account.ID)
	if securityErr == nil {
		page.TOTPEnabled = security.TOTPEnabled
		page.HasPasskey = enabledAdminPasskey(security.Passkeys)
	}
	s.populatePageData(&page.PageData, r)
	page.Title = i18n.T(page.Lang, titleKey)
	s.SetCSRFCookie(w, page.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
			page.Error = "operator_security_page.form_expired"
			w.WriteHeader(http.StatusBadRequest)
		} else if r.FormValue("action") != "regenerate" {
			page.Error = "operator_security_page.invalid_action"
			w.WriteHeader(http.StatusBadRequest)
		} else if securityErr != nil {
			page.Error = "operator_security_page.regenerate_failed"
			w.WriteHeader(http.StatusInternalServerError)
		} else if !s.verifyOperatorSecurityReauthentication(r, account.ID, page.AuthMethod, security) {
			page.Error = "operator_security_page.password_incorrect"
			w.WriteHeader(http.StatusUnauthorized)
		} else {
			if err := s.adminSessions.RevokeServerTokenSessions(r.Context()); err != nil {
				page.Error = "operator_security_page.regenerate_failed"
				w.WriteHeader(http.StatusInternalServerError)
			} else {
				issued, hash, err := config.RotateOperatorToken()
				if err != nil {
					page.Error = "operator_security_page.regenerate_failed"
					w.WriteHeader(http.StatusInternalServerError)
				} else {
					s.setOperatorTokenHash(hash)
					page.Issued = issued
					page.Notice = "operator_security_page.regenerated_notice"
					s.logOperatorTokenRegeneration(r, account)
					if notifyErr := s.NotifyAdministrators(r.Context(), "token_regenerated", i18n.T(requestPageLanguage(r), "admin_notification_preferences.event_token_regenerated"), "The server operator token was regenerated.", "/server/"+s.config.Server.AdminPath+"/security", "token_regenerated", nil); notifyErr != nil {
						log.Printf("operator token regeneration notification failed: %v", notifyErr)
					}
				}
			}
		}
	}
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/operator_security.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Server security page could not be rendered", err)
	}
}

func (s *Server) verifyOperatorSecurityReauthentication(r *http.Request, adminID int, authMethod string, security admin.SecurityStatus) bool {
	currentPassword := strings.TrimSpace(r.FormValue("current_password"))
	serverToken := strings.TrimSpace(r.FormValue("server_token"))
	totpCode := strings.TrimSpace(r.FormValue("totp_code"))
	challengeID := strings.TrimSpace(r.FormValue("challenge_id"))
	credential := json.RawMessage(r.FormValue("credential"))
	hasPasskey := enabledAdminPasskey(security.Passkeys)
	valid := false
	switch authMethod {
	case "password":
		if currentPassword == "" || serverToken != "" {
			return false
		}
		_, err := s.adminService.VerifyCurrentPassword(r.Context(), adminID, currentPassword)
		valid = err == nil
	case "server_token":
		if serverToken == "" || currentPassword != "" {
			return false
		}
		providedHash := sha256.Sum256([]byte(serverToken))
		s.operatorTokenHashMu.RLock()
		currentHash := s.operatorTokenHash
		s.operatorTokenHashMu.RUnlock()
		valid = currentHash != ([32]byte{}) && subtle.ConstantTimeCompare(providedHash[:], currentHash[:]) == 1
	case "passkey":
		if currentPassword != "" || serverToken != "" || !hasPasskey || !s.verifyAdminReauthPasskey(r, adminID, challengeID, credential) {
			return false
		}
		if !security.TOTPEnabled {
			return strings.TrimSpace(r.FormValue("totp_code")) == ""
		}
		return strings.TrimSpace(r.FormValue("totp_code")) != "" && s.adminService.VerifyTOTP(r.Context(), adminID, totpCode)
	default:
		return false
	}
	if !valid {
		return false
	}
	hasPasskeyAssertion := challengeID != "" || len(credential) != 0
	factorCount := 0
	if totpCode != "" {
		factorCount++
	}
	if hasPasskeyAssertion {
		factorCount++
	}
	hasSecondFactor := security.TOTPEnabled || hasPasskey
	if hasSecondFactor && factorCount != 1 || !hasSecondFactor && factorCount != 0 {
		return false
	}
	return s.verifyAdminTokenSecondFactor(r, adminID, security, totpCode, challengeID, credential)
}

func (s *Server) logOperatorTokenRegeneration(r *http.Request, account *admin.Account) {
	if s.auditService == nil {
		return
	}
	if err := s.auditService.Log(r.Context(), &audit.AuditEvent{
		Timestamp: time.Now().UTC(), UserID: int64(account.ID), Username: account.Username,
		ActorType: "admin", ActorID: account.Username, Action: "security.operator_token_regenerated",
		Category: "security", Severity: "warning", Resource: "server.token",
		Details: "operator token regenerated", IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true,
	}); err != nil {
		log.Printf("write administrator audit event security.operator_token_regenerated: %v", err)
	}
}
