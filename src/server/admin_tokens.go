package server

import (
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
)

type adminTokensPageData struct {
	PageData
	Tokens []admin.APIToken
	Issued string
	Error  string
	Notice string
}

const adminTokenDeliveryCookie = "tachyonci_admin_token_delivery"

func adminTokenPagePath(adminPath string) string {
	return "/server/" + adminPath + "/security/tokens"
}

func validAdminTokenValue(token string) bool {
	if !strings.HasPrefix(token, "adm_") || len(token) != 36 {
		return false
	}
	for _, char := range token[4:] {
		switch {
		case char >= '0' && char <= '9', char >= 'A' && char <= 'Z', char >= 'a' && char <= 'z':
		default:
			return false
		}
	}
	return true
}

func (s *Server) registerAdminTokenRoutes() {
	webPath := "/server/" + s.config.Server.AdminPath + "/security/tokens"
	apiPath := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/security/tokens"
	pageHandler := s.requireServerAdmin(http.HandlerFunc(s.handleAdminTokensPage))
	actionHandler := s.requireServerAdmin(http.HandlerFunc(s.handleAdminTokenWebAction))
	apiHandler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminTokensAPI))
	s.addRegisteredRoute(Route{
		Method: http.MethodGet, Kind: string(RouteClassPage), Path: webPath,
		OperationID: routeOperationID(http.MethodGet, webPath), Summary: "Administrator API tokens",
		Auth: "operator", Handler: http.HandlerFunc(pageHandler.ServeHTTP),
	})
	for _, action := range []struct {
		path, summary string
	}{
		{path: webPath + "/{token_id}/revoke", summary: "Revoke an administrator API token from the web page"},
		{path: webPath + "/{token_id}/rotate", summary: "Rotate an administrator API token from the web page"},
	} {
		s.addRegisteredRoute(Route{
			Method: http.MethodPost, Kind: string(RouteClassPage), Path: action.path,
			OperationID: routeOperationID(http.MethodPost, action.path), Summary: action.summary,
			Auth: "operator", Handler: http.HandlerFunc(actionHandler.ServeHTTP),
		})
	}
	for _, apiRoute := range []struct {
		method, path, summary string
	}{
		{method: http.MethodGet, path: apiPath, summary: "List server administrator API tokens"},
		{method: http.MethodDelete, path: apiPath + "/{token_id}", summary: "Revoke a server administrator API token"},
		{method: http.MethodPost, path: apiPath + "/{token_id}/rotate", summary: "Rotate a server administrator API token"},
	} {
		s.addRegisteredRoute(Route{
			Method: apiRoute.method, Kind: string(RouteClassAPI), Path: apiRoute.path,
			OperationID: routeOperationID(apiRoute.method, apiRoute.path), Summary: apiRoute.summary,
			Auth: "owner", Listed: true, Handler: http.HandlerFunc(apiHandler.ServeHTTP),
		})
	}
}

func (s *Server) handleAdminTokensPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		s.handleError(w, r, http.StatusUnauthorized, "You must sign in to manage API tokens.", nil)
		return
	}
	page := adminTokensPageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "admin_tokens.title"), Active: "tokens", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}}}
	s.populatePageData(&page.PageData, r)
	page.NoIndex = true
	w.Header().Set("Cache-Control", "no-store")
	if result := r.URL.Query().Get("result"); result != "" {
		switch result {
		case "revoked":
			page.Notice = "admin_tokens.revoked"
		case "rotated":
			page.Notice = "admin_tokens.rotated"
		case "not_found":
			page.Error = "admin_tokens.not_found"
		default:
			page.Error = "admin_tokens.action_error"
		}
	}
	if cookie, cookieErr := r.Cookie(adminTokenDeliveryCookie); cookieErr == nil {
		http.SetCookie(w, &http.Cookie{Name: adminTokenDeliveryCookie, Value: "", Path: adminTokenPagePath(s.config.Server.AdminPath), MaxAge: -1, HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode})
		if token, available := s.adminService.ConsumeTokenDelivery(account.ID, cookie.Value); available && validAdminTokenValue(token) {
			page.Issued = token
		}
	}
	tokens, err := s.adminService.ListAPITokens(r.Context(), account.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Administrator tokens could not be loaded.", err)
		return
	}
	page.Tokens = tokens
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/tokens.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render token page", err)
	}
}

func (s *Server) handleAdminTokenWebAction(w http.ResponseWriter, r *http.Request) {
	account := admin.FromContext(r.Context())
	if account == nil {
		s.handleError(w, r, http.StatusUnauthorized, "You must sign in to manage API tokens.", nil)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4*1024)
	if err := r.ParseForm(); err != nil || s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.form_invalid")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		http.Redirect(w, r, adminTokenPagePath(s.config.Server.AdminPath)+"?result=not_found", http.StatusSeeOther)
		return
	}
	pagePath := adminTokenPagePath(s.config.Server.AdminPath)
	switch strings.Trim(strings.TrimPrefix(r.URL.Path, pagePath+"/"), "/") {
	case strconv.FormatInt(id, 10) + "/revoke":
		if err := s.adminService.RevokeAPIToken(r.Context(), account.ID, id); err != nil {
			if errors.Is(err, admin.ErrInvalidToken) {
				http.Redirect(w, r, pagePath+"?result=not_found", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, pagePath+"?result=error", http.StatusSeeOther)
			return
		}
		s.logAdminTokenAudit(r, account, "api_token_revoked", strconv.FormatInt(id, 10))
		http.Redirect(w, r, pagePath+"?result=revoked", http.StatusSeeOther)
	case strconv.FormatInt(id, 10) + "/rotate":
		rotated, err := s.adminService.RotateAPIToken(r.Context(), account.ID, id)
		if errors.Is(err, admin.ErrInvalidToken) {
			http.Redirect(w, r, pagePath+"?result=not_found", http.StatusSeeOther)
			return
		}
		if err != nil {
			http.Redirect(w, r, pagePath+"?result=error", http.StatusSeeOther)
			return
		}
		handle, err := s.adminService.CreateTokenDelivery(account.ID, rotated.Token)
		if err != nil {
			http.Redirect(w, r, pagePath+"?result=error", http.StatusSeeOther)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: adminTokenDeliveryCookie, Value: handle, Path: pagePath, MaxAge: 60, HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode})
		s.logAdminTokenAudit(r, account, "api_token_rotated", strconv.FormatInt(id, 10))
		http.Redirect(w, r, pagePath+"?result=rotated", http.StatusSeeOther)
	default:
		http.Redirect(w, r, pagePath+"?result=not_found", http.StatusSeeOther)
	}
}

func (s *Server) handleAdminTokensAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/security/tokens"
	idPath := strings.TrimPrefix(r.URL.Path, base)
	if idPath == "/" {
		idPath = ""
	}
	if idPath == "" {
		switch r.Method {
		case http.MethodGet:
			tokens, err := s.adminService.ListAPITokens(r.Context(), account.ID)
			if err != nil {
				apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "tokens could not be loaded")
				return
			}
			apiresponse.Success(w, tokens)
		default:
			w.Header().Set("Allow", http.MethodGet)
			apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
		}
		return
	}
	parts := strings.Split(strings.TrimPrefix(idPath, "/"), "/")
	if len(parts) < 1 || len(parts) > 2 || (len(parts) == 2 && parts[1] != "rotate") {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.token_not_found")
		return
	}
	id, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || id < 1 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.token_not_found")
		return
	}
	if len(parts) == 2 && r.Method == http.MethodPost {
		token, err := s.adminService.RotateAPIToken(r.Context(), account.ID, id)
		if errors.Is(err, admin.ErrInvalidToken) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.token_not_found")
		} else if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.token_rotation_failed")
		} else {
			s.logAdminTokenAudit(r, account, "api_token_rotated", strconv.FormatInt(id, 10))
			apiresponse.Success(w, token)
		}
		return
	}
	if len(parts) == 2 || r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodDelete)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
		return
	}
	err = s.adminService.RevokeAPIToken(r.Context(), account.ID, id)
	if errors.Is(err, admin.ErrInvalidToken) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.token_not_found")
		return
	}
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "token could not be revoked")
		return
	}
	s.logAdminTokenAudit(r, account, "api_token_revoked", strconv.FormatInt(id, 10))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminProfileTokenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/"
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/"), "/")
	if len(parts) != 3 || parts[0] != account.Username || parts[1] != "profile" || parts[2] != "token" {
		apiresponse.ErrorForStatus(w, http.StatusNotFound, "profile not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		token, err := s.adminService.GetProfileAPIToken(r.Context(), account.ID)
		if errors.Is(err, admin.ErrInvalidToken) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.token_not_found")
			return
		}
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "token could not be loaded")
			return
		}
		apiresponse.Success(w, map[string]any{"id": token.ID, "name": token.Name, "masked_token": token.Prefix + "••••••••", "scope": token.Scope, "expires_at": token.ExpiresAt, "last_used_at": token.LastUsedAt, "created_at": token.CreatedAt})
	case http.MethodPost:
		var request struct {
			CurrentPassword string          `json:"current_password"`
			TOTPCode        string          `json:"totp_code"`
			ChallengeID     string          `json:"challenge_id"`
			Credential      json.RawMessage `json:"credential"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
			return
		}
		if _, err := s.adminService.VerifyCurrentPassword(r.Context(), account.ID, request.CurrentPassword); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
			return
		}
		security, err := s.adminService.GetSecurityStatus(r.Context(), account.ID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.account_security_unavailable")
			return
		}
		if !s.verifyAdminTokenSecondFactor(r, account.ID, security, request.TOTPCode, request.ChallengeID, request.Credential) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
			return
		}
		_, lookupErr := s.adminService.GetProfileAPIToken(r.Context(), account.ID)
		token, err := s.adminService.RegenerateProfileAPIToken(r.Context(), account.ID)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "token could not be regenerated")
			return
		}
		s.logAdminTokenAudit(r, account, "api_token_regenerated", token.Name)
		status := http.StatusOK
		if errors.Is(lookupErr, admin.ErrInvalidToken) {
			status = http.StatusCreated
		}
		apiresponse.Write(w, status, token)
	default:
		w.Header().Set("Allow", "GET, POST")
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
	}
}

func (s *Server) logAdminTokenAudit(r *http.Request, account *admin.Account, action, resource string) {
	if account == nil {
		return
	}
	if s.auditService != nil {
		event := &audit.AuditEvent{
			Timestamp: time.Now().UTC(), UserID: int64(account.ID), Username: account.Username,
			ActorType: "admin", ActorID: strconv.Itoa(account.ID), Action: action, Category: "security",
			Severity: "info", Resource: "api_token", Details: "token_id_or_name=" + resource,
			IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true,
		}
		if err := s.auditService.Log(r.Context(), event); err != nil {
			log.Printf("write administrator token audit event %s: %v", action, err)
		}
	}
	if action == "api_token_regenerated" {
		if err := s.NotifyAdministrators(r.Context(), "token_regenerated", i18n.T(requestPageLanguage(r), "admin_notification_preferences.event_token_regenerated"), "An administrator API token was regenerated.", "/server/"+s.config.Server.AdminPath+"/security", "token_regenerated", nil); err != nil {
			log.Printf("administrator token regeneration notification failed: %v", err)
		}
	}
}
