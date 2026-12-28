package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

type adminSecurityPolicyPageData struct {
	PageData
	Policy string
	Error  string
	Notice string
}

func (s *Server) registerAdminSecurityPolicyAPIRoutes(api string) {
	path := api + "/server/" + s.config.Server.AdminPath + "/security/policy"
	handler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminSecurityPolicyAPI))
	for _, method := range []struct {
		method  string
		summary string
	}{
		{method: http.MethodGet, summary: "Read the disclosure policy"},
		{method: http.MethodPut, summary: "Replace the disclosure policy"},
		{method: http.MethodDelete, summary: "Reset the disclosure policy"},
	} {
		s.addRegisteredRoute(Route{
			Method: method.method, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(method.method, path), Summary: method.summary,
			Auth: "operator", Handler: http.HandlerFunc(handler.ServeHTTP),
		})
	}
}

func (s *Server) handleAdminSecurityPolicyPage(w http.ResponseWriter, r *http.Request) {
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
	page := adminSecurityPolicyPageData{PageData: PageData{Title: "Disclosure Policy", Active: "security", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}}}
	s.populatePageData(&page.PageData, r)
	page.Title = i18n.T(page.Lang, "admin.security_policy.title")
	page.Policy = s.securityPolicyMarkdown(r)
	s.SetCSRFCookie(w, page.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = "Disclosure policy saved."
	} else if r.URL.Query().Get("reset") == "1" {
		page.Notice = "Disclosure policy reset to the built-in default."
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 66*1024)
		if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
			page.Error = "The form expired or could not be read. Reload the page and try again."
			w.WriteHeader(http.StatusBadRequest)
		} else if r.FormValue("action") == "reset" || r.URL.Path == "/server/"+s.config.Server.AdminPath+"/security/policy/reset" {
			if err := s.persistSecurityPolicy(r, ""); err != nil {
				page.Error = "The disclosure policy could not be reset."
				w.WriteHeader(http.StatusInternalServerError)
			} else {
				s.config.Server.SecurityPolicy = ""
				s.config.Server.SecurityPolicyConfigured = true
				s.auditSecurityPolicyChange(r, int64(account.ID), account.Username, 0)
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/security/policy?reset=1", http.StatusSeeOther)
				return
			}
		} else {
			page.Policy = r.FormValue("policy")
			if err := s.persistSecurityPolicy(r, page.Policy); err != nil {
				page.Error = "Policy must be valid UTF-8 and no more than 65,536 bytes."
				w.WriteHeader(http.StatusUnprocessableEntity)
			} else {
				s.config.Server.SecurityPolicy = page.Policy
				s.config.Server.SecurityPolicyConfigured = true
				s.auditSecurityPolicyChange(r, int64(account.ID), account.Username, len(page.Policy))
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/security/policy?saved=1", http.StatusSeeOther)
				return
			}
		}
	}
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/security_policy.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render disclosure policy editor", err)
	}
}

func (s *Server) handleAdminSecurityPolicyAPI(w http.ResponseWriter, r *http.Request) {
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		apiresponse.Success(w, map[string]any{"policy": s.securityPolicyMarkdown(r), "is_default": strings.TrimSpace(s.config.Server.SecurityPolicy) == ""})
	case http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, 66*1024)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var body struct {
			Policy string `json:"policy"`
		}
		if decoder.Decode(&body) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid disclosure policy request")
			return
		}
		if !utf8.ValidString(body.Policy) || len(body.Policy) > 65536 {
			apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "policy must be valid UTF-8 and no more than 65536 bytes")
			return
		}
		if err := s.persistSecurityPolicy(r, body.Policy); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "disclosure policy could not be saved")
			return
		}
		s.config.Server.SecurityPolicy = body.Policy
		s.config.Server.SecurityPolicyConfigured = true
		s.auditSecurityPolicyChange(r, int64(account.ID), account.Username, len(body.Policy))
		apiresponse.Success(w, map[string]any{"policy": s.securityPolicyMarkdown(r), "is_default": strings.TrimSpace(body.Policy) == ""})
	case http.MethodDelete:
		if err := s.persistSecurityPolicy(r, ""); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "disclosure policy could not be reset")
			return
		}
		s.config.Server.SecurityPolicy = ""
		s.config.Server.SecurityPolicyConfigured = true
		s.auditSecurityPolicyChange(r, int64(account.ID), account.Username, 0)
		apiresponse.Success(w, map[string]any{"policy": s.securityPolicyMarkdown(r), "is_default": true})
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) persistSecurityPolicy(r *http.Request, policy string) error {
	if s.db == nil || s.db.Dialect() == "sqlite" {
		return config.SetSecurityPolicy(policy)
	}
	oldValue, existed, err := s.db.GetClusterState(r.Context(), "web.security.policy")
	if err != nil {
		return err
	}
	if strings.TrimSpace(policy) == "" {
		err = s.db.DeleteClusterState(r.Context(), "web.security.policy")
	} else {
		err = s.db.SetClusterState(r.Context(), "web.security.policy", policy)
	}
	if err != nil {
		return err
	}
	if err := config.SetSecurityPolicy(policy); err != nil {
		if existed {
			_ = s.db.SetClusterState(r.Context(), "web.security.policy", oldValue)
		} else {
			_ = s.db.DeleteClusterState(r.Context(), "web.security.policy")
		}
		return err
	}
	return nil
}

func (s *Server) auditSecurityPolicyChange(r *http.Request, userID int64, username string, byteLength int) {
	if s.auditService == nil {
		return
	}
	_ = s.auditService.Log(r.Context(), &audit.AuditEvent{
		Timestamp: time.Now().UTC(), UserID: userID, Username: username,
		ActorType: "admin", ActorID: username, Action: "config.updated",
		Category: "admin", Severity: "warning", Resource: "web.security.policy",
		Details:   "key=web.security.policy byte_length=" + strconv.Itoa(byteLength),
		IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true,
	})
}
