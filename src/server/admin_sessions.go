package server

import (
	"crypto/subtle"
	"database/sql"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/database"
)

type adminSessionView struct {
	ID               string `json:"id"`
	CreatedAt        int64  `json:"created_at"`
	LastSeen         int64  `json:"last_seen_at"`
	CreatedAtDisplay string `json:"-"`
	LastSeenDisplay  string `json:"-"`
	IP               string `json:"ip"`
	UserAgent        string `json:"user_agent"`
	Current          bool   `json:"current"`
}

func (s *Server) handleAdminSessionsAPI(w http.ResponseWriter, r *http.Request, username, id string) {
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	if account.Username != username {
		apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.admin_profile_mismatch")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet && id == "" {
		var currentID string
		if cookie, err := r.Cookie(admin.AdminCookieName); err == nil {
			if claims, err := s.adminSessions.Validate(cookie.Value); err == nil && claims.AdminID == account.ID {
				currentID = claims.ID
			}
		}
		query := `SELECT id, created_at, last_active, ip_address, COALESCE(user_agent, '') FROM admin_sessions WHERE admin_id = ? AND expires_at > ? ORDER BY last_active DESC`
		if strings.EqualFold(s.db.GetType(), "postgres") || strings.EqualFold(s.db.GetType(), "postgresql") {
			query = `SELECT id, created_at, last_active, ip_address, COALESCE(user_agent, '') FROM admin_sessions WHERE admin_id = $1 AND expires_at > $2 ORDER BY last_active DESC`
		}
		sessions := make([]adminSessionView, 0)
		err := s.db.Read(r.Context(), func(read database.ReadQuerier) error {
			resolved, err := resolveServerSQL(query, s.db.GetType())
			if err != nil {
				return err
			}
			rows, err := read.Query(resolved, account.ID, time.Now().UTC().Unix())
			if err != nil {
				return err
			}
			for rows.Next() {
				var item adminSessionView
				if err := rows.Scan(&item.ID, &item.CreatedAt, &item.LastSeen, &item.IP, &item.UserAgent); err != nil {
					_ = rows.Close()
					return err
				}
				item.Current = item.ID == currentID
				sessions = append(sessions, item)
			}
			rowsErr := rows.Err()
			if closeErr := rows.Close(); rowsErr == nil {
				rowsErr = closeErr
			}
			return rowsErr
		})
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.admin_sessions_unavailable")
			return
		}
		apiresponse.Success(w, sessions)
		return
	}
	if r.Method != http.MethodDelete || id == "" {
		w.Header().Set("Allow", "GET, DELETE")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if _, cookieErr := r.Cookie(admin.AdminCookieName); cookieErr == nil {
		if !s.validateAdminSessionCSRF(r) {
			s.rejectCSRF(w, r)
			return
		}
	}
	if cookie, err := r.Cookie(admin.AdminCookieName); err == nil {
		if claims, err := s.adminSessions.Validate(cookie.Value); err == nil && claims.ID == id {
			apiresponse.ErrorForStatus(w, http.StatusConflict, "the current administrator session cannot be revoked")
			return
		}
	}
	query := `DELETE FROM admin_sessions WHERE id = ? AND admin_id = ? AND expires_at > ?`
	if strings.EqualFold(s.db.GetType(), "postgres") || strings.EqualFold(s.db.GetType(), "postgresql") {
		query = `DELETE FROM admin_sessions WHERE id = $1 AND admin_id = $2 AND expires_at > $3`
	}
	var count int64
	err := s.db.WriteForTable(r.Context(), "admin_sessions", func(tx *sql.Tx) error {
		resolved, err := resolveServerSQL(query, s.db.GetType())
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(r.Context(), resolved, id, account.ID, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		count, err = result.RowsAffected()
		return err
	})
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "administrator session could not be revoked")
		return
	}
	if count == 0 {
		apiresponse.ErrorForStatus(w, http.StatusNotFound, "administrator session not found")
		return
	}
	if s.auditService != nil {
		_ = s.auditService.Log(r.Context(), &audit.AuditEvent{Timestamp: time.Now().UTC(), UserID: int64(account.ID), Username: account.Username, ActorType: "admin", ActorID: account.Username, Action: "admin.session_revoked", Category: "admin", Severity: "warning", Resource: "admin_session", Details: "session_id=" + strconv.Quote(id), IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true})
	}
	apiresponse.Success(w, map[string]bool{"revoked": true})
}

func (s *Server) handleAdminSessionRevokeForm(w http.ResponseWriter, r *http.Request, username, id string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	if account.Username != username {
		localizedHTTPError(w, r, http.StatusForbidden, "errors.admin_profile_access_denied")
		return
	}
	request := r.Clone(r.Context())
	request.Method = http.MethodDelete
	request.Header.Set("X-CSRF-Token", r.FormValue("csrf_token"))
	request.SetPathValue("id", id)
	response := &sessionRevokeResponse{header: make(http.Header)}
	s.handleAdminSessionsAPI(response, request, username, id)
	if response.status >= 400 {
		localizedHTTPError(w, r, response.status, "errors.admin_session_revoke_failed")
		return
	}
	http.Redirect(w, r, s.adminSecurityPath(username), http.StatusSeeOther)
}

func (s *Server) validateAdminSessionCSRF(r *http.Request) bool {
	cookie, err := r.Cookie(csrfCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" && r.Method == http.MethodPost {
		token = r.FormValue("csrf_token")
	}
	return token != "" && subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(token)) == 1 && s.csrfManager.ValidateToken(sessionID(r), cookie.Value)
}

type sessionRevokeResponse struct {
	header http.Header
	status int
}

func (w *sessionRevokeResponse) Header() http.Header    { return w.header }
func (w *sessionRevokeResponse) WriteHeader(status int) { w.status = status }
func (w *sessionRevokeResponse) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return len(data), nil
}
