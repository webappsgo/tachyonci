package server

import (
	"context"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func (s *Server) logAuthAudit(r *http.Request, action, actorType, username, resource, details string, userID int64, success bool) {
	if s.auditService == nil {
		return
	}
	event := &audit.AuditEvent{
		Timestamp: time.Now().UTC(),
		UserID:    userID,
		Username:  username,
		ActorType: actorType,
		Action:    action,
		Category:  "authentication",
		Severity:  "info",
		Resource:  resource,
		Details:   details,
		IPAddress: loginClientAddress(r),
		UserAgent: r.UserAgent(),
		Success:   success,
	}
	if !success {
		event.Severity = "warn"
	}
	if (actorType == "admin" || actorType == "user") && userID > 0 {
		event.ActorID = strconv.FormatInt(userID, 10)
	}
	if err := s.auditService.Log(r.Context(), event); err != nil {
		log.Printf("write authentication audit event %s: %v", action, err)
	}
	if strings.HasSuffix(action, "login_failed") && s.requestLogger != nil {
		if err := s.requestLogger.writeSecurity("Failed login attempt from " + loginClientAddress(r)); err != nil {
			log.Printf("write security log: %v", err)
		}
	}
}

func (s *Server) logLoginRateLimit(r *http.Request) {
	if s.auditService == nil {
		return
	}
	event := &audit.AuditEvent{
		Timestamp: time.Now().UTC(), Action: "security.rate_limit_exceeded", Category: "security", Severity: "warn",
		ActorType: "anonymous", Resource: r.URL.Path, Details: "endpoint=" + r.URL.Path,
		IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: false,
	}
	if err := s.auditService.Log(r.Context(), event); err != nil {
		log.Printf("write rate limit audit event: %v", err)
	}
	if s.requestLogger != nil {
		if err := s.requestLogger.writeSecurity("Rate limit exceeded from " + loginClientAddress(r)); err != nil {
			log.Printf("write security log: %v", err)
		}
	}
}

func auditAdminLogin(s *Server, r *http.Request, account *admin.Account) {
	if isNewLoginContext(r.Context(), s, int64(account.ID), "admin.login", r) {
		s.notifyLoginAlert(r, account.ID, true)
	}
	s.notifyOtherAdminsLogin(r, account.ID, account.Username)
	s.logAuthAudit(r, "admin.login", "admin", account.Username, "admin", "user_agent="+r.UserAgent()+" mfa_used=false", int64(account.ID), true)
}

func auditUserLogin(s *Server, r *http.Request, user *users.User) {
	if isNewLoginContext(r.Context(), s, int64(user.ID), "user.login", r) {
		s.notifyLoginAlert(r, user.ID, false)
	}
	s.logAuthAudit(r, "user.login", "user", "", "user", "auth_method=password user_agent="+r.UserAgent(), int64(user.ID), true)
}

func isNewLoginContext(ctx context.Context, s *Server, ownerID int64, action string, r *http.Request) bool {
	if s == nil || s.db == nil || ownerID < 1 {
		return false
	}
	table := "audit_log"
	switch s.db.Dialect() {
	case "postgres", "postgresql", "mysql", "mariadb":
		table = "srv_audit_log"
	case "mssql", "sqlserver":
		table = "dbo.srv_audit_log"
	}
	var matchingIP, matchingDevice int
	query := bindServerSQL("SELECT COUNT(*) FROM "+table+" WHERE user_id = ? AND action = ? AND success = ? AND ip_address = ?", s.db.GetType())
	if err := s.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, ownerID, action, true, loginClientAddress(r)).Scan(&matchingIP)
	}); err != nil {
		log.Printf("read prior login addresses for account %d: %v", ownerID, err)
		return false
	}
	query = bindServerSQL("SELECT COUNT(*) FROM "+table+" WHERE user_id = ? AND action = ? AND success = ? AND user_agent = ?", s.db.GetType())
	if err := s.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, ownerID, action, true, r.UserAgent()).Scan(&matchingDevice)
	}); err != nil {
		log.Printf("read prior login devices for account %d: %v", ownerID, err)
		return false
	}
	return matchingIP == 0 || matchingDevice == 0
}

func (s *Server) notifyLoginAlert(r *http.Request, ownerID int, adminOwner bool) {
	key := "user_notification_settings.event_login_alert"
	link := "/users/security"
	if adminOwner {
		key = "admin_notification_preferences.event_login_alert"
		if account, err := s.adminService.GetByID(r.Context(), ownerID); err == nil {
			link = s.adminSecurityPath(account.Username)
		}
	}
	location := "unknown"
	if s.geoIPService != nil {
		if address, err := netip.ParseAddr(loginClientAddress(r)); err == nil {
			if record, lookupErr := s.geoIPService.Lookup(r.Context(), address); lookupErr == nil {
				location = strings.Trim(strings.Join([]string{record.City, record.State1, record.CountryCode}, ", "), ", ")
				if location == "" {
					location = "unknown"
				}
			}
		}
	}
	if err := s.createAccountNotification(r.Context(), ownerID, adminOwner, "login_alert", i18n.T(requestPageLanguage(r), key), "", link, "login_alert", map[string]string{
		"ip": loginClientAddress(r), "location": location, "device": r.UserAgent(),
	}); err != nil {
		log.Printf("login alert notification failed for account %d: %v", ownerID, err)
	}
}

func (s *Server) notifyOtherAdminsLogin(r *http.Request, actorID int, username string) {
	if s == nil || s.db == nil || s.adminService == nil {
		return
	}
	query := bindServerSQL("SELECT id FROM admins WHERE enabled = 1 AND id <> ? ORDER BY id", s.db.GetType())
	owners := make([]int, 0)
	err := s.db.Read(r.Context(), func(read database.ReadQuerier) error {
		rows, err := read.Query(query, actorID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id int
			if err := rows.Scan(&id); err != nil {
				return err
			}
			owners = append(owners, id)
		}
		return rows.Err()
	})
	if err != nil {
		log.Printf("read administrator login notification owners: %v", err)
		return
	}
	for _, ownerID := range owners {
		if err := s.createAccountNotification(r.Context(), ownerID, true, "admin_login", i18n.T(requestPageLanguage(r), "admin_notification_preferences.event_admin_login"), username, "/server/"+s.config.Server.AdminPath+"/security", "", nil); err != nil {
			log.Printf("administrator login notification failed for account %d: %v", ownerID, err)
		}
	}
}

func (s *Server) auditLogout(r *http.Request) {
	if cookie, err := r.Cookie(admin.AdminCookieName); err == nil && s.adminSessions != nil {
		if claims, err := s.adminSessions.Validate(cookie.Value); err == nil {
			details := "session_duration=unknown"
			if claims.IssuedAt != nil {
				details = "session_duration=" + time.Since(claims.IssuedAt.Time).Round(time.Second).String()
			}
			s.logAuthAudit(r, "admin.logout", "admin", claims.Subject, "admin", details, int64(claims.AdminID), true)
			return
		}
	}
	if cookie, err := r.Cookie(users.AuthCookieName); err == nil && s.authManager != nil {
		if claims, err := s.authManager.ValidateToken(cookie.Value); err == nil {
			details := "session_duration=unknown"
			if claims.IssuedAt != nil {
				details = "session_duration=" + time.Since(claims.IssuedAt.Time).Round(time.Second).String()
			}
			s.logAuthAudit(r, "user.logout", "user", "", "user", details, int64(claims.UserID), true)
		}
	}
}
