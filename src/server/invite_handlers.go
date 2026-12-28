package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	invites "github.com/webappsgo/tachyonci/src/invite"
	users "github.com/webappsgo/tachyonci/src/user"
)

type invitePageData struct {
	PageData
	Code             string
	Kind             string
	InviteExpiration string
	InviteRole       string
	Roles            []users.Role
	Invite           *invites.Invite
	Invites          []invites.Invite
	IssuedLink       string
	Error            string
	ErrorKey         string
	Notice           string
	NoticeKey        string
	ManageNoticeKey  string
}

const inviteTokenDeliveryCookie = "tachyonci_invite_delivery"

func (s *Server) registerInviteAPIRoutes(base string) {
	adminOnly := s.requireAdminUserAPI(http.HandlerFunc(s.handleInviteManagementAPI))
	for _, route := range []struct {
		method, path, summary string
	}{
		{method: http.MethodGet, path: base, summary: "List user invitation codes"},
		{method: http.MethodPost, path: base, summary: "Create a user invitation code"},
		{method: http.MethodGet, path: base + "/{id}", summary: "Read a user invitation"},
		{method: http.MethodDelete, path: base + "/{id}", summary: "Revoke a user invitation"},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Listed: false, MountedWhen: "users.enabled", Handler: http.HandlerFunc(adminOnly.ServeHTTP),
		})
	}
}

func (s *Server) handleAdminUserCreateAPI(w http.ResponseWriter, r *http.Request) {
	if !s.config.Server.UsersEnabled {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	var request struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Role     string `json:"role"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || strings.TrimSpace(request.Username) != request.Username || len(request.Username) < 3 || strings.ContainsAny(request.Username, "/\\?#%") {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid user creation request")
		return
	}
	if request.Role == "" {
		request.Role = "user"
	}
	if !users.ValidRegularUserRole(request.Role) {
		apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "role is not a valid regular-user role")
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	created, err := s.createPendingUser(r.Context(), account.ID, request.Username, request.Email, request.Role, r)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, users.ErrUserExists), errors.Is(err, users.ErrEmailExists):
			status = http.StatusConflict
		case errors.Is(err, users.ErrInvalidEmail), errors.Is(err, users.ErrUsernameTooShort), errors.Is(err, users.ErrInvalidUsername):
			status = http.StatusBadRequest
		case errors.Is(err, users.ErrInvalidRole):
			status = http.StatusBadRequest
		}
		if strings.Contains(err.Error(), "PUBLIC_ORIGIN_REQUIRED") {
			apiresponse.ErrorWithStatus(w, http.StatusServiceUnavailable, "PUBLIC_ORIGIN_REQUIRED", "a public origin is required to create an activation link")
			return
		}
		apiresponse.ErrorForStatus(w, status, "user account could not be created")
		return
	}
	apiresponse.Write(w, http.StatusCreated, created)
}

type directUserActivation struct {
	ID            int       `json:"id"`
	Username      string    `json:"username"`
	Email         string    `json:"email"`
	Status        string    `json:"status"`
	ActivationURL *string   `json:"activation_url"`
	Delivery      string    `json:"delivery"`
	ExpiresAt     time.Time `json:"-"`
	EmailSent     bool      `json:"-"`
}

func (s *Server) createPendingUser(ctx context.Context, createdBy int, username, requestedEmail, role string, request *http.Request) (directUserActivation, error) {
	_ = createdBy
	if strings.TrimSpace(username) != username || len(username) < 3 || strings.ContainsAny(username, "/\\?#%") {
		return directUserActivation{}, users.ErrInvalidUsername
	}
	base := s.directActivationBaseURL(request)
	if base == "" {
		return directUserActivation{}, errors.New("PUBLIC_ORIGIN_REQUIRED")
	}
	if err := (&users.CreateUserRequest{Username: username, Email: requestedEmail, Password: "activation-pending"}).Validate(); err != nil {
		return directUserActivation{}, err
	}
	expiration := s.config.Server.InviteExpiration
	if expiration <= 0 {
		expiration = 7 * 24 * time.Hour
	}
	createdUser, token, expiresAt, err := s.authLifecycle.CreatePendingActivation(ctx, username, requestedEmail, role, expiration)
	if err != nil {
		return directUserActivation{}, err
	}
	activationURL := base + "/server/auth/activate/" + token
	emailSent := false
	if requestedEmail != "" && s.emailMailer != nil && s.emailMailer.Configured() {
		if err := s.sendAuthLifecycleTemplate(ctx, "user_activation", requestedEmail, map[string]string{
			"recipient_username": username, "activation_link": activationURL, "expires": expiration.Round(time.Minute).String(),
			"app_url": base, "fqdn": requestURLHostname(base),
		}, request); err != nil {
			slog.Warn("could not email user activation link", "username", username, "error", err)
		} else {
			emailSent = true
		}
	}
	var responseURL *string
	delivery := "unavailable"
	if emailSent {
		delivery = "sent"
	} else {
		responseURL = &activationURL
	}
	return directUserActivation{ID: createdUser.ID, Username: username, Email: maskActivationEmail(requestedEmail), Status: "pending_activation", ActivationURL: responseURL, Delivery: delivery, ExpiresAt: expiresAt, EmailSent: emailSent}, nil
}

func (s *Server) directActivationBaseURL(request *http.Request) string {
	if s == nil || s.config == nil {
		return ""
	}
	server := s.resolvedURLSettings()
	if configured := strings.TrimSpace(server.PublicOrigin); configured != "" {
		origin, err := url.Parse(configured)
		if err != nil || origin.Scheme == "" || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.Fragment != "" || origin.Opaque != "" {
			return ""
		}
		host, _, _, valid := parsePublicHost(origin.Host)
		if !valid || publicOrigin(strings.ToLower(origin.Scheme), host) == "" {
			return ""
		}
		scheme := strings.ToLower(origin.Scheme)
		if scheme != "https" && !strings.HasSuffix(strings.ToLower(host), ".onion") && !strings.HasSuffix(strings.ToLower(host), ".i2p") {
			return ""
		}
		return publicOrigin(scheme, host) + strings.TrimRight(server.BaseURL, "/")
	}
	for _, configured := range server.URLDomains {
		host, _, _, valid := parsePublicHost(strings.TrimSpace(configured))
		if !valid || publicOrigin("https", host) == "" {
			continue
		}
		scheme := "https"
		if isTrustedPeer(request) {
			switch strings.ToLower(strings.TrimSpace(request.Header.Get("X-Forwarded-Proto"))) {
			case "http", "https":
				scheme = strings.ToLower(strings.TrimSpace(request.Header.Get("X-Forwarded-Proto")))
			}
		}
		return publicOrigin(scheme, host) + strings.TrimRight(server.BaseURL, "/")
	}
	return ""
}

func maskActivationEmail(email string) string {
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 || parts[0] == "" {
		return ""
	}
	visible := []rune(parts[0])
	if len(visible) > 1 {
		return string(visible[:1]) + strings.Repeat("*", len(visible)-1) + "@" + parts[1]
	}
	return "*@" + parts[1]
}

func (s *Server) handleInviteManagementAPI(w http.ResponseWriter, r *http.Request) {
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/users/invites"
	relative := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	if relative == "" {
		switch r.Method {
		case http.MethodGet:
			if r.URL.Query().Has("kind") {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, "user invite list does not accept a kind")
				return
			}
			values, err := s.inviteService.List(r.Context(), invites.User)
			if err != nil {
				apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not list user invites")
				return
			}
			response := make([]userInviteResponse, 0, len(values))
			for _, value := range values {
				response = append(response, userInviteResponse{ID: value.ID, Username: value.Username, Role: value.Role, Status: adminInviteStatus(value, time.Now().UTC()), UseCount: value.UseCount, MaxUses: value.MaxUses, ExpiresAt: value.ExpiresAt})
			}
			w.Header().Set("Cache-Control", "no-store")
			apiresponse.Success(w, response)
		case http.MethodPost:
			var request struct {
				Username  string     `json:"username"`
				ExpiresAt *time.Time `json:"expires_at"`
				Role      string     `json:"role"`
			}
			if !decodeLifecycleJSON(w, r, &request) {
				return
			}
			request.Username = strings.TrimSpace(request.Username)
			if request.Role == "" {
				request.Role = "user"
			}
			if _, err := users.NewRepository(s.db).GetRoleByName(r.Context(), request.Role); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "role is not a valid regular-user role")
				return
			}
			if _, err := s.userService.GetByUsername(r.Context(), request.Username); err == nil {
				apiresponse.ErrorForStatus(w, http.StatusConflict, "username is already registered")
				return
			} else if !errors.Is(err, users.ErrUserNotFound) {
				apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "user invite could not be created")
				return
			}
			expiresAt, err := userInviteExpiresAt(time.Now().UTC(), "", userInviteExpirationChoice(s.config.Server.InviteExpiration), request.ExpiresAt)
			if err != nil {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid user invite expiration")
				return
			}
			issued, err := s.inviteService.Create(r.Context(), invites.CreateRequest{Kind: invites.User, Role: request.Role, Username: request.Username, MaxUses: 1, ExpiresAt: expiresAt, CreatedBy: account.ID})
			if err != nil {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid user invite request")
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			apiresponse.Write(w, http.StatusCreated, map[string]any{"id": issued.Invite.ID, "code": issued.Code, "username": issued.Invite.Username, "role": issued.Invite.Role, "expires_at": issued.Invite.ExpiresAt, "max_uses": issued.Invite.MaxUses})
		default:
			w.Header().Set("Allow", "GET, POST")
			apiresponse.ErrorForStatusKey(w, r, 405, "errors.method_not_allowed")
		}
		return
	}
	id, err := strconv.ParseInt(relative, 10, 64)
	if err != nil {
		apiresponse.ErrorForStatus(w, 400, "invalid invite id")
		return
	}
	switch r.Method {
	case http.MethodGet:
		value, err := s.inviteService.Get(r.Context(), id)
		if err != nil || value.Kind != invites.User {
			apiresponse.ErrorForStatusKey(w, r, 404, "errors.invite_not_found")
			return
		}
		apiresponse.Success(w, userInviteResponse{ID: value.ID, Username: value.Username, Role: value.Role, Status: adminInviteStatus(*value, time.Now().UTC()), UseCount: value.UseCount, MaxUses: value.MaxUses, ExpiresAt: value.ExpiresAt})
	case http.MethodDelete:
		if err := s.inviteService.RevokeKind(r.Context(), invites.User, id); err != nil {
			apiresponse.ErrorForStatusKey(w, r, 404, "errors.invite_not_found")
			return
		}
		apiresponse.Success(w, map[string]bool{"revoked": true})
	default:
		w.Header().Set("Allow", "GET, DELETE")
		apiresponse.ErrorForStatusKey(w, r, 405, "errors.method_not_allowed")
	}
}

func (s *Server) handleAdminInvitesPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	configuredInviteExpiration := userInviteExpirationChoice(s.config.Server.InviteExpiration)
	data := invitePageData{PageData: PageData{Title: "Invitations", Active: "invites"}, Kind: "user", InviteExpiration: configuredInviteExpiration, InviteRole: "user"}
	serverInvitePage := strings.HasSuffix(r.URL.Path, "/admins") || strings.HasSuffix(r.URL.Path, "/admins/invite")
	if serverInvitePage {
		data.Kind = "server"
		data.Title = "Invite server administrator"
		switch r.URL.Query().Get("manage_error") {
		case "admin.lifecycle.action_invalid", "admin.lifecycle.confirmation_invalid", "admin.lifecycle.conflict", "admin.lifecycle.not_found_or_forbidden", "admin.lifecycle.reason_invalid", "admin.lifecycle.username_required":
			data.ErrorKey = r.URL.Query().Get("manage_error")
		}
		switch r.URL.Query().Get("manage_notice") {
		case "admin.lifecycle.deleted", "admin.lifecycle.updated":
			data.ManageNoticeKey = r.URL.Query().Get("manage_notice")
		}
	} else {
		var err error
		data.Roles, err = users.NewRepository(s.db).ListRoles(r.Context())
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.settings_unavailable"), err)
			return
		}
		if role := r.URL.Query().Get("role"); role != "" {
			for _, available := range data.Roles {
				if available.Name == role {
					data.InviteRole = role
					break
				}
			}
		}
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	csrfToken := s.GetCSRFToken(r)
	s.SetCSRFCookie(w, csrfToken, r)
	data.CSRFToken = csrfToken
	w.Header().Set("Cache-Control", "no-store")
	pagePath := "/server/" + s.config.Server.AdminPath + "/users/invites"
	if serverInvitePage {
		pagePath = "/server/" + s.config.Server.AdminPath + "/admins"
	}
	if cookie, err := r.Cookie(inviteTokenDeliveryCookie); err == nil {
		if value, available := s.inviteService.ConsumeTokenDelivery(int(account.ID), cookie.Value); available {
			data.IssuedLink = value
			data.NoticeKey = "admin.invites_page.created_notice"
		}
		http.SetCookie(w, &http.Cookie{Name: inviteTokenDeliveryCookie, Value: "", Path: prefixedPath(s.resolvedURLSettings().BaseURL, pagePath), MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode})
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.rejectCSRF(w, r)
			return
		}
		if r.FormValue("action") != "" {
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.invite_action_unknown")
			return
		}
		base := s.authLifecycleBaseURL(r)
		if base == "" {
			data.ErrorKey = "admin.invites_page.domain_required"
		}
		kind := invites.User
		role := strings.TrimSpace(r.FormValue("role"))
		if role == "" {
			role = "user"
		}
		data.InviteRole = role
		if _, err := users.NewRepository(s.db).GetRoleByName(r.Context(), role); err != nil {
			data.ErrorKey = "admin.invites_page.role_invalid"
		}
		username := strings.TrimSpace(r.FormValue("username"))
		maxUses := 1
		if serverInvitePage {
			kind = invites.Server
			role = "admin"
			username = ""
			if submitted := r.FormValue("max_uses"); submitted != "" {
				parsed, parseErr := strconv.Atoi(submitted)
				if parseErr != nil || parsed < 0 {
					data.ErrorKey = "admin.invites_page.max_uses_invalid"
				} else {
					maxUses = parsed
				}
			}
		}
		var expires time.Time
		var expirationErr error
		if kind == invites.User {
			selected := strings.TrimSpace(r.FormValue("expires_in"))
			exact := strings.TrimSpace(r.FormValue("expires_at"))
			if selected != "" && exact != "" {
				expirationErr = errors.New("invite expiration fields cannot be combined")
			} else if exact != "" {
				parsed, parseErr := time.Parse(time.RFC3339, exact)
				if parseErr != nil {
					expirationErr = parseErr
				} else {
					expires, expirationErr = userInviteExpiresAt(time.Now().UTC(), "", configuredInviteExpiration, &parsed)
				}
			} else {
				expires, expirationErr = userInviteExpiresAt(time.Now().UTC(), selected, configuredInviteExpiration, nil)
			}
		} else if submitted := strings.TrimSpace(r.FormValue("expires_at")); submitted != "" {
			parsed, parseErr := time.Parse(time.RFC3339, submitted)
			if parseErr != nil {
				expirationErr = parseErr
			} else {
				expires = parsed.UTC()
			}
		}
		if expirationErr != nil {
			data.ErrorKey = "admin.invites_page.expires_invalid"
		}
		if kind == invites.User && data.Error == "" && data.ErrorKey == "" {
			if _, err := s.userService.GetByUsername(r.Context(), username); err == nil {
				data.ErrorKey = "admin.invites_page.username_exists"
			} else if !errors.Is(err, users.ErrUserNotFound) {
				s.handleError(w, r, http.StatusInternalServerError, "Invitation could not be created", err)
				return
			}
		}
		if data.Error == "" && data.ErrorKey == "" {
			issued, err := s.inviteService.Create(r.Context(), invites.CreateRequest{Kind: kind, Role: role, Username: username, MaxUses: maxUses, ExpiresAt: expires, CreatedBy: int(account.ID)})
			if err != nil {
				data.ErrorKey = "admin.invites_page.invite_invalid"
			} else {
				pathKind := string(kind)
				if kind == invites.Server {
					pathKind = "server"
				}
				link := base + "/server/auth/invite/" + pathKind + "/" + issued.Code
				handle, deliveryErr := s.inviteService.CreateTokenDelivery(int(account.ID), link)
				if deliveryErr != nil {
					_ = s.inviteService.RevokeKind(r.Context(), kind, issued.Invite.ID)
					s.handleError(w, r, http.StatusInternalServerError, "Invitation could not be delivered", deliveryErr)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: inviteTokenDeliveryCookie, Value: handle, Path: prefixedPath(s.resolvedURLSettings().BaseURL, pagePath), MaxAge: 60, HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode})
				redirectURL := prefixedPath(s.resolvedURLSettings().BaseURL, pagePath)
				if kind == invites.User {
					query := url.Values{"role": {role}}
					redirectURL += "?" + query.Encode()
				}
				http.Redirect(w, r, redirectURL, http.StatusSeeOther)
				return
			}
		}
	}
	var listErr error
	data.Invites, listErr = s.adminInvitePageList(r.Context(), serverInvitePage, int(account.ID))
	if listErr != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Invitations could not be listed", listErr)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/invites.tmpl", data); err != nil {
		s.handleError(w, r, 500, "Invitations page could not be rendered", err)
	}
}

func userInviteExpirationDuration(selected, configured string) (time.Duration, error) {
	choices := map[string]time.Duration{
		"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour,
		"48h": 48 * time.Hour, "7d": 7 * 24 * time.Hour,
	}
	value := strings.TrimSpace(selected)
	if value == "" {
		value = strings.TrimSpace(configured)
	}
	if value == "" {
		value = "7d"
	}
	duration, ok := choices[value]
	if !ok {
		return 0, errors.New("unsupported user invite expiration")
	}
	return duration, nil
}

func userInviteExpirationChoice(configured time.Duration) string {
	for choice, duration := range map[string]time.Duration{
		"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour,
		"48h": 48 * time.Hour, "7d": 7 * 24 * time.Hour,
	} {
		if configured == duration {
			return choice
		}
	}
	return "7d"
}

func userInviteExpiresAt(now time.Time, selected, configured string, exact *time.Time) (time.Time, error) {
	if exact != nil {
		if !exact.After(now) || exact.After(now.Add(7*24*time.Hour)) {
			return time.Time{}, errors.New("user invite expiration must be within seven days")
		}
		return exact.UTC(), nil
	}
	duration, err := userInviteExpirationDuration(selected, configured)
	if err != nil {
		return time.Time{}, err
	}
	return now.Add(duration), nil
}

func (s *Server) adminInvitePageList(ctx context.Context, serverInvitePage bool, creatorID int) ([]invites.Invite, error) {
	var values []invites.Invite
	var err error
	if serverInvitePage {
		values, err = s.inviteService.ListCreatedBy(ctx, invites.Server, creatorID)
	} else {
		values, err = s.inviteService.List(ctx, invites.User)
	}
	if err != nil {
		return nil, err
	}
	for index := range values {
		values[index].Status = adminInviteStatus(values[index], time.Now().UTC())
	}
	return values, nil
}

func (s *Server) handleAdminServerInviteRevokePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.rejectCSRF(w, r)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err == nil && id > 0 {
		_ = s.inviteService.RevokeCreatedBy(r.Context(), invites.Server, id, int(account.ID))
	}
	w.Header().Set("Cache-Control", "no-store")
	page := "/server/" + s.config.Server.AdminPath + "/admins"
	http.Redirect(w, r, prefixedPath(s.resolvedURLSettings().BaseURL, page), http.StatusSeeOther)
}

func (s *Server) handleAdminUserInviteRevokePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if s.requireAdmin(w, r) == nil {
		return
	}
	if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.rejectCSRF(w, r)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err == nil && id > 0 {
		_ = s.inviteService.RevokeKind(r.Context(), invites.User, id)
	}
	w.Header().Set("Cache-Control", "no-store")
	page := "/server/" + s.config.Server.AdminPath + "/users/invites"
	http.Redirect(w, r, prefixedPath(s.resolvedURLSettings().BaseURL, page), http.StatusSeeOther)
}

func (s *Server) handleAdminServerInviteAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	base := s.authLifecycleBaseURL(r)
	if base == "" {
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "canonical server domain is unavailable")
		return
	}
	var request struct {
		MaxUses   *int       `json:"max_uses"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if !decodeLifecycleJSON(w, r, &request) {
		return
	}
	maxUses := 1
	if request.MaxUses != nil {
		maxUses = *request.MaxUses
	}
	expiresAt := time.Time{}
	if request.ExpiresAt != nil {
		expiresAt = *request.ExpiresAt
	}
	issued, err := s.inviteService.Create(r.Context(), invites.CreateRequest{Kind: invites.Server, Role: "admin", MaxUses: maxUses, ExpiresAt: expiresAt, CreatedBy: int(account.ID)})
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid administrator invite")
		return
	}
	link := base + "/server/auth/invite/server/" + issued.Code
	w.Header().Set("Cache-Control", "no-store")
	apiresponse.Write(w, http.StatusCreated, map[string]any{"id": issued.Invite.ID, "url": link, "expires_at": issued.Invite.ExpiresAt, "max_uses": issued.Invite.MaxUses})
}

type adminInviteResponse struct {
	ID        int64      `json:"id"`
	Status    string     `json:"status"`
	UseCount  int        `json:"use_count"`
	MaxUses   int        `json:"max_uses"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
}

type userInviteResponse struct {
	ID        int64      `json:"id"`
	Username  string     `json:"username"`
	Role      string     `json:"role"`
	Status    string     `json:"status"`
	UseCount  int        `json:"use_count"`
	MaxUses   int        `json:"max_uses"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (s *Server) handleAdminInvitesAPI(w http.ResponseWriter, r *http.Request) {
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	if id == "" && r.Method == http.MethodGet {
		values, err := s.inviteService.ListCreatedBy(r.Context(), invites.Server, int(account.ID))
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not list administrator invites")
			return
		}
		response := make([]adminInviteResponse, 0, len(values))
		for _, value := range values {
			response = append(response, adminInviteResponse{ID: value.ID, Status: adminInviteStatus(value, time.Now().UTC()), UseCount: value.UseCount, MaxUses: value.MaxUses, ExpiresAt: value.ExpiresAt, CreatedAt: value.CreatedAt})
		}
		apiresponse.Success(w, response)
		return
	}
	if id != "" && r.Method == http.MethodDelete {
		inviteID, err := strconv.ParseInt(id, 10, 64)
		if err != nil || inviteID < 1 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.invite_not_found")
			return
		}
		if err := s.inviteService.RevokeCreatedBy(r.Context(), invites.Server, inviteID, int(account.ID)); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.invite_not_found")
			return
		}
		apiresponse.Success(w, map[string]string{"status": "revoked"})
		return
	}
	w.Header().Set("Allow", "GET, DELETE")
	apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
}

func adminInviteStatus(invite invites.Invite, now time.Time) string {
	if invite.Revoked {
		return "revoked"
	}
	if invite.Status == "used" || invite.MaxUses > 0 && invite.UseCount >= invite.MaxUses {
		return "used"
	}
	if invite.Status == "expired" || invite.ExpiresAt != nil && !invite.ExpiresAt.After(now) {
		return "expired"
	}
	if invite.Status == "active" {
		return "active"
	}
	return "active"
}

func (s *Server) handleInvitePage(w http.ResponseWriter, r *http.Request, kind invites.Kind) {
	token := r.PathValue("token")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	pageKind := string(kind)
	if kind == invites.Server {
		pageKind = "server"
	}
	data := invitePageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "invite_accept.title")}, Code: token, Kind: pageKind}
	s.populatePageData(&data.PageData, r)
	translate := func(key string) string { return i18n.T(data.Lang, "invite_accept."+key) }
	data.NoIndex = true
	if kind == invites.User && !s.config.Server.UsersEnabled {
		s.handle404(w, r)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || !s.validAuthLifecycleCSRF(r) {
			s.rejectCSRF(w, r)
			return
		}
		username := r.FormValue("username")
		password := r.FormValue("password")
		email := r.FormValue("email")
		if request := (&users.CreateUserRequest{Username: username, Email: email, Password: password}); kind == invites.User {
			invite, err := s.inviteService.Validate(r.Context(), kind, token)
			if err != nil {
				data.Error = translate("error_invalid")
			} else {
				request.Username = invite.Username
				if invite.Email != "" {
					request.Email = invite.Email
				} else {
					request.Email = strings.ToLower(strings.TrimSpace(request.Email))
				}
				if err = request.Validate(); err != nil {
					data.Error = translate("error_user_fields")
				} else if err = s.userService.ValidatePassword(request.Password); err != nil {
					data.Error = translate("error_password_policy")
				} else if created, createErr := s.redeemUserInvite(r.Context(), token, request); createErr != nil {
					data.Error = translate("error_accept")
				} else if s.requiresEmailVerification() && s.sendUserEmailVerification(r, created) != nil {
					data.Error = translate("error_verification_send")
				} else if s.requiresEmailVerification() {
					data.Notice = translate("notice_verification")
				} else {
					data.Notice = translate("notice_ready")
				}
			}
		} else {
			_, err := s.inviteService.Validate(r.Context(), kind, token)
			if err != nil {
				data.Error = translate("error_invalid")
			} else if strings.TrimSpace(username) != username || len(username) < 3 || strings.ContainsAny(username, "/\\?#%") || s.userService.ValidatePassword(password) != nil {
				data.Error = translate("error_admin_fields")
			} else if _, err = s.redeemAdminInvite(r.Context(), token, username, password); err != nil {
				data.Error = translate("error_accept")
			} else {
				data.Notice = translate("notice_admin_ready")
			}
		}
	}
	if data.Notice == "" && data.Error == "" {
		invite, err := s.inviteService.Validate(r.Context(), kind, token)
		if err != nil {
			data.Error = translate("error_invalid")
		} else {
			data.Invite = invite
		}
	}
	csrfToken := s.GetCSRFToken(r)
	s.SetCSRFCookie(w, csrfToken, r)
	data.CSRFToken = csrfToken
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "auth/invite_accept.tmpl", data); err != nil {
		s.handleError(w, r, 500, translate("error_render"), err)
	}
}

func (s *Server) handleInviteAPI(w http.ResponseWriter, r *http.Request, kind invites.Kind) {
	w.Header().Set("Cache-Control", "no-store")
	if kind == invites.User && !s.config.Server.UsersEnabled {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
		return
	}
	token := r.PathValue("token")
	if r.Method == http.MethodGet {
		invite, err := s.inviteService.Validate(r.Context(), kind, token)
		if err != nil {
			apiresponse.ErrorWithStatusKey(w, r, 404, "INVITE_INVALID", "invite_accept.error_invalid")
			return
		}
		apiresponse.Success(w, map[string]any{"kind": invite.Kind, "role": invite.Role, "username": invite.Username, "email": invite.Email, "expires_at": invite.ExpiresAt})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		apiresponse.ErrorForStatusKey(w, r, 405, "errors.method_not_allowed")
		return
	}
	var body struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !decodeLifecycleJSON(w, r, &body) {
		return
	}
	invite, err := s.inviteService.Validate(r.Context(), kind, token)
	if err != nil {
		apiresponse.ErrorWithStatusKey(w, r, 404, "INVITE_INVALID", "invite_accept.error_invalid")
		return
	}
	if kind == invites.User {
		if invite.Email != "" {
			body.Email = invite.Email
		} else {
			body.Email = strings.ToLower(strings.TrimSpace(body.Email))
		}
		body.Username = invite.Username
		request := &users.CreateUserRequest{Username: body.Username, Email: body.Email, Password: body.Password}
		if err := request.Validate(); err != nil {
			apiresponse.ErrorForStatusKey(w, r, 400, "errors.account_details_invalid")
			return
		}
		if err := s.userService.ValidatePassword(request.Password); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.account_details_invalid")
			return
		}
		created, redeemErr := s.redeemUserInvite(r.Context(), token, request)
		err = redeemErr
		if err == nil {
			if s.requiresEmailVerification() {
				err = s.sendUserEmailVerification(r, created)
			}
			if err == nil && s.requiresEmailVerification() {
				apiresponse.Write(w, http.StatusAccepted, map[string]bool{"requires_email_verification": true})
				return
			}
		}
	} else {
		if strings.TrimSpace(body.Username) != body.Username || len(body.Username) < 3 || strings.ContainsAny(body.Username, "/\\?#%") || s.userService.ValidatePassword(body.Password) != nil {
			apiresponse.ErrorForStatusKey(w, r, 400, "errors.account_details_invalid")
			return
		}
		_, err = s.redeemAdminInvite(r.Context(), token, body.Username, body.Password)
	}
	if err != nil {
		if message, ok := passwordInputErrorMessage(err); ok {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, message)
			return
		}
		apiresponse.ErrorForStatus(w, 400, "invite could not be accepted")
		return
	}
	apiresponse.Write(w, http.StatusCreated, map[string]string{"status": "accepted"})
}

func (s *Server) redeemUserInvite(ctx context.Context, code string, request *users.CreateUserRequest) (*users.User, error) {
	var account *users.User
	err := s.db.WriteForTable(ctx, "invites", func(tx *sql.Tx) error {
		invite, err := s.inviteService.RedeemTx(ctx, tx, invites.User, code)
		if err != nil {
			return err
		}
		request.Role = invite.Role
		account, err = s.userService.RegisterInviteTx(ctx, tx, request)
		return err
	})
	if err != nil {
		return nil, err
	}
	return account, nil
}

func (s *Server) redeemAdminInvite(ctx context.Context, code, username, password string) (*admin.Account, error) {
	var account *admin.Account
	err := s.db.WriteForTable(ctx, "invites", func(tx *sql.Tx) error {
		invite, err := s.inviteService.RedeemTx(ctx, tx, invites.Server, code)
		if err != nil {
			return err
		}
		account, err = s.adminService.CreateInvitedAccountTx(ctx, tx, username, invite.Email, password, invite.Role)
		return err
	})
	if err != nil {
		return nil, err
	}
	return account, nil
}
