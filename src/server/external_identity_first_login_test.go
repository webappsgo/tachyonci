package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/identity"
)

func TestExternalAdminFirstLoginRequiresLocalFallbackPassword(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	const pendingToken = "external-admin-first-login-test"
	provider := identity.Provider{Type: identity.ProviderOIDC, Name: "corp", AdminGroups: []string{"server-admins"}}
	external := &identity.ExternalIdentity{Subject: "admin-subject-1", Username: "first-login-admin", Email: "first-login-admin@example.test", Groups: []string{"server-admins"}}
	pending := &pendingExternalAccount{provider: provider, external: external, accountKind: "admin", expires: time.Now().Add(time.Minute)}
	pendingExternalAccounts.Store(pendingToken, pending)
	t.Cleanup(func() { pendingExternalAccounts.Delete(pendingToken) })

	get := httptest.NewRequest(http.MethodGet, "/server/auth/external/username", nil)
	get.AddCookie(&http.Cookie{Name: "external_pending", Value: pendingToken})
	getResponse := httptest.NewRecorder()
	srv.handleExternalUsername(getResponse, get)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("admin first-login page = %d: %s", getResponse.Code, getResponse.Body.String())
	}
	for _, field := range []string{`name="password"`, `name="confirm_password"`} {
		if !strings.Contains(getResponse.Body.String(), field) {
			t.Errorf("admin first-login page omitted %s", field)
		}
	}

	csrfToken, err := srv.csrfManager.GenerateToken("external:" + pendingToken)
	if err != nil {
		t.Fatal(err)
	}
	post := func(password, confirmation string) *httptest.ResponseRecorder {
		form := url.Values{
			"csrf_token":       {csrfToken},
			"username":         {"first-login-admin"},
			"email":            {external.Email},
			"password":         {password},
			"confirm_password": {confirmation},
		}
		request := httptest.NewRequest(http.MethodPost, "/server/auth/external/username", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "external_pending", Value: pendingToken})
		response := httptest.NewRecorder()
		srv.handleExternalUsername(response, request)
		return response
	}
	for _, test := range []struct {
		name, password, confirmation, message string
	}{
		{name: "missing password", message: "The local administrator password does not meet the password requirements."},
		{name: "mismatched password", password: "first-login-password-123", confirmation: "different-password-123", message: "The local administrator password entries do not match."},
		{name: "password policy", password: "short", confirmation: "short", message: "The local administrator password does not meet the password requirements."},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := post(test.password, test.confirmation)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), test.message) {
				t.Fatalf("invalid password response = %d: %s", response.Code, response.Body.String())
			}
			if _, err := srv.adminService.GetByUsername(t.Context(), "first-login-admin"); err == nil {
				t.Fatal("invalid fallback password created the administrator account")
			}
			if _, ok := pendingExternalAccounts.Load(pendingToken); !ok {
				t.Fatal("invalid fallback password consumed the pre-auth session")
			}
		})
	}

	response := post("First-Login-Local-Password-123!", "First-Login-Local-Password-123!")
	if response.Code != http.StatusSeeOther {
		t.Fatalf("valid first-login response = %d: %s", response.Code, response.Body.String())
	}
	account, err := srv.adminService.Login(t.Context(), "first-login-admin", "First-Login-Local-Password-123!")
	if err != nil {
		t.Fatalf("new administrator cannot use its local fallback password: %v", err)
	}
	if account.MustChangePassword {
		t.Fatal("administrator was forced to change the fallback password they just set")
	}
	link, err := srv.identityLinks.Get(t.Context(), identity.ProviderOIDC, "corp", external.Subject, "admin")
	if err != nil || link.AccountID != strconv.Itoa(account.ID) {
		t.Fatalf("created administrator does not store its provider identity on its account row: %#v (%v)", link, err)
	}
}

func TestExternalUsernameHandoffAcceptsEveryAPIIdentityProtocol(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	for _, protocol := range []string{"oidc", "ldap", "saml"} {
		t.Run(protocol, func(t *testing.T) {
			providerType := identity.ProviderType(protocol)
			providerName := "first-login-" + protocol
			requestID := "external-handoff-" + protocol
			pendingToken := "external-handoff-cookie-" + protocol
			transaction := &oidcAPITransaction{provider: providerName, protocol: protocol, expires: time.Now().Add(time.Minute)}
			oidcAPITransactions.Store(requestID, transaction)
			pendingExternalAccounts.Store(pendingToken, &pendingExternalAccount{
				provider:    identity.Provider{Type: providerType, Name: providerName},
				external:    &identity.ExternalIdentity{Subject: "subject-" + protocol},
				accountKind: "user", requestID: requestID, expires: time.Now().Add(time.Minute),
			})
			t.Cleanup(func() {
				oidcAPITransactions.Delete(requestID)
				pendingExternalAccounts.Delete(pendingToken)
			})

			request := httptest.NewRequest(http.MethodGet, "/server/auth/external/username?request_id="+requestID, nil)
			response := httptest.NewRecorder()
			srv.handleExternalUsername(response, request)
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/external/username" {
				t.Fatalf("handoff response = %d Location=%q", response.Code, response.Header().Get("Location"))
			}
			cookies := response.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Name != "external_pending" || cookies[0].Value != pendingToken || !cookies[0].HttpOnly {
				t.Fatalf("handoff cookies = %#v", cookies)
			}
		})
	}
}

func TestExternalLoginDoesNotTurnDatabaseErrorsIntoFirstLogin(t *testing.T) {
	status, message := externalIdentityFailureStatus(identity.ErrAccountLinkNotFound)
	if status != http.StatusForbidden || message != "account_unlinked" {
		t.Fatal("missing identity must remain an unlinked-account response")
	}
	status, message = externalIdentityFailureStatus(errors.New("database unavailable"))
	if status != http.StatusInternalServerError || message != "signin_failed" {
		t.Fatalf("database failure response = (%d, %q), want generic internal sign-in failure", status, message)
	}
	if canBeginExternalOnboarding(errors.New("ambiguous identity")) {
		t.Fatal("ambiguous identity was treated as a new external account")
	}
	if !canBeginExternalOnboarding(identity.ErrAccountLinkNotFound) {
		t.Fatal("missing identity was not eligible for the first-login flow")
	}
}

func TestIssueExternalSessionRefusesAmbiguousLegacyIdentity(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := t.Context()
	if _, err := srv.db.Exec(ctx, `DROP INDEX users."idx_users_source_external"`); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.db.Exec(ctx, `CREATE INDEX users."idx_users_source_external" ON "users" (source, external_id) WHERE external_id IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"ambiguous-user-a", "ambiguous-user-b"} {
		query := "INSERT INTO users (username, email, password_hash, source, external_id, role_id) VALUES (?, ?, ?, ?, ?, 3)"
		if _, err := srv.db.Exec(ctx, query, username, username+"@example.test", "hash", "oidc:corp", "ambiguous-subject"); err != nil {
			t.Fatal(err)
		}
	}
	provider := identity.Provider{Type: identity.ProviderOIDC, Name: "corp"}
	_, err := srv.issueExternalSession(ctx, provider, &identity.ExternalIdentity{Subject: "ambiguous-subject"})
	if err == nil || errors.Is(err, identity.ErrAccountLinkNotFound) || !strings.Contains(err.Error(), "multiple accounts") {
		t.Fatalf("ambiguous identity lookup = %v; want a fail-closed internal error", err)
	}
}

func TestExternalAdminGroupRemovalDemotesAndRevokesSessions(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.UsersEnabled = true
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), &audit.Config{Enabled: true})
	ctx := t.Context()
	provider := identity.Provider{Type: identity.ProviderOIDC, Name: "corp", AdminGroups: []string{"server-admins"}}
	const subject = "demoted-admin-subject"
	adminAccount, err := srv.adminService.CreateExternalIdentityAccount(ctx, "demoted-admin", "demoted-admin@example.test", "Local-Password-For-Admin-123!", "admin")
	if err != nil {
		t.Fatal(err)
	}
	adminLink := identity.ExternalAccountLink{
		ProviderType: provider.Type, ProviderName: provider.Name, Subject: subject,
		AccountKind: "admin", AccountID: strconv.Itoa(adminAccount.ID), Groups: []string{"server-admins"}, Role: "admin",
	}
	if err := srv.identityLinks.Upsert(ctx, adminLink); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.adminService.CreateAPIToken(ctx, adminAccount.ID, "demotion-test", "global", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.adminSessions.GenerateWithMetadataSource(adminAccount, "oidc:corp", "password", "192.0.2.10", "test-agent"); err != nil {
		t.Fatal(err)
	}
	userResult, err := srv.db.Exec(ctx, "INSERT INTO users (username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", "demoted-regular-user", "demoted-regular-user@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := userResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	userLink := identity.ExternalAccountLink{
		ProviderType: provider.Type, ProviderName: provider.Name, Subject: subject,
		AccountKind: "user", AccountID: strconv.FormatInt(userID, 10), Groups: []string{"employees"}, Role: "user",
	}
	if err := srv.identityLinks.Upsert(ctx, userLink); err != nil {
		t.Fatal(err)
	}
	session, err := srv.issueExternalSession(ctx, provider, &identity.ExternalIdentity{Subject: subject, Groups: []string{"employees"}})
	if err != nil || session == nil || session.Kind != "user" || session.Username != "demoted-regular-user" {
		t.Fatalf("demoted external login = (%#v, %v); want the linked regular-user account", session, err)
	}
	var activeAdminSessions int
	query := "SELECT COUNT(*) FROM admin_sessions WHERE admin_id = ? AND expires_at > ?"
	if err := srv.db.QueryRow(ctx, query, adminAccount.ID, time.Now().UTC().Unix()).Scan(&activeAdminSessions); err != nil {
		t.Fatal(err)
	}
	if activeAdminSessions != 0 {
		t.Fatalf("demotion left %d active admin sessions", activeAdminSessions)
	}
	updatedAdmin, err := srv.adminService.GetByID(ctx, adminAccount.ID)
	if err != nil || updatedAdmin.Enabled {
		t.Fatalf("administrator after demotion = %#v, %v; want disabled row", updatedAdmin, err)
	}
	updatedLink, err := srv.identityLinks.Get(ctx, provider.Type, provider.Name, subject, "admin")
	if err != nil || len(updatedLink.Groups) != 0 {
		t.Fatalf("admin identity groups after demotion = %#v, %v; want cleared groups", updatedLink, err)
	}
	var tokenCount int
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM tokens WHERE owner_type = 'admin' AND owner_id = ?", adminAccount.ID).Scan(&tokenCount); err != nil || tokenCount != 0 {
		t.Fatalf("admin tokens after demotion = %d, %v; want none", tokenCount, err)
	}
	var revocationAuditCount int
	auditQuery := "SELECT COUNT(*) FROM audit_log WHERE action = ? AND resource_id = ?"
	if err := srv.db.QueryRow(ctx, auditQuery, "admin.session_revoked", adminAccount.ID).Scan(&revocationAuditCount); err != nil {
		t.Fatal(err)
	}
	if revocationAuditCount != 1 {
		t.Fatalf("session revocation audit count = %d, want 1", revocationAuditCount)
	}
	var demotionAuditCount int
	if err := srv.db.QueryRow(ctx, auditQuery, "admin.demoted", adminAccount.ID).Scan(&demotionAuditCount); err != nil || demotionAuditCount != 1 {
		t.Fatalf("demotion audit count = %d, %v; want 1", demotionAuditCount, err)
	}

	activeSession, err := srv.issueExternalSession(ctx, provider, &identity.ExternalIdentity{Subject: subject, Groups: []string{"server-admins"}})
	if err != nil || activeSession == nil || activeSession.Kind != "admin" {
		t.Fatalf("returning admin group did not reactivate the account: (%#v, %v)", activeSession, err)
	}
	updatedAdmin, err = srv.adminService.GetByID(ctx, adminAccount.ID)
	if err != nil || !updatedAdmin.Enabled {
		t.Fatalf("administrator after group return = %#v, %v; want same enabled row", updatedAdmin, err)
	}
	var enabledAuditCount int
	enabledQuery := "SELECT COUNT(*) FROM audit_log WHERE action = ? AND resource_id = ? AND username = 'system'"
	if err := srv.db.QueryRow(ctx, enabledQuery, "admin.enabled", adminAccount.ID).Scan(&enabledAuditCount); err != nil || enabledAuditCount != 1 {
		t.Fatalf("system re-enable audit count = %d, %v; want 1", enabledAuditCount, err)
	}
}

func TestExternalAdminGroupRemovalDemotesWhenRegistrationIsDisabled(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.UsersEnabled = true
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), &audit.Config{Enabled: true})
	ctx := t.Context()
	provider := identity.Provider{Type: identity.ProviderOIDC, Name: "corp", AdminGroups: []string{"server-admins"}, AutoRegister: false}
	account, err := srv.adminService.CreateExternalIdentityAccount(ctx, "demote-without-user", "demote-without-user@example.test", "Local-Password-For-Admin-123!", "admin")
	if err != nil {
		t.Fatal(err)
	}
	const subject = "demote-without-user-subject"
	link := identity.ExternalAccountLink{
		ProviderType: provider.Type, ProviderName: provider.Name, Subject: subject,
		AccountKind: "admin", AccountID: strconv.Itoa(account.ID), Groups: []string{"server-admins"}, Role: "admin",
	}
	if err := srv.identityLinks.Upsert(ctx, link); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.adminSessions.GenerateWithMetadataSource(account, "oidc:corp", "password", "", ""); err != nil {
		t.Fatal(err)
	}
	external := &identity.ExternalIdentity{Subject: subject, Username: "provider-name", Groups: []string{"employees"}}
	if _, err := srv.issueExternalSession(ctx, provider, external); !errors.Is(err, identity.ErrAccountLinkNotFound) {
		t.Fatalf("login without user registration = %v; want unknown account", err)
	}
	if external.Username != account.Username {
		t.Fatalf("demotion onboarding prefill = %q; want prior admin username %q", external.Username, account.Username)
	}
	demoted, err := srv.adminService.GetByID(ctx, account.ID)
	if err != nil || demoted.Enabled {
		t.Fatalf("admin after refused login = %#v, %v; want disabled row", demoted, err)
	}
	var sessions int
	if err := srv.db.QueryRow(ctx, "SELECT COUNT(*) FROM admin_sessions WHERE admin_id = ?", account.ID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("sessions after refused login = %d, %v; want none", sessions, err)
	}
}
