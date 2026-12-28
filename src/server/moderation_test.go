package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestModerationRoleAndSessionRevocation(t *testing.T) {
	server := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := server.userService.Register(ctx, &users.CreateUserRequest{Username: "moderated-user", Email: "moderated@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	adminAccount := &admin.Account{ID: 1, Username: "moderator", Role: "superadmin", Enabled: true}
	request := httptest.NewRequest(http.MethodPut, "/api/v1/server/administration/moderation/users/"+strconv.Itoa(user.ID)+"/role", strings.NewReader(`{"role":"moderator"}`))
	request.SetPathValue("id", strconv.Itoa(user.ID))
	request = request.WithContext(admin.WithContext(request.Context(), adminAccount))
	response := httptest.NewRecorder()
	server.handleModerationUserRoleAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("role update = %d %s", response.Code, response.Body.String())
	}
	updated, err := server.userService.GetByID(ctx, user.ID)
	if err != nil || updated.Role != "moderator" {
		t.Fatalf("updated role = %+v, error = %v", updated, err)
	}

	token, err := server.authManager.GenerateToken(user)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := server.authManager.ValidateToken(token)
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+strconv.Itoa(user.ID)+"/sessions/revoke", nil)
	request.SetPathValue("id", strconv.Itoa(user.ID))
	request = request.WithContext(admin.WithContext(request.Context(), adminAccount))
	response = httptest.NewRecorder()
	server.handleModerationSessionsRevokeAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("session revoke = %d %s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data struct {
			Revoked int `json:"revoked"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || envelope.Data.Revoked != 1 {
		t.Fatalf("session revoke response = %s, error = %v", response.Body.String(), err)
	}
	if _, err := server.authManager.ValidateToken(token); err == nil {
		t.Fatalf("revoked session %s remained valid", claims.ID)
	}
}

func TestModerationDisableAndEnableControlsLoginAndRevokesSessions(t *testing.T) {
	server := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := server.userService.Register(ctx, &users.CreateUserRequest{Username: "disabled-user", Email: "disabled@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := server.authManager.GenerateToken(user)
	if err != nil {
		t.Fatal(err)
	}
	namedToken, err := server.userService.CreateAPIToken(ctx, user.ID, users.CreateAPITokenRequest{Name: "moderation-test", Scope: "global"})
	if err != nil {
		t.Fatal(err)
	}
	adminAccount := &admin.Account{ID: 1, Username: "moderator", Role: "superadmin", Enabled: true}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+strconv.Itoa(user.ID)+"/disable", nil)
	request.SetPathValue("id", strconv.Itoa(user.ID))
	request = request.WithContext(admin.WithContext(request.Context(), adminAccount))
	response := httptest.NewRecorder()
	server.handleModerationUserStatusAPI(response, request, "disabled")
	if response.Code != http.StatusOK {
		t.Fatalf("disable user = %d %s", response.Code, response.Body.String())
	}
	if _, err := server.authManager.ValidateToken(token); err == nil {
		t.Fatal("disabled user session remained valid")
	}
	if _, _, err := server.userService.ResolveAPIToken(ctx, namedToken.Token); err == nil {
		t.Fatal("disabled user's named API token remained valid")
	}
	if _, err := server.userService.GetByUsername(ctx, user.Username); err == nil {
		t.Fatal("disabled user remained available for login lookup")
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+strconv.Itoa(user.ID)+"/enable", nil)
	request.SetPathValue("id", strconv.Itoa(user.ID))
	request = request.WithContext(admin.WithContext(request.Context(), adminAccount))
	response = httptest.NewRecorder()
	server.handleModerationUserStatusAPI(response, request, "active")
	if response.Code != http.StatusOK {
		t.Fatalf("enable user = %d %s", response.Code, response.Body.String())
	}
	if _, err := server.userService.GetByUsername(ctx, user.Username); err != nil {
		t.Fatalf("enabled user lookup: %v", err)
	}
}

func TestModerationEnableKeepsUnverifiedUserPending(t *testing.T) {
	server := newRouterIntegrationServer(t)
	user, err := server.userService.Register(context.Background(), &users.CreateUserRequest{Username: "pending-user", Email: "pending-user@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	server.config.Server.Email.Enabled = true
	server.config.Server.RequireEmailVerification = true
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+strconv.Itoa(user.ID)+"/enable", nil)
	request.SetPathValue("id", strconv.Itoa(user.ID))
	request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "moderator", Enabled: true}))
	response := httptest.NewRecorder()
	server.handleModerationUserStatusAPI(response, request, "active")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"pending_verification"`) {
		t.Fatalf("enable unverified user = %d %s", response.Code, response.Body.String())
	}
	if _, err := server.userService.GetByUsername(context.Background(), user.Username); err == nil {
		t.Fatal("unverified account became available for login")
	}
}

func TestModerationDeleteRequiresExactConfirmationAndSoftDeletes(t *testing.T) {
	server := newRouterIntegrationServer(t)
	ctx := context.Background()
	user, err := server.userService.Register(ctx, &users.CreateUserRequest{Username: "delete-me", Email: "delete-me@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := server.authManager.GenerateToken(user)
	if err != nil {
		t.Fatal(err)
	}
	adminAccount := &admin.Account{ID: 1, Username: "moderator", Role: "superadmin", Enabled: true}
	newRequest := func(body string) *http.Request {
		request := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/moderation/users/"+strconv.Itoa(user.ID), strings.NewReader(body))
		request.SetPathValue("id", strconv.Itoa(user.ID))
		return request.WithContext(admin.WithContext(request.Context(), adminAccount))
	}
	invalid := httptest.NewRecorder()
	server.handleModerationUserDeleteAPI(invalid, newRequest(`{"confirm":true,"username":"wrong","reason":"support requested removal"}`))
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid delete confirmation = %d %s", invalid.Code, invalid.Body.String())
	}
	response := httptest.NewRecorder()
	server.handleModerationUserDeleteAPI(response, newRequest(`{"confirm":true,"username":"delete-me","reason":"support requested removal"}`))
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"status":"deleted"`) || !strings.Contains(response.Body.String(), `"purge_after"`) {
		t.Fatalf("soft delete = %d %s", response.Code, response.Body.String())
	}
	if _, err := server.authManager.ValidateToken(token); err == nil {
		t.Fatal("soft-deleted user token remained valid")
	}
	if _, err := server.userService.GetByUsername(ctx, user.Username); err == nil {
		t.Fatal("soft-deleted user remained available for login")
	}
	retained, err := server.userService.GetByID(ctx, user.ID)
	if err != nil || retained.Username != user.Username {
		t.Fatalf("soft-deleted user record should remain available for moderation: user=%+v error=%v", retained, err)
	}
}

func TestAdminModerationDisableNoJavaScriptForm(t *testing.T) {
	server := newRouterIntegrationServer(t)
	user, err := server.userService.Register(context.Background(), &users.CreateUserRequest{Username: "nojs-disable", Email: "nojs-disable@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := server.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {token}, "action": {"disable"}}
	path := "/server/administration/moderation/users/" + strconv.Itoa(user.ID)
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetPathValue("id", strconv.Itoa(user.ID))
	request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "moderator", Enabled: true}))
	response := httptest.NewRecorder()
	server.handleAdminModerationUserPage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != path+"?saved=disable" {
		t.Fatalf("no-JavaScript disable action = %d location %q body %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if _, err := server.userService.GetByUsername(context.Background(), user.Username); err == nil {
		t.Fatal("no-JavaScript disable action left account available for login")
	}
}

func TestAdminModerationDeleteNoJavaScriptForm(t *testing.T) {
	server := newRouterIntegrationServer(t)
	user, err := server.userService.Register(context.Background(), &users.CreateUserRequest{Username: "nojs-delete", Email: "nojs-delete@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := server.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {token}, "action": {"delete"}, "username": {user.Username}, "reason": {"support requested deletion"},
	}
	path := "/server/administration/moderation/users/" + strconv.Itoa(user.ID)
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetPathValue("id", strconv.Itoa(user.ID))
	request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "moderator", Enabled: true}))
	response := httptest.NewRecorder()
	server.handleAdminModerationUserPage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != path+"?saved=delete" {
		t.Fatalf("no-JavaScript delete action = %d location %q body %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	deleted, err := server.userService.GetByID(context.Background(), user.ID)
	if err != nil || deleted.Username != user.Username {
		t.Fatalf("soft-deleted user should remain for retention period: user=%+v error=%v", deleted, err)
	}
}

func TestAdminModerationUserPageMasksEmailAndRendersNoScriptActions(t *testing.T) {
	server := newRouterIntegrationServer(t)
	settings := config.EmailConfig{Enabled: true, Configured: true, SMTPHost: "127.0.0.1", SMTPPort: 25, SMTPTLS: "none"}
	server.config.Server.Email = settings
	server.emailMailer = NewSMTPMailer(settings)
	user, err := server.userService.Register(context.Background(), &users.CreateUserRequest{Username: "private-user", Email: "private-user@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/moderation/users/"+strconv.Itoa(user.ID), nil)
	request.SetPathValue("id", strconv.Itoa(user.ID))
	request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "moderator", Enabled: true}))
	response := httptest.NewRecorder()
	server.handleAdminModerationUserPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("moderation page = %d %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{"private-user", "Revoke all sessions", "Save role", "Send password reset", "name=\"csrf_token\""} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("moderation page does not contain %q", expected)
		}
	}
	if strings.Contains(response.Body.String(), user.Email) {
		t.Fatal("moderation page exposed the full email address")
	}
	if count := strings.Count(response.Body.String(), `class="admin-nav-item" aria-current="page"`); count != 1 {
		t.Fatalf("moderation page current admin navigation links = %d, want 1", count)
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/administration/moderation/users/"+strconv.Itoa(user.ID)+"?lang=fr", nil)
	frenchRequest.SetPathValue("id", strconv.Itoa(user.ID))
	frenchRequest = frenchRequest.WithContext(admin.WithContext(frenchRequest.Context(), &admin.Account{ID: 1, Username: "moderator", Enabled: true}))
	frenchPage := httptest.NewRecorder()
	server.handleAdminModerationUserPage(frenchPage, frenchRequest)
	for _, expected := range []string{`<html lang="fr"`, "Modérer private-user", "Révoquer toutes les sessions", "Aucune session de connexion active."} {
		if !strings.Contains(frenchPage.Body.String(), expected) {
			t.Errorf("French moderation page does not contain %q", expected)
		}
	}
	confirmation := httptest.NewRequest(http.MethodGet, "/server/administration/moderation/users/"+strconv.Itoa(user.ID)+"?confirm=password_reset", nil)
	confirmation.SetPathValue("id", strconv.Itoa(user.ID))
	confirmation = confirmation.WithContext(admin.WithContext(confirmation.Context(), &admin.Account{ID: 1, Username: "moderator", Enabled: true}))
	confirmedPage := httptest.NewRecorder()
	server.handleAdminModerationUserPage(confirmedPage, confirmation)
	for _, expected := range []string{"Confirm and send reset link", "Reason (required for the audit log)", users.MaskEmailAddress(user.Email)} {
		if !strings.Contains(confirmedPage.Body.String(), expected) {
			t.Errorf("reset confirmation page does not contain %q", expected)
		}
	}
	if strings.Contains(confirmedPage.Body.String(), "password/reset/") || strings.Contains(confirmedPage.Body.String(), user.Email) {
		t.Fatal("password reset confirmation exposed an unmasked address or reset link")
	}
}

func TestModerationPasswordResetAPIRequiresValidReasonAndVerifiedEmail(t *testing.T) {
	server := newRouterIntegrationServer(t)
	user, err := server.userService.Register(context.Background(), &users.CreateUserRequest{Username: "api-reset-user", Email: "api-reset@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	adminAccount := &admin.Account{ID: 1, Username: "moderator", Enabled: true}
	request := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+strconv.Itoa(user.ID)+"/password-reset", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.SetPathValue("id", strconv.Itoa(user.ID))
		r = r.WithContext(admin.WithContext(r.Context(), adminAccount))
		response := httptest.NewRecorder()
		server.handleModerationUserPasswordResetAPI(response, r)
		return response
	}
	if response := request(`{"reason":"short"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("short reason status = %d, body=%s", response.Code, response.Body.String())
	}
	frenchRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+strconv.Itoa(user.ID)+"/password-reset?lang=fr", strings.NewReader(`{"reason":"short"}`))
	frenchRequest.SetPathValue("id", strconv.Itoa(user.ID))
	frenchRequest = frenchRequest.WithContext(admin.WithContext(frenchRequest.Context(), adminAccount))
	frenchResponse := httptest.NewRecorder()
	server.handleModerationUserPasswordResetAPI(frenchResponse, frenchRequest)
	if frenchResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(frenchResponse.Body.String(), "La demande est invalide.") {
		t.Fatalf("French invalid password reset = %d %s", frenchResponse.Code, frenchResponse.Body.String())
	}
	if response := request(`{"reason":"Support ticket 1234"}`); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "EMAIL_NOT_VERIFIED") {
		t.Fatalf("unverified account status = %d, body=%s", response.Code, response.Body.String())
	}
}

func TestModerationMFADisableConfirmsAuditsRevokesAndEmails(t *testing.T) {
	server := newRouterIntegrationServer(t)
	settings, delivered := moderationTestSMTP(t)
	server.config.Server.Email = settings
	server.emailMailer = NewSMTPMailer(settings)
	server.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(server.db), &audit.Config{Enabled: true})
	ctx := context.Background()
	account, err := server.userService.Register(ctx, &users.CreateUserRequest{Username: "mfa-reset-user", Email: "mfa-reset@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Unix()
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO totp_secrets (user_type, user_id, secret, state, created_at) VALUES ('user', ?, ?, 'active', ?)`, []any{account.ID, "enc:v1:test", now}},
		{`INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('user', ?, ?, ?, 'active', NULL, ?)`, []any{account.ID, "set-1", "mfa-reset-recovery-hash", now}},
		{`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, state, created_at) VALUES (?, ?, 'user', ?, ?, ?, 'active', ?)`, []any{"mfa-reset-passkey", "mfa-reset-credential", account.ID, "Security key", "public-key", now}},
		{`INSERT INTO user_sessions (id, token_hash, user_id, created_at, expires_at, last_active) VALUES (?, ?, ?, ?, ?, ?)`, []any{"mfa-reset-session", strings.Repeat("b", 64), account.ID, now, now + 3600, now}},
	} {
		if _, err := server.db.Exec(ctx, statement.query, statement.args...); err != nil {
			t.Fatalf("seed user MFA state: %v", err)
		}
	}
	moderator := &admin.Account{ID: 1, Username: "moderator", Enabled: true}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+strconv.Itoa(account.ID)+"/2fa/disable", strings.NewReader(`{"confirm":true,"username":"mfa-reset-user","reason":"Verified caller identity by support ticket 1234"}`))
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("id", strconv.Itoa(account.ID))
	request = request.WithContext(admin.WithContext(request.Context(), moderator))
	response := httptest.NewRecorder()
	server.handleModerationUserMFADisableAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"mfa_enabled":false`) {
		t.Fatalf("moderation MFA disable = %d %s", response.Code, response.Body.String())
	}
	select {
	case message := <-delivered:
		if !strings.Contains(message, "Two-Factor Authentication Disabled") || !strings.Contains(message, "admin") || !strings.Contains(message, account.Email) {
			t.Fatalf("moderation MFA notification omitted required details: %s", message)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("moderation MFA notification was not delivered")
	}
	status, err := server.userTOTPService.GetSecurityStatus(ctx, account.ID)
	if err != nil || status.TOTPEnabled || len(status.Passkeys) != 1 || status.RecoveryKeysRemaining != 0 {
		t.Fatalf("MFA state after admin reset = (%+v, %v)", status, err)
	}
	var activeSessions, auditEvents int
	if err := server.db.QueryRow(ctx, `SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND expires_at > ?`, account.ID, now).Scan(&activeSessions); err != nil || activeSessions != 0 {
		t.Fatalf("active sessions after MFA reset = (%d, %v), want zero", activeSessions, err)
	}
	if err := server.db.QueryRow(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = ? AND resource_id = ?`, "user.mfa_disabled", account.ID).Scan(&auditEvents); err != nil || auditEvents != 1 {
		t.Fatalf("MFA reset audit events = (%d, %v), want one", auditEvents, err)
	}
}

func TestModerationMFADisableRequiresExactConfirmationAndExistingMFA(t *testing.T) {
	server := newRouterIntegrationServer(t)
	settings, _ := moderationTestSMTP(t)
	server.config.Server.Email = settings
	server.emailMailer = NewSMTPMailer(settings)
	account, err := server.userService.Register(context.Background(), &users.CreateUserRequest{Username: "mfa-disabled-user", Email: "mfa-disabled@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	call := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+strconv.Itoa(account.ID)+"/2fa/disable", strings.NewReader(body))
		request.SetPathValue("id", strconv.Itoa(account.ID))
		request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "moderator", Enabled: true}))
		response := httptest.NewRecorder()
		server.handleModerationUserMFADisableAPI(response, request)
		return response
	}
	if response := call(`{"confirm":true,"username":"wrong","reason":"Support ticket 1234 verified"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("wrong username confirmation = %d %s", response.Code, response.Body.String())
	}
	if response := call(`{"confirm":true,"username":"mfa-disabled-user","reason":"Support ticket 1234 verified"}`); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "MFA_NOT_ENABLED") {
		t.Fatalf("reset without MFA = %d %s", response.Code, response.Body.String())
	}
}

func moderationTestSMTP(t *testing.T) (config.EmailConfig, <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	delivered := make(chan string, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		reader := bufio.NewReader(connection)
		_, _ = fmt.Fprint(connection, "220 local.test ESMTP\r\n")
		var message strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			command := strings.TrimRight(line, "\r\n")
			switch {
			case strings.HasPrefix(command, "EHLO "):
				_, err = fmt.Fprint(connection, "250-local.test\r\n250 OK\r\n")
			case strings.HasPrefix(command, "MAIL FROM:") || strings.HasPrefix(command, "RCPT TO:"):
				_, err = fmt.Fprint(connection, "250 OK\r\n")
			case command == "DATA":
				_, err = fmt.Fprint(connection, "354 send content\r\n")
				if err == nil {
					for {
						line, err = reader.ReadString('\n')
						if err != nil || line == ".\r\n" {
							break
						}
						message.WriteString(line)
					}
				}
				if err == nil {
					delivered <- message.String()
					_, err = fmt.Fprint(connection, "250 queued\r\n")
				}
			case command == "QUIT":
				_, _ = fmt.Fprint(connection, "221 bye\r\n")
				return
			default:
				_, err = fmt.Fprint(connection, "250 OK\r\n")
			}
			if err != nil {
				return
			}
		}
	}()
	settings := config.EmailConfig{
		Enabled: true, Configured: true, SMTPHost: "127.0.0.1",
		SMTPPort: listener.Addr().(*net.TCPAddr).Port, SMTPTLS: "none",
		FromName: "TachyonCI test", FromEmail: "no-reply@example.test",
	}
	return settings, delivered
}

func TestAdminModerationPasswordResetRequiresReasonAuditsAndEmailsOnlyUser(t *testing.T) {
	server := newRouterIntegrationServer(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	message := make(chan string, 1)
	serverErr := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer func() { _ = connection.Close() }()
		reader := bufio.NewReader(connection)
		if _, err := fmt.Fprint(connection, "220 local.test ESMTP\r\n"); err != nil {
			serverErr <- err
			return
		}
		var body strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				serverErr <- err
				return
			}
			command := strings.TrimRight(line, "\r\n")
			switch {
			case strings.HasPrefix(command, "EHLO "):
				_, err = fmt.Fprint(connection, "250-local.test\r\n250 OK\r\n")
			case strings.HasPrefix(command, "MAIL FROM:") || strings.HasPrefix(command, "RCPT TO:"):
				_, err = fmt.Fprint(connection, "250 OK\r\n")
			case command == "DATA":
				_, err = fmt.Fprint(connection, "354 send content\r\n")
				if err == nil {
					for {
						line, err = reader.ReadString('\n')
						if err != nil || line == ".\r\n" {
							break
						}
						body.WriteString(line)
					}
				}
				if err == nil {
					message <- body.String()
					_, err = fmt.Fprint(connection, "250 queued\r\n")
				}
			case command == "QUIT":
				_, err = fmt.Fprint(connection, "221 bye\r\n")
				if err == nil {
					return
				}
			default:
				_, err = fmt.Fprint(connection, "250 OK\r\n")
			}
			if err != nil {
				serverErr <- err
				return
			}
		}
	}()
	settings := config.EmailConfig{
		Enabled: true, Configured: true, SMTPHost: "127.0.0.1",
		SMTPPort: listener.Addr().(*net.TCPAddr).Port, SMTPTLS: "none",
		FromName: "TachyonCI test", FromEmail: "no-reply@example.test",
	}
	server.config.Server.Email = settings
	server.config.Server.TLSEnabled = true
	server.config.Server.URLDomains = []string{"tachyonci.test"}
	server.refreshURLResolver()
	server.emailMailer = NewSMTPMailer(settings)
	server.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(server.db), &audit.Config{Enabled: true})
	user, err := server.userService.Register(context.Background(), &users.CreateUserRequest{Username: "reset-user", Email: "reset-user@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	verificationToken, err := server.authLifecycle.CreateEmailVerificationToken(context.Background(), user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.authLifecycle.VerifyEmail(context.Background(), verificationToken); err != nil {
		t.Fatal(err)
	}
	path := "/server/administration/moderation/users/" + strconv.Itoa(user.ID)
	adminAccount := &admin.Account{ID: 1, Username: "moderator", Enabled: true}
	newRequest := func(reason string) *http.Request {
		request := httptest.NewRequest(http.MethodPost, "https://tachyonci.test"+path, nil)
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "test-admin-session"})
		token, err := server.csrfManager.GenerateToken(sessionID(request))
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{"csrf_token": {token}, "action": {"password_reset"}, "confirm": {"password_reset"}, "reason": {reason}}
		request = httptest.NewRequest(http.MethodPost, "https://tachyonci.test"+path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "test-admin-session"})
		request.SetPathValue("id", strconv.Itoa(user.ID))
		return request.WithContext(admin.WithContext(request.Context(), adminAccount))
	}
	unconfirmedRequest := newRequest("User requested via support ticket 1234")
	if err := unconfirmedRequest.ParseForm(); err != nil {
		t.Fatal(err)
	}
	unconfirmedRequest.Form.Del("confirm")
	unconfirmedRequest.PostForm.Del("confirm")
	unconfirmed := httptest.NewRecorder()
	server.handleAdminModerationUserPage(unconfirmed, unconfirmedRequest)
	if unconfirmed.Code != http.StatusBadRequest || !strings.Contains(unconfirmed.Body.String(), "The request is invalid.") {
		t.Fatalf("unconfirmed password reset = %d %q", unconfirmed.Code, unconfirmed.Body.String())
	}

	invalid := httptest.NewRecorder()
	server.handleAdminModerationUserPage(invalid, newRequest("no"))
	if invalid.Code != http.StatusBadRequest || !strings.Contains(invalid.Body.String(), "The request is invalid.") {
		t.Fatalf("missing reset reason response = %d %s", invalid.Code, invalid.Body.String())
	}
	valid := httptest.NewRecorder()
	server.handleAdminModerationUserPage(valid, newRequest("User requested via support ticket 1234"))
	if valid.Code != http.StatusSeeOther || valid.Header().Get("Location") != path+"?saved=password_reset" || strings.Contains(valid.Body.String(), "password/reset/") {
		t.Fatalf("password reset action = %d Location=%q body=%q", valid.Code, valid.Header().Get("Location"), valid.Body.String())
	}
	select {
	case delivered := <-message:
		if !strings.Contains(delivered, "reset-user@example.test") || !strings.Contains(delivered, "administrator requested a password reset") || !strings.Contains(delivered, "https://tachyonci.test/server/auth/password/reset/") || !strings.Contains(delivered, "1 hour") {
			t.Fatalf("password reset email does not match the flow: %s", delivered)
		}
	case err := <-serverErr:
		t.Fatal(err)
	case <-time.After(3 * time.Second):
		t.Fatal("SMTP fixture did not receive the password reset email")
	}
	events, err := server.auditService.Query(context.Background(), &audit.AuditFilter{Action: "admin.user_password_reset_requested", Limit: 10})
	if err != nil || len(events) != 1 || !strings.Contains(events[0].Details, "support ticket 1234") || events[0].ResourceID != int64(user.ID) {
		t.Fatalf("admin reset audit events = %+v, error = %v", events, err)
	}
	requests, err := server.auditService.Query(context.Background(), &audit.AuditFilter{Action: "user.password_reset_requested", Limit: 10})
	if err != nil || len(requests) != 1 || requests[0].UserID != 0 || requests[0].Username != "" || requests[0].IPAddress == "" {
		t.Fatalf("privacy-safe reset request events = %+v, error = %v", requests, err)
	}
}
