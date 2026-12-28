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
	"os"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestEmailTemplatesDefaultsOverridePreviewAndReset(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	templates, err := srv.listEmailTemplates()
	if err != nil {
		t.Fatal(err)
	}
	if len(templates) != 40 {
		t.Fatalf("template count = %d, want 40", len(templates))
	}
	for _, name := range []string{
		"user_welcome", "admin_welcome", "password_reset", "password_reset_admin", "email_verify",
		"login_alert", "security_alert", "mfa_reminder", "2fa_enabled", "2fa_disabled",
		"recovery_key_used", "recovery_keys_low", "password_changed", "token_regenerated",
		"backup_complete", "backup_failed", "ssl_expiring", "ssl_renewed", "ssl_renewal_failed",
		"scheduler_error", "disk_low", "database_error", "database_recovered", "startup", "shutdown",
		"update_available", "update_installed", "update_failed", "update_staged", "breach_notification",
		"breach_admin_alert", "maintenance_entered", "self_healing_exhausted", "maintenance_recovered", "test",
	} {
		tmpl, err := srv.loadEmailTemplate(name)
		if err != nil || tmpl.Custom || tmpl.Subject == "" || tmpl.Body == "" {
			t.Errorf("default template %q = %#v, %v", name, tmpl, err)
		}
	}
	enteredTemplate, err := srv.loadEmailTemplate("maintenance_entered")
	if err != nil {
		t.Fatal(err)
	}
	enteredSubject, enteredBody, err := renderEmailTemplate(enteredTemplate, map[string]string{
		"app_name": "TachyonCI", "reason": "database_connection", "since": "2026-12-15T12:00:00Z",
	})
	if err != nil || enteredSubject != "Maintenance Started - TachyonCI" || !strings.Contains(enteredBody, "Reason: database_connection") || !strings.Contains(enteredBody, "Since: 2026-12-15T12:00:00Z") {
		t.Fatalf("maintenance entry template rendering = %q %q, %v", enteredSubject, enteredBody, err)
	}
	exhaustedTemplate, err := srv.loadEmailTemplate("self_healing_exhausted")
	if err != nil {
		t.Fatal(err)
	}
	exhaustedSubject, exhaustedBody, err := renderEmailTemplate(exhaustedTemplate, map[string]string{
		"app_name": "TachyonCI", "reason": "database_connection", "attempts": "3", "since": "2026-12-15T12:00:00Z",
	})
	if err != nil || exhaustedSubject != "Operator Action Needed - TachyonCI" || !strings.Contains(exhaustedBody, "Reason: database_connection") || !strings.Contains(exhaustedBody, "Attempts: 3") || !strings.Contains(exhaustedBody, "Since: 2026-12-15T12:00:00Z") {
		t.Fatalf("self-healing exhausted template rendering = %q %q, %v", exhaustedSubject, exhaustedBody, err)
	}
	_, exhaustedPreview, err := srv.previewEmailTemplate("self_healing_exhausted", exhaustedTemplate.Subject, exhaustedTemplate.Body)
	if err != nil || !strings.Contains(exhaustedPreview, "Reason: database_connection") || !strings.Contains(exhaustedPreview, "Attempts: 3") {
		t.Fatalf("self-healing exhausted template preview = %q, %v", exhaustedPreview, err)
	}
	adminReset, err := srv.loadEmailTemplate("password_reset_admin")
	if err != nil {
		t.Fatal(err)
	}
	adminResetBody := strings.Join(strings.Fields(adminReset.Body), " ")
	if strings.Contains(adminReset.Body, "{ip}") || !strings.Contains(adminResetBody, "never sees the link") || !strings.Contains(adminResetBody, "ignore it to keep your current password") {
		t.Fatalf("admin password reset template violates the required privacy copy: %q", adminReset.Body)
	}

	updated, err := srv.saveEmailTemplate("password_reset", "Reset {app_name}", "To: {recipient_email}\n{reset_link}")
	if err != nil {
		t.Fatal(err)
	}
	if !updated.Custom {
		t.Fatal("saved template is not marked custom")
	}
	info, err := os.Stat(srv.emailTemplateDirectory() + "/password_reset.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("custom template mode = %04o, want 0600", info.Mode().Perm())
	}
	preview, body, err := srv.previewEmailTemplate("password_reset", updated.Subject, updated.Body)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Subject != "Reset TachyonCI test" || !strings.Contains(body, "user@example.com") || !strings.Contains(body, "https://example.test/server/auth/password/reset/sample") {
		t.Fatalf("sample preview = %#v, %q", preview, body)
	}
	activation, err := srv.loadEmailTemplate("user_activation")
	if err != nil || !activation.Account || !strings.Contains(activation.Body, "{activation_link}") {
		t.Fatalf("account activation template = %#v, %v", activation, err)
	}
	if _, _, err := srv.previewEmailTemplate("password_reset", "Subject", "{unknown_variable}"); err == nil || !strings.Contains(err.Error(), "unknown variable") {
		t.Fatalf("unknown variable error = %v", err)
	}
	if err := srv.resetEmailTemplate("password_reset"); err != nil {
		t.Fatal(err)
	}
	defaultTemplate, err := srv.loadEmailTemplate("password_reset")
	if err != nil || defaultTemplate.Custom {
		t.Fatalf("template after reset = %#v, %v", defaultTemplate, err)
	}
	if err := srv.resetEmailTemplate("../server.yml"); err == nil {
		t.Fatal("reset accepted a path traversal name")
	}
}

func TestAdminEmailTemplateAPIListEditPreviewResetAndRejectsUnknownNames(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	invoke := func(method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request = request.WithContext(admin.WithContext(context.Background(), &admin.Account{ID: 7, Username: "operator", Email: "operator@example.test"}))
		response := httptest.NewRecorder()
		srv.handleAdminEmailAPI(response, request)
		return response
	}
	base := "/api/v1/server/administration/email/templates"
	list := invoke(http.MethodGet, base, "")
	if list.Code != http.StatusOK {
		t.Fatalf("list templates = %d %s", list.Code, list.Body.String())
	}
	var envelope struct {
		Data []emailTemplate `json:"data"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &envelope); err != nil || len(envelope.Data) != 40 {
		t.Fatalf("list envelope has %d templates: %v", len(envelope.Data), err)
	}
	update := invoke(http.MethodPut, base+"/welcome", `{"subject":"Hello {app_name}","body":"To: {recipient_email}\nVisit {login_url}"}`)
	if update.Code != http.StatusOK || !strings.Contains(update.Body.String(), "custom") {
		t.Fatalf("update template = %d %s", update.Code, update.Body.String())
	}
	preview := invoke(http.MethodPost, base+"/welcome/preview", `{"subject":"Hello {app_name}","body":"Hi {recipient_username} at {recipient_email}"}`)
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "sampleuser") {
		t.Fatalf("preview template = %d %s", preview.Code, preview.Body.String())
	}
	reset := invoke(http.MethodPost, base+"/welcome/reset", `{}`)
	if reset.Code != http.StatusOK || strings.Contains(reset.Body.String(), `"custom":true`) {
		t.Fatalf("reset template = %d %s", reset.Code, reset.Body.String())
	}
	unknown := invoke(http.MethodGet, base+"/../../secrets", "")
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown template = %d, want 404", unknown.Code)
	}
	method := invoke(http.MethodDelete, base, "")
	if method.Code != http.StatusMethodNotAllowed || method.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("unsupported list method = %d Allow=%q", method.Code, method.Header().Get("Allow"))
	}
}

func TestAdminEmailTemplateTestAPISendsUnsavedTemplateToValidatedRecipient(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 7, Username: "operator", Email: "operator@example.test"}
	invoke := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/email/templates/welcome/test", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request = request.WithContext(admin.WithContext(request.Context(), account))
		response := httptest.NewRecorder()
		srv.handleAdminEmailAPI(response, request)
		return response
	}
	if response := invoke(`{"to":"not-an-email"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid recipient status = %d, want 422: %s", response.Code, response.Body.String())
	}
	if response := invoke(`{"to":"person@example.test"}`); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable SMTP status = %d, want 503: %s", response.Code, response.Body.String())
	}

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
		var data strings.Builder
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				serverErr <- readErr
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
						data.WriteString(line)
					}
				}
				if err == nil {
					message <- data.String()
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
	settings := config.EmailConfig{Configured: true, Enabled: true, SMTPHost: "127.0.0.1", SMTPPort: listener.Addr().(*net.TCPAddr).Port, SMTPTLS: "none", FromName: "TachyonCI test", FromEmail: "no-reply@example.test"}
	srv.config.Server.Email = settings
	srv.emailMailer = NewSMTPMailer(settings)
	response := invoke(`{"to":"person@example.test","subject":"Current {app_name}","body":"To {recipient_email}"}`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"sent_to":"person@example.test"`) || !strings.Contains(response.Body.String(), `"subject":"[TEST] Current TachyonCI test"`) {
		t.Fatalf("template test response = %d %s", response.Code, response.Body.String())
	}
	select {
	case received := <-message:
		for _, want := range []string{"Subject: [TEST] Current TachyonCI test", "To person@example.test"} {
			if !strings.Contains(received, want) {
				t.Errorf("delivered template email omitted %q: %s", want, received)
			}
		}
	case err := <-serverErr:
		t.Fatal(err)
	case <-time.After(3 * time.Second):
		t.Fatal("SMTP fixture did not receive the template test email")
	}
}

func TestAdminEmailTemplatesPageRendersTemplateEditor(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/email/templates?name=welcome", nil)
	request = request.WithContext(admin.WithContext(context.Background(), &admin.Account{ID: 1, Username: "operator", Email: "operator@example.test"}))
	response := httptest.NewRecorder()
	srv.handleAdminEmailTemplatesPage(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Available variables") || !strings.Contains(response.Body.String(), "This email was sent to") || !strings.Contains(response.Body.String(), `formaction="/server/administration/email/templates/welcome/test"`) {
		t.Fatalf("template editor page = %d %s", response.Code, response.Body.String())
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/administration/email/templates/welcome?lang=fr", nil)
	frenchRequest.SetPathValue("name", "welcome")
	frenchRequest = frenchRequest.WithContext(admin.WithContext(context.Background(), &admin.Account{ID: 1, Username: "operator", Email: "operator@example.test"}))
	frenchResponse := httptest.NewRecorder()
	srv.handleAdminEmailTemplatesPage(frenchResponse, frenchRequest)
	for _, text := range []string{"Modèles d’e-mail", "Modifier", "Objet", "Corps en texte brut", "Confirmer le nom du modèle"} {
		if frenchResponse.Code != http.StatusOK || !strings.Contains(frenchResponse.Body.String(), text) {
			t.Fatalf("French email template page missing %q: %d %s", text, frenchResponse.Code, frenchResponse.Body.String())
		}
	}
}

func TestAdminEmailTemplateTestPageRequiresCSRFAndUsesPostRedirectGet(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "operator", Email: "operator@example.test"}
	csrfRequest := httptest.NewRequest(http.MethodGet, "/server/administration/email/templates?name=welcome", nil)
	token := srv.GetCSRFToken(csrfRequest)
	request := httptest.NewRequest(http.MethodPost, "/server/administration/email/templates/welcome/test", strings.NewReader(url.Values{"csrf_token": {token}, "to": {"recipient@example.test"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetPathValue("name", "welcome")
	request = request.WithContext(admin.WithContext(request.Context(), account))
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	response := httptest.NewRecorder()
	srv.handleAdminEmailTemplateTestPage(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "name=welcome") || !strings.Contains(response.Header().Get("Location"), "test=smtp") {
		t.Fatalf("template test POST status=%d location=%q body=%q", response.Code, response.Header().Get("Location"), response.Body.String())
	}
}
