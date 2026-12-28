package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestAdminEmailAPIReadsAndUpdatesRedactedSMTPSettings(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.Email = config.EmailConfig{
		Enabled: true, SMTPHost: "smtp.example.test", SMTPPort: 587, SMTPUsername: "mailer",
		SMTPPassword: "existing-password", SMTPTLS: "starttls", FromName: "TachyonCI",
		FromEmail: "mailer@example.test",
	}
	account := &admin.Account{ID: 7, Username: "operator", Email: "operator@example.test"}
	call := func(method, path, body string, authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		if authenticated {
			request = request.WithContext(admin.WithContext(request.Context(), account))
		}
		response := httptest.NewRecorder()
		srv.handleAdminEmailAPI(response, request)
		return response
	}

	if response := call(http.MethodGet, "/api/v1/server/administration/email", "", false); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET status = %d, want 401", response.Code)
	}
	get := call(http.MethodGet, "/api/v1/server/administration/email", "", true)
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"password_configured":true`) || !strings.Contains(get.Body.String(), `"smtp":`) || !strings.Contains(get.Body.String(), `"from":`) || strings.Contains(get.Body.String(), "existing-password") {
		t.Fatalf("GET SMTP settings = %d %s", get.Code, get.Body.String())
	}
	if response := call(http.MethodGet, "/api/v1/server/administration/email/unknown", "", true); response.Code != http.StatusNotFound {
		t.Fatalf("unknown email resource status = %d, want 404", response.Code)
	}
	if response := call(http.MethodPost, "/api/v1/server/administration/email", `{}`, true); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, PATCH" {
		t.Fatalf("unsupported settings method = %d Allow=%q", response.Code, response.Header().Get("Allow"))
	}
	if response := call(http.MethodPatch, "/api/v1/server/administration/email", `{"unknown":true}`, true); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown SMTP setting status = %d, want 422", response.Code)
	}
	if response := call(http.MethodPatch, "/api/v1/server/administration/email", `{"smtp":{"tls":"invalid"}}`, true); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid SMTP TLS mode status = %d, want 422", response.Code)
	}
	if response := call(http.MethodPatch, "/api/v1/server/administration/email", `{"smtp":{"unknown":true}}`, true); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown nested SMTP setting status = %d, want 422", response.Code)
	}
	if response := call(http.MethodPatch, "/api/v1/server/administration/email", `{"from":{"email":null}}`, true); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("null sender email status = %d, want 422", response.Code)
	}

	updated := call(http.MethodPatch, "/api/v1/server/administration/email", `{"smtp":{"host":"smtp2.example.test","port":465,"username":"mailer2","tls":"tls"},"from":{"name":"TachyonCI Ops","email":"ops@example.test"}}`, true)
	if updated.Code != http.StatusOK || strings.Contains(updated.Body.String(), "existing-password") || !strings.Contains(updated.Body.String(), `"password_configured":true`) {
		t.Fatalf("PATCH SMTP settings = %d %s", updated.Code, updated.Body.String())
	}
	if got := srv.config.Server.Email; got.SMTPHost != "smtp2.example.test" || got.ConfiguredSMTPHost != "smtp2.example.test" || got.SMTPPort != 465 || got.SMTPPassword != "existing-password" || got.Enabled {
		t.Fatalf("runtime SMTP settings after PATCH = %+v", got)
	}
	cleared := call(http.MethodPatch, "/api/v1/server/administration/email", `{"smtp":{"password":null}}`, true)
	if cleared.Code != http.StatusOK || srv.config.Server.Email.SMTPPassword != "" || strings.Contains(cleared.Body.String(), `"smtp":{"password"`) {
		t.Fatalf("explicit password clear = %d %s; runtime password configured=%t", cleared.Code, cleared.Body.String(), srv.config.Server.Email.SMTPPassword != "")
	}
	serverYAML, err := os.ReadFile(filepath.Join(os.Getenv("CONFIG_DIR"), "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), "existing-password") {
		t.Fatal("SMTP password was written to server.yml")
	}
	secretsYAML, err := os.ReadFile(filepath.Join(os.Getenv("CONFIG_DIR"), "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretsYAML), "existing-password") {
		t.Fatal("SMTP password was stored in plaintext in secrets.yml")
	}
}

func TestAdminEmailMethodErrorUsesRequestedLocale(t *testing.T) {
	request := httptest.NewRequest(http.MethodPut, "/server/administration/email?lang=fr", nil)
	response := httptest.NewRecorder()
	(&Server{}).handleAdminEmailPage(response, request)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("email page method status = %d, want %d", response.Code, http.StatusMethodNotAllowed)
	}
	if !strings.Contains(response.Body.String(), "Méthode non autorisée.") {
		t.Fatalf("email page method error is not localized: %s", response.Body.String())
	}
}

func TestAdminEmailPageUsesRequestedLocale(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.Email = config.EmailConfig{Enabled: true, SMTPHost: "smtp.example.test", SMTPPort: 587}
	account := &admin.Account{ID: 7, Username: "operator", Email: "operator@example.test"}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/email?saved=1&lang=fr", nil)
	request = request.WithContext(admin.WithContext(request.Context(), account))
	response := httptest.NewRecorder()
	srv.handleAdminEmailPage(response, request)
	for _, translated := range []string{"Paramètres de messagerie", "État de la connexion", "Configuration SMTP", "Hôte SMTP", "Paramètres SMTP enregistrés."} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), translated) {
			t.Fatalf("French email settings page missing %q: status=%d body=%s", translated, response.Code, response.Body.String())
		}
	}
	if strings.Contains(response.Body.String(), "Email settings") || strings.Contains(response.Body.String(), "SMTP host") {
		t.Fatalf("French email settings page contains untranslated English copy: %s", response.Body.String())
	}
}

func TestAdminEmailAPITestEndpointValidatesBeforeDelivery(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "operator", Email: "operator@example.test"}
	call := func(method, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "/api/v1/server/administration/email/test", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request = request.WithContext(admin.WithContext(request.Context(), account))
		response := httptest.NewRecorder()
		srv.handleAdminEmailAPI(response, request)
		return response
	}
	if response := call(http.MethodGet, "{}"); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET test endpoint = %d Allow=%q", response.Code, response.Header().Get("Allow"))
	}
	if response := call(http.MethodPost, `{"unknown":true}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown test field status = %d, want 422", response.Code)
	}
	if response := call(http.MethodPost, `{} {}`); response.Code != http.StatusBadRequest {
		t.Fatalf("trailing test request data status = %d, want 400", response.Code)
	}
	if response := call(http.MethodPost, `{"recipient":"not-an-email"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid recipient status = %d, want 422", response.Code)
	}
	account.Email = ""
	if response := call(http.MethodPost, `{}`); response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "RECIPIENT_REQUIRED") {
		t.Fatalf("missing recipient status = %d %s, want 422 RECIPIENT_REQUIRED", response.Code, response.Body.String())
	}
	account.Email = "operator@example.test"
	defaultRecipient := call(http.MethodPost, `{}`)
	if defaultRecipient.Code != http.StatusBadGateway || !strings.Contains(defaultRecipient.Body.String(), "EMAIL_DELIVERY_FAILED") {
		t.Fatalf("unconfigured SMTP delivery = %d %s, want sanitized 502", defaultRecipient.Code, defaultRecipient.Body.String())
	}
	var envelope struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(defaultRecipient.Body.Bytes(), &envelope); err != nil || envelope.Error != "EMAIL_DELIVERY_FAILED" {
		t.Fatalf("SMTP delivery error envelope = %s, %v", defaultRecipient.Body.String(), err)
	}

	srv.config.Server.Email = config.EmailConfig{
		Enabled: true, Configured: true, SMTPHost: "127.0.0.1", SMTPPort: 1,
		FromEmail: "sender@example.test", FromName: "TachyonCI",
	}
	srv.emailMailer = NewSMTPMailer(srv.config.Server.Email)
	queued := call(http.MethodPost, `{}`)
	if queued.Code != http.StatusAccepted || !strings.Contains(queued.Body.String(), `"queued":true`) || !strings.Contains(queued.Body.String(), `"recipient":"o******r@e******.test"`) || strings.Contains(queued.Body.String(), account.Email) {
		t.Fatalf("queued test email = %d %s", queued.Code, queued.Body.String())
	}
	if strings.Contains(queued.Body.String(), "SMTP") || strings.Contains(queued.Body.String(), "127.0.0.1") {
		t.Fatalf("queued response exposes SMTP details: %s", queued.Body.String())
	}
}

func TestAdminEmailPageRejectsInvalidSubmissionsAndRequiresCSRF(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 3, Username: "operator", Email: "operator@example.test"}
	if response := callAdminEmailPage(t, srv, account, http.MethodPut, "/server/administration/email", nil, "", false); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("unsupported page method = %d Allow=%q", response.Code, response.Header().Get("Allow"))
	}
	if response := callAdminEmailPage(t, srv, nil, http.MethodGet, "/server/administration/email", nil, "", false); response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated page = %d Location=%q", response.Code, response.Header().Get("Location"))
	}
	if response := callAdminEmailPage(t, srv, account, http.MethodPost, "/server/administration/email", url.Values{"action": {"save"}}, "", false); response.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF = %d, want 403", response.Code)
	}
	for _, tc := range []struct {
		name string
		form url.Values
		want string
	}{
		{name: "invalid port", form: url.Values{"action": {"save"}, "port": {"not-a-port"}}, want: "Enter valid SMTP settings."},
		{name: "invalid test recipient", form: url.Values{"action": {"test"}, "port": {"587"}, "test_recipient": {"not-an-email"}}, want: "Enter a valid test recipient email address."},
		{name: "unknown action", form: url.Values{"action": {"unknown"}, "port": {"587"}}, want: "Choose a valid action."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := callAdminEmailPage(t, srv, account, http.MethodPost, "/server/administration/email", tc.form, "", true)
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), tc.want) {
				t.Fatalf("invalid SMTP form = %d %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestAdminEmailTemplatesPageRejectsInvalidTemplateActions(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 4, Username: "operator", Email: "operator@example.test"}
	if response := callAdminEmailPage(t, srv, account, http.MethodGet, "/server/administration/email/templates?name=missing", nil, "", false); response.Code != http.StatusNotFound {
		t.Fatalf("unknown template GET = %d, want 404", response.Code)
	}
	if response := callAdminEmailPage(t, srv, account, http.MethodPost, "/server/administration/email/templates/welcome/preview", url.Values{"subject": {"Welcome"}, "body": {"{unknown}"}}, "", false); response.Code != http.StatusForbidden {
		t.Fatalf("template POST without CSRF = %d, want 403", response.Code)
	}
	if response := callAdminEmailPage(t, srv, account, http.MethodPost, "/server/administration/email/templates/welcome/test", url.Values{"to": {"operator@example.test"}}, "", false); response.Code != http.StatusForbidden {
		t.Fatalf("template test POST without CSRF = %d, want 403", response.Code)
	}
	for _, tc := range []struct {
		name       string
		path       string
		form       url.Values
		wantStatus int
		wantBody   string
		wantQuery  string
	}{
		{name: "unknown preview variable", path: "/server/administration/email/templates/welcome/preview", form: url.Values{"subject": {"Welcome"}, "body": {"{unknown}"}}, wantStatus: http.StatusBadRequest, wantBody: "unknown variable"},
		{name: "reset requires typed name", path: "/server/administration/email/templates/welcome/reset", form: url.Values{"confirm": {"wrong-name"}}, wantStatus: http.StatusBadRequest, wantBody: "Type the template name exactly"},
		{name: "test recipient validation", path: "/server/administration/email/templates/welcome/test", form: url.Values{"to": {"not-an-email"}}, wantStatus: http.StatusSeeOther, wantQuery: "test=recipient"},
		{name: "test requires SMTP", path: "/server/administration/email/templates/welcome/test", form: url.Values{"to": {"operator@example.test"}, "subject": {"Welcome"}, "body": {"Hello {recipient_email}"}}, wantStatus: http.StatusSeeOther, wantQuery: "test=smtp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := callAdminEmailPage(t, srv, account, http.MethodPost, tc.path, tc.form, "", true)
			if response.Code != tc.wantStatus || (tc.wantBody != "" && !strings.Contains(response.Body.String(), tc.wantBody)) || (tc.wantQuery != "" && !strings.Contains(response.Header().Get("Location"), tc.wantQuery)) {
				t.Fatalf("invalid template action = %d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
			}
		})
	}
}

func callAdminEmailPage(t *testing.T, srv *Server, account *admin.Account, method, path string, form url.Values, csrf string, validCSRF bool) *httptest.ResponseRecorder {
	t.Helper()
	body := ""
	if form != nil {
		if validCSRF {
			session := "email-test-session"
			token, err := srv.csrfManager.GenerateToken("admin:" + session)
			if err != nil {
				t.Fatalf("generate CSRF token: %v", err)
			}
			form.Set("csrf_token", token)
			csrf = token
		}
		body = form.Encode()
	}
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if strings.Contains(path, "/email/templates/welcome") {
		request.SetPathValue("name", "welcome")
	}
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if account != nil {
		request = request.WithContext(admin.WithContext(request.Context(), account))
		if validCSRF {
			request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "email-test-session"})
		}
	}
	if csrf != "" {
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	}
	response := httptest.NewRecorder()
	if strings.HasSuffix(path, "/email/templates/welcome/test") {
		request.SetPathValue("name", "welcome")
		srv.handleAdminEmailTemplateTestPage(response, request)
	} else if strings.Contains(path, "/email/templates") {
		srv.handleAdminEmailTemplatesPage(response, request)
	} else {
		srv.handleAdminEmailPage(response, request)
	}
	return response
}
