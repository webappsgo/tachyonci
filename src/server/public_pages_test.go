package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/captcha"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/server/metrics"
)

func newPublicPageTestServer(t *testing.T) *Server {
	t.Helper()
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatalf("NewTemplateRenderer: %v", err)
	}
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("database.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &Server{
		installationSecret:   []byte("01234567890123456789012345678901"),
		securityReviewTokens: newOneTimeTokenStore(50_000),
		contactSpam:          newContactSpamStore(),
		config: &config.Config{Server: config.ServerSettings{
			ApplicationName: "TachyonCI test",
			Mode:            "test",
			AdminPath:       "administration",
			APIVersion:      "v1",
			URLDomains:      []string{"example.com"},
			ContactPage: config.ContactPageConfig{Enabled: true, Antispam: config.ContactAntispamConfig{
				MinFillSeconds: 0, MaxAgeSeconds: 43200, ReviewMinSeconds: 0, ReviewMaxSeconds: 900,
			}},
		}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
		db:               db,
		captchaService:   captcha.NewService(db, db.GetType()),
	}
}

func TestContactFormRendersOnlyFieldsForSelectedType(t *testing.T) {
	server := newPublicPageTestServer(t)
	namePattern := regexp.MustCompile(`(?i)\bname="([a-z_]+)"`)
	requiredPattern := func(name string) *regexp.Regexp {
		return regexp.MustCompile(`(?is)<(?:input|textarea|select)\b[^>]*\bname="` + regexp.QuoteMeta(name) + `"[^>]*\brequired(?:\s|>)`)
	}
	cases := []struct {
		typeName string
		fields   []string
		required []string
	}{
		{typeName: "abuse", fields: []string{"csrf_token", "form_token", "step", "type", "name", "email", "reported_url", "reason", "subject", "message", "website", "captcha_id", "captcha_answer"}, required: []string{"name", "email", "reported_url", "reason", "subject", "message", "captcha_answer"}},
		{typeName: "dmca", fields: []string{"csrf_token", "form_token", "step", "type", "name", "email", "reported_url", "copyrighted_work", "good_faith_statement", "accuracy_statement", "signature", "subject", "message", "website", "captcha_id", "captcha_answer"}, required: []string{"name", "email", "reported_url", "copyrighted_work", "good_faith_statement", "accuracy_statement", "signature", "subject", "message", "captcha_answer"}},
		{typeName: "privacy", fields: []string{"csrf_token", "form_token", "step", "type", "name", "email", "request_kind", "subject", "message", "website", "captcha_id", "captcha_answer"}, required: []string{"name", "email", "request_kind", "subject", "message", "captcha_answer"}},
	}
	for _, tc := range cases {
		t.Run(tc.typeName, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			server.handleServerContact(recorder, httptest.NewRequest(http.MethodGet, "/server/contact?type="+tc.typeName, nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("GET contact form status = %d, body=%s", recorder.Code, recorder.Body.String())
			}
			var contactForm []string
			for _, match := range formPattern.FindAllStringSubmatch(recorder.Body.String(), -1) {
				if strings.Contains(match[1], `action="/server/contact"`) {
					contactForm = match
					break
				}
			}
			if len(contactForm) != 3 {
				t.Fatalf("expected one contact form, got %q", recorder.Body.String())
			}
			got := make(map[string]bool)
			for _, match := range namePattern.FindAllStringSubmatch(contactForm[2], -1) {
				got[match[1]] = true
			}
			want := make(map[string]bool)
			for _, name := range tc.fields {
				want[name] = true
			}
			if len(got) != len(want) {
				t.Fatalf("field names = %v, want %v", got, want)
			}
			for name := range want {
				if !got[name] {
					t.Errorf("field %q is missing; got %v", name, got)
				}
			}
			for name := range got {
				if !want[name] {
					t.Errorf("unexpected field %q for type %q", name, tc.typeName)
				}
			}
			for _, name := range tc.required {
				if !requiredPattern(name).MatchString(contactForm[2]) {
					t.Errorf("required field %q is missing its required attribute", name)
				}
			}
			if !strings.Contains(contactForm[2], `name="form_token" value="`) {
				t.Error("form token is missing")
			}
			honeypotPattern := regexp.MustCompile(`(?is)<div class="contact-honeypot" aria-hidden="true">(.*?)</div>`)
			honeypots := honeypotPattern.FindAllStringSubmatch(contactForm[2], -1)
			if len(honeypots) != 1 {
				t.Errorf("contact form has %d aria-hidden honeypots, want one", len(honeypots))
			} else {
				honeypot := honeypots[0][1]
				inputPattern := regexp.MustCompile(`(?is)<input\b[^>]*>`)
				inputs := inputPattern.FindAllString(honeypot, -1)
				if len(inputs) != 1 || !strings.Contains(honeypot, `>Leave this field empty</label>`) {
					t.Errorf("honeypot must contain its label and exactly one input: %s", honeypot)
				} else {
					input := inputs[0]
					for _, attribute := range []string{`type="text"`, `name="website"`, `tabindex="-1"`, `autocomplete="off"`} {
						if !strings.Contains(input, attribute) {
							t.Errorf("honeypot input lacks %s: %s", attribute, input)
						}
					}
					if regexp.MustCompile(`(?i)\sdisabled(?:\s|=|>)`).MatchString(input) {
						t.Errorf("honeypot input must remain submittable: %s", input)
					}
				}
			}
		})
	}
	t.Run("chooser has no form inputs", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		server.handleServerContact(recorder, httptest.NewRequest(http.MethodGet, "/server/contact", nil))
		mainPattern := regexp.MustCompile(`(?is)<main\b[^>]*>(.*?)</main>`)
		main := mainPattern.FindStringSubmatch(recorder.Body.String())
		if len(main) != 2 {
			t.Fatal("contact chooser has no main element")
		}
		if regexp.MustCompile(`(?i)<(?:input|textarea|select)\b`).MatchString(main[1]) {
			t.Fatalf("chooser unexpectedly renders an input: %s", main[1])
		}
	})
}

func TestContactFormTokenFormatAgeAndSingleUse(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.config.Server.ContactPage.Antispam = config.ContactAntispamConfig{MinFillSeconds: 3, MaxAgeSeconds: 43200}
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	token, err := server.issuePublicFormToken(httptest.NewRequest(http.MethodGet, "/server/contact?type=privacy", nil), now)
	if err != nil {
		t.Fatalf("issue contact form token: %v", err)
	}
	if len(token) > 128 || !regexp.MustCompile(`^[0-9]+\.[0-9a-f]{32}\.[0-9a-f]{64}$`).MatchString(token) {
		t.Fatalf("form token has unexpected format or length: %q", token)
	}
	if server.consumePublicFormToken(nil, token, now.Add(2*time.Second)) {
		t.Fatal("form token was accepted before min_fill_seconds")
	}
	if !server.consumePublicFormToken(nil, token, now.Add(3*time.Second)) {
		t.Fatal("form token was rejected after min_fill_seconds")
	}
	if server.consumePublicFormToken(nil, token, now.Add(4*time.Second)) {
		t.Fatal("form token replay was accepted")
	}
	forgedSuffix := "0"
	if strings.HasSuffix(token, forgedSuffix) {
		forgedSuffix = "1"
	}
	forged := token[:len(token)-1] + forgedSuffix
	if server.consumePublicFormToken(nil, forged, now.Add(4*time.Second)) {
		t.Fatal("forged form token was accepted")
	}
	expired, err := server.issuePublicFormToken(nil, now)
	if err != nil {
		t.Fatalf("issue expiring form token: %v", err)
	}
	if server.consumePublicFormToken(nil, expired, now.Add(12*time.Hour+time.Second)) {
		t.Fatal("expired form token was accepted")
	}
}

func TestContactReviewTokenBindsFieldsFlagsAndConfirmation(t *testing.T) {
	server := newPublicPageTestServer(t)
	submission := publicContactSubmission{Type: "privacy", Name: "Researcher", Email: "researcher@example.test", RequestKind: "access", Subject: "Data request", Message: "Please provide my account data"}
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	token, err := server.createPublicContactReviewToken(submission, false, now)
	if err != nil {
		t.Fatalf("create contact review token: %v", err)
	}
	if !regexp.MustCompile(`^[0-9]+\.[0-9a-f]{32}\.\.[0-9a-f]{64}$`).MatchString(token) {
		t.Fatalf("review token does not follow the published format: %q", token)
	}
	if ok, _ := server.consumePublicContactReviewToken(token, submission, false, now.Add(3*time.Second)); ok {
		t.Fatal("review token was accepted without explicit confirmation")
	}
	if ok, _ := server.consumePublicContactReviewToken(token, submission, true, now.Add(3*time.Second)); ok {
		t.Fatal("review token was reusable after a failed confirmation")
	}
	token, err = server.createPublicContactReviewToken(submission, false, now)
	if err != nil {
		t.Fatalf("create replacement contact review token: %v", err)
	}
	changed := submission
	changed.Subject = "Changed after review"
	if ok, _ := server.consumePublicContactReviewToken(token, changed, true, now.Add(3*time.Second)); ok {
		t.Fatal("review token accepted changed submission fields")
	}
	if ok, dropped := server.consumePublicContactReviewToken(token, submission, true, now.Add(3*time.Second)); !ok || dropped {
		t.Fatalf("valid review token was not accepted: valid=%t dropped=%t", ok, dropped)
	}
	if ok, _ := server.consumePublicContactReviewToken(token, submission, true, now.Add(4*time.Second)); ok {
		t.Fatal("review token replay was accepted")
	}
	dropToken, err := server.createPublicContactReviewToken(submission, true, now)
	if err != nil {
		t.Fatalf("create honeypot review token: %v", err)
	}
	if !regexp.MustCompile(`^[0-9]+\.[0-9a-f]{32}\.d\.[0-9a-f]{64}$`).MatchString(dropToken) {
		t.Fatalf("honeypot review token does not carry its drop flag: %q", dropToken)
	}
	if ok, dropped := server.consumePublicContactReviewToken(dropToken, submission, true, now.Add(3*time.Second)); !ok || !dropped {
		t.Fatalf("honeypot token did not preserve silent-drop flag: valid=%t dropped=%t", ok, dropped)
	}
}

func TestPublicInformationPagesRenderTheirPageTitles(t *testing.T) {
	server := newPublicPageTestServer(t)
	for _, tc := range []struct {
		path  string
		title string
		run   func(http.ResponseWriter, *http.Request)
	}{
		{path: "/server/about", title: "About", run: server.handleServerAbout},
		{path: "/server/privacy", title: "Privacy Policy", run: server.handleServerPrivacy},
		{path: "/server/terms", title: "Terms of Service", run: server.handleServerTerms},
		{path: "/server/dpo", title: "Data Protection Contact", run: server.handleServerDPO},
		{path: "/server/help", title: "Help &amp; Documentation", run: server.handleServerHelp},
	} {
		t.Run(tc.path, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			tc.run(recorder, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, body=%q", tc.path, recorder.Code, recorder.Body.String())
			}
			if !strings.Contains(recorder.Body.String(), tc.title) {
				t.Errorf("GET %s page is missing title %q", tc.path, tc.title)
			}
			if !strings.Contains(recorder.Body.String(), "TachyonCI test") {
				t.Errorf("GET %s did not render the configured site name", tc.path)
			}
		})
	}
}

func TestPrivacyAndTermsPagesUseRequestedLanguage(t *testing.T) {
	server := newPublicPageTestServer(t)
	for _, tc := range []struct {
		path string
		run  func(http.ResponseWriter, *http.Request)
		want string
	}{
		{path: "/server/privacy", run: server.handleServerPrivacy, want: "Informations traitées"},
		{path: "/server/terms", run: server.handleServerTerms, want: "Acceptation"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			tc.run(recorder, httptest.NewRequest(http.MethodGet, tc.path+"?lang=fr", nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, body=%q", tc.path, recorder.Code, recorder.Body.String())
			}
			if !strings.Contains(recorder.Body.String(), `<html lang="fr"`) || !strings.Contains(recorder.Body.String(), tc.want) {
				t.Errorf("GET %s did not render French page content: %q", tc.path, tc.want)
			}
		})
	}
}

func TestContactPageUsesRequestedLanguage(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.config.Server.UsersEnabled = true
	server.config.Server.RegistrationMode = "open"
	recorder := httptest.NewRecorder()
	server.handleServerContact(recorder, httptest.NewRequest(http.MethodGet, "/server/contact?lang=fr", nil))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "Signaler un problème") || !strings.Contains(recorder.Body.String(), "signalements de sécurité") || !strings.Contains(recorder.Body.String(), "Accueil") || !strings.Contains(recorder.Body.String(), "Connexion") || !strings.Contains(recorder.Body.String(), "Aller au contenu principal") {
		t.Fatalf("French contact page = %d: %s", recorder.Code, recorder.Body.String())
	}
	form := httptest.NewRecorder()
	server.handleServerContact(form, httptest.NewRequest(http.MethodGet, "/server/contact?type=abuse&lang=fr", nil))
	for _, want := range []string{"Nom (obligatoire)", "Adresse e-mail (obligatoire)", "URL signalée (obligatoire)", "Contenu illégal", "Envoyer le signalement", "Laissez ce champ vide"} {
		if form.Code != http.StatusOK || !strings.Contains(form.Body.String(), want) {
			t.Errorf("French contact form status=%d omitted %q", form.Code, want)
		}
	}
	invalid := httptest.NewRequest(http.MethodPost, "/server/contact?type=abuse&lang=fr", strings.NewReader("%"))
	invalid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidResponse := httptest.NewRecorder()
	server.handleServerContact(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusOK || !strings.Contains(invalidResponse.Body.String(), "Les données du formulaire sont invalides.") {
		t.Fatalf("French contact form error status=%d body=%s", invalidResponse.Code, invalidResponse.Body.String())
	}
}

func TestDPOPageAndAPIUsePublicContactFallbacks(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.config.Server.Contact = config.ContactConfig{
		Admin:   config.ContactRoleConfig{Email: "private-admin@example.test"},
		General: config.ContactRoleConfig{Email: "general@example.test"},
		DPO:     config.DPOContactConfig{Name: "Privacy Officer"},
	}

	page := httptest.NewRecorder()
	server.handleServerDPO(page, httptest.NewRequest(http.MethodGet, "/server/dpo", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Privacy Officer") || !strings.Contains(page.Body.String(), `mailto:general@example.test`) {
		t.Fatalf("DPO page did not render the configured public fallback: status=%d body=%s", page.Code, page.Body.String())
	}
	frenchPage := httptest.NewRecorder()
	server.handleServerDPO(frenchPage, httptest.NewRequest(http.MethodGet, "/server/dpo?lang=fr", nil))
	if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), "Contact chargé de la protection des données") || !strings.Contains(frenchPage.Body.String(), "Contact confidentialité") || !strings.Contains(frenchPage.Body.String(), "Lire les informations sur la confidentialité") {
		t.Fatalf("French DPO page = %d %s", frenchPage.Code, frenchPage.Body.String())
	}
	if strings.Contains(page.Body.String(), "private-admin@example.test") || strings.Contains(page.Body.String(), "/server/contact") {
		t.Fatalf("DPO page exposed a private address or contact form route: %s", page.Body.String())
	}

	api := httptest.NewRecorder()
	server.handleServerDPOAPI(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/dpo", nil))
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			Name       string `json:"name"`
			Email      string `json:"email"`
			PrivacyURL string `json:"privacy_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode DPO API response: %v", err)
	}
	if api.Code != http.StatusOK || !response.OK || response.Data.Name != "Privacy Officer" || response.Data.Email != "general@example.test" || response.Data.PrivacyURL != "http://example.com/server/privacy" {
		t.Fatalf("DPO API response = status %d, %+v", api.Code, response)
	}

	server.config.Server.Contact.General.Email = ""
	page = httptest.NewRecorder()
	server.handleServerDPO(page, httptest.NewRequest(http.MethodGet, "/server/dpo", nil))
	if !strings.Contains(page.Body.String(), `href="/server/security"`) || strings.Contains(page.Body.String(), "private-admin@example.test") {
		t.Fatalf("DPO page without public address did not link to security safely: %s", page.Body.String())
	}
}

func TestContactPublicAbuseFallbackDoesNotExposeAdmin(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.config.Server.Contact = config.ContactConfig{
		Admin:   config.ContactRoleConfig{Email: "private-admin@example.test"},
		General: config.ContactRoleConfig{Email: "general@example.test"},
	}

	page := httptest.NewRecorder()
	server.handleServerContact(page, httptest.NewRequest(http.MethodGet, "/server/contact", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `mailto:general@example.test`) || strings.Contains(page.Body.String(), "private-admin@example.test") {
		t.Fatalf("contact chooser recipient fallback is wrong: status=%d body=%s", page.Code, page.Body.String())
	}

	api := httptest.NewRecorder()
	server.handleServerContactAPI(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/contact", nil))
	var response struct {
		Data struct {
			AbuseEmail string `json:"abuse_email"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode contact API response: %v", err)
	}
	if api.Code != http.StatusOK || response.Data.AbuseEmail != "general@example.test" || strings.Contains(api.Body.String(), "private-admin@example.test") {
		t.Fatalf("contact API exposed wrong abuse recipient: status=%d body=%s", api.Code, api.Body.String())
	}
}

func TestContactFormRejectsMalformedAndInvalidSubmissions(t *testing.T) {
	server := newPublicPageTestServer(t)
	tests := []struct {
		name       string
		body       url.Values
		malformed  string
		wantError  string
		validToken bool
	}{
		{name: "malformed form", malformed: "type=%zz", wantError: "Invalid form data"},
		{name: "missing csrf", body: url.Values{"type": {"abuse"}}, wantError: "Invalid security token"},
		{name: "invalid report type", body: url.Values{"type": {"other"}}, wantError: "Your message could not be sent", validToken: true},
		{name: "wrong captcha", body: url.Values{"type": {"abuse"}, "name": {"Researcher"}, "email": {"researcher@example.test"}, "reported_url": {"https://example.com/server/privacy"}, "reason": {"other"}, "subject": {"Report"}, "message": {"Details"}, "captcha_answer": {"wrong"}}, wantError: "Incorrect security check", validToken: true},
		{name: "missing required field", body: url.Values{"type": {"privacy"}, "email": {"researcher@example.test"}, "subject": {"Report"}, "message": {"Details"}, "captcha_answer": {"valid"}}, wantError: "Your message could not be sent", validToken: true},
		{name: "complete report is reviewed before delivery", body: url.Values{"type": {"privacy"}, "name": {"Researcher"}, "email": {"researcher@example.test"}, "request_kind": {"access"}, "subject": {"Report"}, "message": {"Details"}, "captcha_answer": {"valid"}}, wantError: "Review your report", validToken: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.malformed
			if tc.body != nil {
				if tc.validToken {
					token, err := server.csrfManager.GenerateToken("")
					if err != nil {
						t.Fatalf("GenerateToken: %v", err)
					}
					tc.body.Set("csrf_token", token)
					formToken, err := server.issuePublicFormToken(nil, time.Now().UTC())
					if err != nil {
						t.Fatalf("issue contact form token: %v", err)
					}
					tc.body.Set("form_token", formToken)
					if answer := tc.body.Get("captcha_answer"); answer != "" {
						challenge, err := server.captchaService.Issue(context.Background(), time.Now().UTC())
						if err != nil {
							t.Fatalf("Issue captcha: %v", err)
						}
						tc.body.Set("captcha_id", challenge.ID)
						if answer == "valid" {
							parts := strings.Fields(strings.TrimSuffix(strings.TrimPrefix(challenge.Question, "What is "), "?"))
							left, leftErr := strconv.Atoi(parts[0])
							right, rightErr := strconv.Atoi(parts[2])
							if leftErr != nil || rightErr != nil {
								t.Fatalf("parse captcha question %q", challenge.Question)
							}
							result := left + right
							if parts[1] == "-" {
								result = left - right
							}
							tc.body.Set("captcha_answer", strconv.Itoa(result))
						}
					}
				}
				body = tc.body.Encode()
			}
			req := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", "http://example.com")
			if tc.validToken {
				req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: tc.body.Get("csrf_token")})
			}
			recorder := httptest.NewRecorder()
			server.handleServerContact(recorder, req)
			if recorder.Code != http.StatusOK {
				t.Fatalf("POST status = %d, body=%q", recorder.Code, recorder.Body.String())
			}
			if !strings.Contains(recorder.Body.String(), tc.wantError) {
				t.Errorf("contact response does not contain %q: %s", tc.wantError, recorder.Body.String())
			}
			if recorder.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
				t.Errorf("X-Robots-Tag = %q, want noindex, nofollow", recorder.Header().Get("X-Robots-Tag"))
			}
		})
	}
}

func TestErrorPageKeepsInternalErrorDetailsPrivate(t *testing.T) {
	server := newPublicPageTestServer(t)
	recorder := httptest.NewRecorder()
	server.handleError(recorder, httptest.NewRequest(http.MethodGet, "/missing", nil), http.StatusInternalServerError, "The page could not be loaded.", errors.New("database password leaked"))
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("error page status = %d, want %d", recorder.Code, http.StatusInternalServerError)
	}
	if !strings.Contains(recorder.Body.String(), "The page could not be loaded.") {
		t.Fatal("error page omitted the public error message")
	}
	if strings.Contains(recorder.Body.String(), "database password leaked") {
		t.Fatal("error page exposed internal error details")
	}
}

func TestErrorPageUsesRequestedLanguage(t *testing.T) {
	server := newPublicPageTestServer(t)
	recorder := httptest.NewRecorder()
	server.handleError(recorder, httptest.NewRequest(http.MethodGet, "/missing?lang=fr", nil), http.StatusNotFound, "Page introuvable.", nil)
	if recorder.Code != http.StatusNotFound || !strings.Contains(recorder.Body.String(), "Page introuvable") || !strings.Contains(recorder.Body.String(), "Que s’est-il passé") || !strings.Contains(recorder.Body.String(), "Retour à l’accueil") {
		t.Fatalf("French error page = %d: %s", recorder.Code, recorder.Body.String())
	}
}

func TestHealthPageNegotiatesJSONTextAndHTML(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	server := newPublicPageTestServer(t)
	server.db = db
	server.metricsCollector = metrics.NewCollector()
	server.startedAt = time.Now().Add(-90 * time.Second)
	server.config.StartupHealthReasons = []string{"server_token_invalid"}

	for _, tc := range []struct {
		name        string
		accept      string
		contentType string
	}{
		{name: "json", accept: "application/json", contentType: "application/json"},
		{name: "text", accept: "text/plain", contentType: "text/plain; charset=utf-8"},
		{name: "html", accept: "text/html", contentType: "text/html; charset=utf-8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
			req.Header.Set("Accept", tc.accept)
			recorder := httptest.NewRecorder()
			server.handleHealthzHTML(recorder, req)
			if recorder.Code != http.StatusOK {
				t.Fatalf("health response status = %d, body=%q", recorder.Code, recorder.Body.String())
			}
			if got := recorder.Header().Get("Content-Type"); got != tc.contentType {
				t.Errorf("Content-Type = %q, want %q", got, tc.contentType)
			}
			if tc.name == "json" {
				var got HealthResponse
				if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
					t.Fatalf("decode health response: %v", err)
				}
				if got.Checks.Database != "ok" || got.Checks.Scheduler != "ok" || got.Status != "degraded" {
					t.Errorf("health response checks/status = %#v/%q", got.Checks, got.Status)
				}
				if got.Features.GeoIP != "active" || got.Features.Cache.Fallback || got.Features.Database != nil {
					t.Errorf("local health feature fallbacks = %#v", got.Features)
				}
				if len(got.DegradedReasons) != 1 || got.DegradedReasons[0] != "server_token_invalid" {
					t.Errorf("health degraded reasons = %v", got.DegradedReasons)
				}
				if !strings.Contains(recorder.Body.String(), `"degraded_reasons":["server_token_invalid"]`) {
					t.Error("health response omitted the invalid operator-token degraded reason")
				}
				if !strings.Contains(recorder.Body.String(), `"cache":{"fallback":false}`) {
					t.Error("health response did not follow the local fallback field contract")
				}
			} else if tc.name == "html" {
				if !strings.Contains(recorder.Body.String(), "Public IP addresses") || !strings.Contains(recorder.Body.String(), "IPv4</dt><dd>Not available</dd>") || !strings.Contains(recorder.Body.String(), "Cache fallback") || !strings.Contains(recorder.Body.String(), "GeoIP</dt><dd>Active</dd>") || strings.Contains(recorder.Body.String(), "Database fallback") {
					t.Error("HTML health response did not follow the local fallback field contract")
				}
				if !strings.Contains(recorder.Body.String(), "Degraded reasons") || !strings.Contains(recorder.Body.String(), "Invalid operator token") {
					t.Error("HTML health response omitted localized degraded reasons")
				}
			} else if !strings.Contains(recorder.Body.String(), "TachyonCI test") {
				t.Error("health response omitted the configured service name")
			}
		})
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/healthz?lang=fr", nil)
	frenchRequest.Header.Set("Accept", "text/html")
	frenchResponse := httptest.NewRecorder()
	server.handleHealthzHTML(frenchResponse, frenchRequest)
	if frenchResponse.Code != http.StatusOK || !strings.Contains(frenchResponse.Body.String(), "Adresses IP publiques") || !strings.Contains(frenchResponse.Body.String(), "Indisponible") || !strings.Contains(frenchResponse.Body.String(), "Basculement du cache") || !strings.Contains(frenchResponse.Body.String(), "Motifs de dégradation") || !strings.Contains(frenchResponse.Body.String(), "Jeton opérateur invalide") || !strings.Contains(frenchResponse.Body.String(), "GeoIP</dt><dd>Actif</dd>") {
		t.Fatalf("French health page = %d %s", frenchResponse.Code, frenchResponse.Body.String())
	}
	server.SetShuttingDown(true)
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	server.handleHealthzHTML(response, request)
	var health HealthResponse
	if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode shutting-down health response: %v", err)
	}
	if response.Code != http.StatusServiceUnavailable || health.Status != "shutting_down" {
		t.Fatalf("shutting-down health = %d/%q", response.Code, health.Status)
	}
}

func TestAnnouncementDismissButtonHasLocalizedAccessibleName(t *testing.T) {
	server := newPublicPageTestServer(t)
	now := time.Now().UTC()
	server.config.Server.Announcements = config.WebAnnouncementsConfig{
		Enabled: true,
		Messages: []config.WebAnnouncement{{
			ID: "maintenance-2026-12", Type: "info", Title: "Maintenance", Message: "Restart",
			Start: now.Add(-time.Minute), End: now.Add(time.Hour), Dismissible: true,
		}},
	}
	request := httptest.NewRequest(http.MethodGet, "/?lang=fr", nil)
	response := httptest.NewRecorder()
	server.handleIndex(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "aria-label=\"Ignorer l’annonce\"") {
		t.Fatalf("French announcement accessible name = %d %s", response.Code, response.Body.String())
	}
}

func TestHealthzTextResponsesUseCanonicalRoutes(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.router = newRouteMux()
	server.metricsCollector = metrics.NewCollector()
	registerServerPageRoutes(server)
	server.registerHealthRoutes("/api/v1")

	for _, path := range []string{"/api/v1/server/healthz.txt", "/server/healthz"} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Header.Set("Accept", "text/plain")
			response := httptest.NewRecorder()
			server.router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("health text route status = %d, body=%q", response.Code, response.Body.String())
			}
			if got := response.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
				t.Fatalf("health text route Content-Type = %q", got)
			}
			if !strings.Contains(strings.ToLower(response.Body.String()), "status:") {
				t.Fatalf("health text response omitted status: %q", response.Body.String())
			}
		})
	}
}

func TestUndocumentedHealthTextSuffixesAreNotRoutes(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.router = newRouteMux()
	server.metricsCollector = metrics.NewCollector()
	registerServerPageRoutes(server)
	server.registerHealthRoutes("/api/v1")
	for _, path := range []string{"/server/healthz.txt", "/healthz.txt", "/api/healthz.txt"} {
		t.Run(path, func(t *testing.T) {
			response := httptest.NewRecorder()
			server.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
			if response.Code != http.StatusNotFound {
				t.Fatalf("undocumented health text suffix status = %d, want 404", response.Code)
			}
		})
	}
}

func TestHealthRoutesHandleHeadWithoutBodyOrStateChanges(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.config.Server.HealthzRootEnabled = true
	server.router = newRouteMux()
	server.metricsCollector = metrics.NewCollector()
	registerServerPageRoutes(server)
	server.registerHealthRoutes("/api/v1")
	for _, route := range []struct {
		path   string
		accept string
	}{
		{path: "/server/healthz", accept: "text/plain"},
		{path: "/healthz", accept: "text/plain"},
		{path: "/api/v1/server/healthz"},
		{path: "/api/v1/server/healthz.txt"},
	} {
		t.Run(route.path, func(t *testing.T) {
			getRequest := httptest.NewRequest(http.MethodGet, route.path, nil)
			headRequest := httptest.NewRequest(http.MethodHead, route.path, nil)
			if route.accept != "" {
				getRequest.Header.Set("Accept", route.accept)
				headRequest.Header.Set("Accept", route.accept)
			}
			getResponse := httptest.NewRecorder()
			headResponse := httptest.NewRecorder()
			server.router.ServeHTTP(getResponse, getRequest)
			server.router.ServeHTTP(headResponse, headRequest)
			if headResponse.Code != getResponse.Code {
				t.Fatalf("HEAD status = %d, GET status = %d", headResponse.Code, getResponse.Code)
			}
			if headResponse.Body.Len() != 0 {
				t.Fatalf("HEAD returned %d bytes", headResponse.Body.Len())
			}
			if got := headResponse.Header().Get("Content-Length"); got != strconv.Itoa(getResponse.Body.Len()) {
				t.Errorf("HEAD Content-Length = %q, want %d", got, getResponse.Body.Len())
			}
			for name, values := range getResponse.Header() {
				if name == "Content-Length" {
					continue
				}
				if !reflect.DeepEqual(headResponse.Header()[name], values) {
					t.Errorf("HEAD %s = %q, GET = %q", name, headResponse.Header()[name], values)
				}
			}
		})
	}
}

func TestHealthzRootAliasFollowsRuntimeSetting(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.router = newRouteMux()
	server.metricsCollector = metrics.NewCollector()
	server.registerHealthRoutes("/api/v1")
	rootRoute := Route{}
	for _, route := range server.routeRegistry.Routes() {
		if route.Path == "/healthz" && route.Method == http.MethodGet {
			rootRoute = route
			break
		}
	}
	if rootRoute.MountedWhen != "healthz.root.enabled" {
		t.Fatalf("root health MountedWhen = %q, want healthz.root.enabled", rootRoute.MountedWhen)
	}
	rootHealthMounted := func() bool {
		for _, route := range server.routeRegistry.MountedRoutes() {
			if route.Path == "/healthz" {
				return true
			}
		}
		return false
	}
	if rootHealthMounted() {
		t.Fatal("disabled root health alias appears in MountedRoutes")
	}
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled root health alias status = %d, want 404", response.Code)
	}
	server.config.Server.HealthzRootEnabled = true
	if !rootHealthMounted() {
		t.Fatal("enabled root health alias is absent from MountedRoutes")
	}
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("enabled root health alias status = %d, want 200", response.Code)
	}
	server.config.Server.HealthzRootEnabled = false
	if rootHealthMounted() {
		t.Fatal("disabled root health alias remains in MountedRoutes")
	}
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled root health alias after update status = %d, want 404", response.Code)
	}
}
