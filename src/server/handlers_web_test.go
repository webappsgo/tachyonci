package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestServerRootRedirectsToAboutAndRejectsMutation(t *testing.T) {
	server := &Server{}

	request := httptest.NewRequest(http.MethodGet, "/server", nil)
	recorder := httptest.NewRecorder()
	server.handleServerRoot(recorder, request)
	if recorder.Code != http.StatusMovedPermanently || recorder.Header().Get("Location") != "/server/about" {
		t.Fatalf("GET /server response = %d Location %q", recorder.Code, recorder.Header().Get("Location"))
	}

	request = httptest.NewRequest(http.MethodPost, "/server", nil)
	recorder = httptest.NewRecorder()
	server.handleServerRoot(recorder, request)
	if recorder.Code != http.StatusMethodNotAllowed || recorder.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /server response = %d Allow %q", recorder.Code, recorder.Header().Get("Allow"))
	}
}

func TestSafeLocalRedirect(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{"relative path", "/server/preferences?x=1", "/server/preferences?x=1"},
		{"empty", "", "/"},
		{"relative", "server/preferences", "/"},
		{"protocol relative", "//attacker.invalid", "/"},
		{"backslash authority", `/\\attacker.invalid`, "/"},
		{"absolute url", "https://attacker.invalid/path", "/"},
		{"newline", "/safe\r\nLocation:https://attacker.invalid", "/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := safeLocalRedirect(tc.in); got != tc.want {
				t.Fatalf("safeLocalRedirect(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestConsentStateAndPreferenceGate(t *testing.T) {
	for _, tc := range []struct {
		name        string
		value       string
		wantConsent bool
		wantPrefs   bool
	}{
		{"accepted preferences", `{"essential":true,"preferences":true,"analytics":false,"timestamp":10}`, true, true},
		{"declined preferences", `{"essential":true,"preferences":false,"analytics":false,"timestamp":10}`, true, false},
		{"missing essential", `{"essential":false,"preferences":true,"analytics":false,"timestamp":10}`, false, false},
		{"malformed", "not-json", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(tc.value)})
			if got := hasConsent(req); got != tc.wantConsent {
				t.Fatalf("hasConsent() = %t, want %t", got, tc.wantConsent)
			}
			if got := hasPreferencesConsent(req); got != tc.wantPrefs {
				t.Fatalf("hasPreferencesConsent() = %t, want %t", got, tc.wantPrefs)
			}
		})
	}
}

func TestShouldShowCookieConsent(t *testing.T) {
	for _, tc := range []struct {
		name        string
		privacy     config.PrivacyConfig
		consent     bool
		path        string
		wantVisible bool
	}{
		{name: "default public page", privacy: config.PrivacyConfig{ConsentShowUntilAcknowledged: true}, path: "/server/about", wantVisible: true},
		{name: "setting disabled", privacy: config.PrivacyConfig{}, path: "/server/about"},
		{name: "consent already recorded", privacy: config.PrivacyConfig{ConsentShowUntilAcknowledged: true}, consent: true, path: "/server/about"},
		{name: "preferences page", privacy: config.PrivacyConfig{ConsentShowUntilAcknowledged: true}, path: "/server/preferences"},
		{name: "preferences page with path prefix", privacy: config.PrivacyConfig{ConsentShowUntilAcknowledged: true}, path: "/tachyonci/server/preferences"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldShowCookieConsent(tc.privacy, tc.consent, tc.path); got != tc.wantVisible {
				t.Fatalf("shouldShowCookieConsent() = %t, want %t", got, tc.wantVisible)
			}
		})
	}
}

func TestConsentPolicyURL(t *testing.T) {
	for _, tc := range []struct {
		name    string
		value   string
		baseURL string
		want    string
	}{
		{name: "base path", value: "/server/privacy", baseURL: "/tachyonci", want: "/tachyonci/server/privacy"},
		{name: "secure external url", value: "https://privacy.example.test/policy", want: "https://privacy.example.test/policy"},
		{name: "protocol-relative url", value: "//privacy.example.test/policy"},
		{name: "insecure external url", value: "http://privacy.example.test/policy"},
		{name: "script url", value: "javascript:alert(1)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := consentPolicyURL(tc.value, tc.baseURL); got != tc.want {
				t.Fatalf("consentPolicyURL() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCookieConsentHandlerStoresChoiceAndSafeRedirect(t *testing.T) {
	server := &Server{config: &config.Config{}, csrfManager: NewCSRFManager()}
	server.config.Privacy.CookiePreferences.Enabled = true
	server.config.Privacy.CookieAnalytics.Enabled = true
	server.config.Server.Tracking.Type = "plausible"
	for _, choice := range []string{"accept", "decline"} {
		t.Run(choice, func(t *testing.T) {
			csrfRequest := httptest.NewRequest(http.MethodGet, "/", nil)
			token := server.GetCSRFToken(csrfRequest)
			form := url.Values{"csrf_token": {token}, "choice": {choice}, "return_to": {"//attacker.invalid"}}
			req := httptest.NewRequest(http.MethodPost, "/server/preferences/consent", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
			rec := httptest.NewRecorder()
			server.handleCookieConsent(rec, req)
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
				t.Fatalf("response = %d Location %q", rec.Code, rec.Header().Get("Location"))
			}
			cookies := rec.Result().Cookies()
			if len(cookies) == 0 || cookies[0].Name != "cookie_consent" {
				t.Fatalf("consent cookie missing: %+v", cookies)
			}
			decoded, err := url.PathUnescape(cookies[0].Value)
			if err != nil {
				t.Fatal(err)
			}
			var state consentState
			if err := json.Unmarshal([]byte(decoded), &state); err != nil {
				t.Fatal(err)
			}
			if !state.Essential || state.Preferences != (choice == "accept") {
				t.Fatalf("stored consent = %+v for %q", state, choice)
			}
		})
	}
}

func TestCookieConsentDoesNotStoreDisabledCategories(t *testing.T) {
	server := &Server{config: &config.Config{}, csrfManager: NewCSRFManager()}
	server.config.Server.Tracking.Type = "plausible"
	csrfRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	token := server.GetCSRFToken(csrfRequest)
	form := url.Values{"csrf_token": {token}, "choice": {"save"}, "consent_preferences": {"on"}, "consent_analytics": {"on"}}
	request := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	response := httptest.NewRecorder()
	server.handleCookieConsent(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("consent response status = %d, want %d", response.Code, http.StatusSeeOther)
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name != "cookie_consent" {
			continue
		}
		decoded, err := url.PathUnescape(cookie.Value)
		if err != nil {
			t.Fatal(err)
		}
		var state consentState
		if err := json.Unmarshal([]byte(decoded), &state); err != nil {
			t.Fatal(err)
		}
		if state.Preferences || state.Analytics {
			t.Fatalf("disabled categories were stored as granted: %+v", state)
		}
		return
	}
	t.Fatal("consent cookie was not written")
}

func TestCookieConsentHonorsGPCAndCCPAOptOut(t *testing.T) {
	server := &Server{config: &config.Config{}, csrfManager: NewCSRFManager()}
	server.config.Privacy.DataSold = true
	csrfRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	token := server.GetCSRFToken(csrfRequest)
	form := url.Values{"csrf_token": {token}, "choice": {"accept"}}
	request := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Sec-GPC", "1")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	recorder := httptest.NewRecorder()
	server.handleCookieConsent(recorder, request)
	if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("GPC response = %d, Clear-Site-Data %q", recorder.Code, recorder.Header().Get("Clear-Site-Data"))
	}
	var consent, optOut bool
	for _, cookie := range recorder.Result().Cookies() {
		switch cookie.Name {
		case "cookie_consent":
			decoded, err := url.PathUnescape(cookie.Value)
			if err != nil {
				t.Fatal(err)
			}
			var state consentState
			if err := json.Unmarshal([]byte(decoded), &state); err != nil {
				t.Fatal(err)
			}
			consent = state.Essential && !state.Preferences && !state.Analytics
		case "ccpa_opt_out":
			optOut = cookie.Value == "true"
		}
	}
	if !consent || !optOut {
		t.Fatalf("GPC did not persist opt-out state: consent=%t CCPA=%t", consent, optOut)
	}
}

func TestPrivacySignalMiddlewareAppliesGPCAcrossRequests(t *testing.T) {
	cfg := &config.Config{}
	cfg.Privacy.DataSold = true
	cfg.Server.HonorSecGPC = true
	cfg.Server.HonorDNT = true
	server := &Server{config: cfg}
	var observed bool
	handler := server.privacySignalMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observed = hasGPCOptOut(r)
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	request.Header.Set("Sec-GPC", "1")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if !observed || recorder.Code != http.StatusNoContent {
		t.Fatalf("GPC context was not propagated: observed=%t status=%d", observed, recorder.Code)
	}
	var essential, themeExpired, languageExpired, saleOptOut bool
	for _, cookie := range recorder.Result().Cookies() {
		switch cookie.Name {
		case "cookie_consent":
			decoded, err := url.PathUnescape(cookie.Value)
			if err != nil {
				t.Fatal(err)
			}
			var state consentState
			if err := json.Unmarshal([]byte(decoded), &state); err != nil {
				t.Fatal(err)
			}
			essential = state.Essential && !state.Preferences && !state.Analytics
		case "theme":
			themeExpired = cookie.MaxAge < 0
		case "lang":
			languageExpired = cookie.MaxAge < 0
		case "ccpa_opt_out":
			saleOptOut = cookie.Value == "true"
		}
	}
	if !essential || !themeExpired || !languageExpired || !saleOptOut {
		t.Fatalf("GPC cookies not applied: essential=%t theme=%t language=%t sale=%t", essential, themeExpired, languageExpired, saleOptOut)
	}
	dntRequest := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	dntRequest.Header.Set("DNT", "1")
	dntRecorder := httptest.NewRecorder()
	var dntObserved bool
	dntHandler := server.privacySignalMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dntObserved = hasDNTOptOut(r) && hasPrivacySignalOptOut(r) && !hasGPCOptOut(r)
		w.WriteHeader(http.StatusNoContent)
	}))
	dntHandler.ServeHTTP(dntRecorder, dntRequest)
	if !dntObserved {
		t.Fatal("configured DNT opt-out was not propagated")
	}
	for _, cookie := range dntRecorder.Result().Cookies() {
		if cookie.Name == "ccpa_opt_out" {
			t.Fatal("DNT must not be treated as a CCPA sale/share opt-out")
		}
	}
}

func TestThemePreferenceRequiresConsentAndCyclesTheme(t *testing.T) {
	server := &Server{config: &config.Config{}}
	for _, tc := range []struct {
		name         string
		consent      string
		current      string
		requested    string
		wantStatus   int
		wantLocation string
	}{
		{"consent required", `{"essential":true,"preferences":false}`, "dark", "light", http.StatusSeeOther, "/server/preferences?consent_required=1"},
		{"valid cycle", `{"essential":true,"preferences":true}`, "dark", "light", http.StatusSeeOther, "/"},
		{"wrong next value", `{"essential":true,"preferences":true}`, "dark", "auto", http.StatusBadRequest, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{"csrf_token": {"test-token"}, "theme": {tc.requested}}
			req := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(&http.Cookie{Name: "theme", Value: tc.current})
			req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(tc.consent)})
			rec := httptest.NewRecorder()
			server.handlePreferences(rec, req)
			if rec.Code != tc.wantStatus || rec.Header().Get("Location") != tc.wantLocation {
				t.Fatalf("response = %d Location %q", rec.Code, rec.Header().Get("Location"))
			}
			if tc.wantStatus == http.StatusSeeOther && tc.name == "valid cycle" {
				var found bool
				for _, cookie := range rec.Result().Cookies() {
					if cookie.Name == "theme" && cookie.Value == "light" {
						found = true
					}
				}
				if !found {
					t.Fatalf("theme cookie not updated: %+v", rec.Result().Cookies())
				}
			}
		})
	}
}

func TestMergePreferenceInputsAcceptsCodeAndDirectValuesOverride(t *testing.T) {
	for _, code := range []string{"theme=light&lang=en", "https://example.test/server/preferences/sync/import?theme=light&lang=en", "dGhlbWU9bGlnaHQmbGFuZz1lbg", "dGhlbWU9bGlnaHQmbGFuZz1lbg=="} {
		merged := mergePreferenceInputs(url.Values{"theme": {"dark"}, "code": {code}}, code)
		if got := merged.Get("theme"); got != "dark" {
			t.Errorf("direct theme override for %q = %q, want dark", code, got)
		}
		if got := merged.Get("lang"); got != "en" {
			t.Errorf("decoded lang for %q = %q, want en", code, got)
		}
	}
	if got := mergePreferenceInputs(url.Values{}, strings.Repeat("a", 2049)); len(got) != 0 {
		t.Fatalf("oversized code parsed as %v", got)
	}
}

func TestPreferenceSyncExportAndImportRespectConsent(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Domain = "reference.example"
	cfg.Server.URLDomains = []string{"tachyonci.example.test"}
	cfg.Server.ApplicationName = "TachyonCI"
	cfg.Server.APIVersion = "v1"
	cfg.Server.TLSEnabled = true
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{config: cfg, templateRenderer: renderer, csrfManager: NewCSRFManager()}

	request := httptest.NewRequest(http.MethodGet, "/server/preferences/sync", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	recorder := httptest.NewRecorder()
	server.handlePreferenceSync(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "http://tachyonci.example.test/server/preferences/sync/import?lang=en&amp;theme=light") || !strings.Contains(recorder.Body.String(), `<nav class="breadcrumb" aria-label="Breadcrumb"><a href="/server/preferences">← Preferences</a></nav>`) {
		t.Fatalf("export response = %d %q", recorder.Code, recorder.Body.String())
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/sync?lang=fr", nil)
	frenchRecorder := httptest.NewRecorder()
	server.handlePreferenceSync(frenchRecorder, frenchRequest)
	if frenchRecorder.Code != http.StatusOK || !strings.Contains(frenchRecorder.Body.String(), "Synchroniser les préférences") || !strings.Contains(frenchRecorder.Body.String(), "Préférences") || !strings.Contains(frenchRecorder.Body.String(), "Copier") {
		t.Fatalf("French preference sync page = %d %s", frenchRecorder.Code, frenchRecorder.Body.String())
	}

	query := url.Values{"theme": {"light"}}
	request = httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?"+query.Encode(), nil)
	recorder = httptest.NewRecorder()
	server.handlePreferenceSync(recorder, request)
	if recorder.Code != http.StatusSeeOther || !strings.Contains(recorder.Header().Get("Location"), "consent_required=1") {
		t.Fatalf("unconsented import response = %d Location %q", recorder.Code, recorder.Header().Get("Location"))
	}
	if len(recorder.Result().Cookies()) != 0 {
		t.Fatalf("unconsented import wrote cookies: %+v", recorder.Result().Cookies())
	}

	request = httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?theme=light", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true}`)})
	recorder = httptest.NewRecorder()
	server.handlePreferenceSync(recorder, request)
	if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("consented import response = %d cache %q", recorder.Code, recorder.Header().Get("Cache-Control"))
	}
	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "theme" || cookies[0].Value != "light" || cookies[0].MaxAge != 31536000 || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("import cookies = %+v", cookies)
	}
}

func TestPreferenceAPIReportsValidationAndConsent(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.APIVersion = "v1"
	server := &Server{config: cfg}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"theme":"auto"}`))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	server.handlePreferenceAPI(recorder, request)
	var response struct {
		Data preferenceResult `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusOK || !response.Data.ConsentRequired || len(response.Data.Applied) != 0 || len(response.Data.Ignored) != 1 {
		t.Fatalf("unconsented API response = %d %+v", recorder.Code, response)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"theme":"invalid"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true}`)})
	recorder = httptest.NewRecorder()
	server.handlePreferenceAPI(recorder, request)
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "VALIDATION_FAILED") {
		t.Fatalf("invalid API response = %d %s", recorder.Code, recorder.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"lang":"fr-CA"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true}`)})
	recorder = httptest.NewRecorder()
	server.handlePreferenceAPI(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"lang":"fr"`) {
		t.Fatalf("localized preference response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestPreferencesSaveAndResetUsePostRedirectAndPreserveSignIn(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.TLSEnabled = true
	cfg.Privacy.CookiePreferences.Enabled = true
	server := &Server{config: cfg}

	form := url.Values{
		"consent_form":        {"1"},
		"consent_preferences": {"on"},
		"theme":               {"light"},
		"lang":                {"fr"},
		"redirect":            {"/server/preferences?saved=1"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	server.handlePreferences(recorder, request)
	if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Location") != "/server/preferences?saved=1" {
		t.Fatalf("save response = %d Location %q", recorder.Code, recorder.Header().Get("Location"))
	}
	var consent, theme, language bool
	for _, cookie := range recorder.Result().Cookies() {
		switch cookie.Name {
		case "cookie_consent":
			decoded, _ := url.PathUnescape(cookie.Value)
			consent = strings.Contains(decoded, `"preferences":true`)
		case "theme":
			theme = cookie.Value == "light" && cookie.Secure && !cookie.HttpOnly
		case "lang":
			language = cookie.Value == "fr"
		}
	}
	if !consent || !theme || !language {
		t.Fatalf("saved cookies: consent=%t theme=%t language=%t; all=%+v", consent, theme, language, recorder.Result().Cookies())
	}

	request = httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("action=reset"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: "credential"})
	recorder = httptest.NewRecorder()
	server.handlePreferences(recorder, request)
	if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("reset response = %d Clear-Site-Data %q", recorder.Code, recorder.Header().Get("Clear-Site-Data"))
	}
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == users.AuthCookieName {
			t.Fatal("reset deleted the sign-in cookie")
		}
		if cookie.MaxAge != -1 {
			t.Fatalf("reset cookie %q MaxAge = %d", cookie.Name, cookie.MaxAge)
		}
	}
}

func TestPreferencesConsentWithdrawalClearsCachesWithoutCookies(t *testing.T) {
	server := &Server{config: &config.Config{}}
	form := url.Values{"consent_form": {"1"}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":true}`)})
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	request.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	recorder := httptest.NewRecorder()
	server.handlePreferences(recorder, request)
	if got := recorder.Header().Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Fatalf("consent withdrawal Clear-Site-Data = %q", got)
	}
	if strings.Contains(recorder.Header().Get("Clear-Site-Data"), "cookies") {
		t.Fatal("consent withdrawal must preserve the consent and session cookies")
	}
}

func TestHelpAPIUsesRegisteredPagesAndMCPConfig(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.APIVersion = "v2"
	cfg.Server.ApplicationName = "TachyonCI"
	cfg.Server.Domain = "tachyonci.example.test"
	server := &Server{config: cfg}

	helpRecorder := httptest.NewRecorder()
	server.handleServerHelpAPI(helpRecorder, httptest.NewRequest(http.MethodGet, "/api/v2/server/help", nil))
	var helpResponse struct {
		Data struct {
			Pages []struct {
				Title string `json:"title"`
				Path  string `json:"path"`
			} `json:"pages"`
		} `json:"data"`
	}
	if err := json.Unmarshal(helpRecorder.Body.Bytes(), &helpResponse); err != nil {
		t.Fatal(err)
	}
	if helpRecorder.Code != http.StatusOK || len(helpResponse.Data.Pages) != 1 || helpResponse.Data.Pages[0].Path != "/server/help/mcp" {
		t.Fatalf("help API page registry = %d %+v", helpRecorder.Code, helpResponse.Data.Pages)
	}

	mcpRecorder := httptest.NewRecorder()
	server.handleServerMCPHelpAPI(mcpRecorder, httptest.NewRequest(http.MethodGet, "/api/v2/server/help/mcp", nil))
	var mcpResponse struct {
		Data struct {
			Enabled bool     `json:"enabled"`
			URL     string   `json:"url"`
			Aliases []string `json:"aliases"`
			Auth    struct {
				Scheme   string `json:"scheme"`
				Required bool   `json:"required"`
				Cookies  bool   `json:"cookies"`
			} `json:"auth"`
			Tools   []mcpTool `json:"tools"`
			Project string    `json:"project"`
		} `json:"data"`
	}
	if err := json.Unmarshal(mcpRecorder.Body.Bytes(), &mcpResponse); err != nil {
		t.Fatal(err)
	}
	if mcpRecorder.Code != http.StatusOK || !mcpResponse.Data.Enabled || !strings.HasSuffix(mcpResponse.Data.URL, "/api/v2/server/mcp") || len(mcpResponse.Data.Aliases) != 2 || mcpResponse.Data.Auth.Scheme != "Bearer" || !mcpResponse.Data.Auth.Required || mcpResponse.Data.Auth.Cookies || len(mcpResponse.Data.Tools) == 0 || !strings.Contains(mcpResponse.Data.Project, "TachyonCI tools") {
		t.Fatalf("MCP help API response = %d %+v", mcpRecorder.Code, mcpResponse.Data)
	}
}

func TestMCPHelpPageHasRequiredSectionsAndLiveTools(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.APIVersion = "v2"
	cfg.Server.ApplicationName = "TachyonCI"
	server := &Server{config: cfg, templateRenderer: renderer, csrfManager: NewCSRFManager()}
	request := httptest.NewRequest(http.MethodGet, "/server/help/mcp", nil)
	request.Header.Set("Accept", "text/html")
	recorder := httptest.NewRecorder()
	server.handleServerMCPHelp(recorder, request)
	body := recorder.Body.String()
	for _, required := range []string{`<nav class="breadcrumb" aria-label="Breadcrumb"><a href="/server/help">← Help</a></nav>`, `class="page-lead"`, `id="overview"`, `id="endpoint"`, `id="authentication"`, `id="connect"`, `id="tools"`, `id="limits"`, `id="troubleshooting"`, `id="project"`, `tools/list`, `data-js-copy`, `class="table-wrapper"`, `projects_list`, `notifications_list`} {
		if !strings.Contains(body, required) {
			t.Errorf("MCP help page is missing %q", required)
		}
	}
	if recorder.Code != http.StatusOK {
		t.Fatalf("MCP help page status = %d, body = %s", recorder.Code, body)
	}
}

func TestAdminMCPHelpRequiresAdminAndCSRFAndSanitizesMarkdown(t *testing.T) {
	tempRoot := filepath.Join(os.TempDir(), paths.ProjectOrg)
	if err := os.MkdirAll(tempRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	configDir, err := os.MkdirTemp(tempRoot, paths.InternalName+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(configDir) })
	t.Setenv("CONFIG_DIR", configDir)
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  pages:\n    help:\n      mcp: initial\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.MCPHelp = "initial"
	csrf := NewCSRFManager()
	server := &Server{config: cfg, templateRenderer: renderer, csrfManager: csrf}

	request := httptest.NewRequest(http.MethodGet, "/server/administration/pages/help", nil)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, &users.User{ID: 4, IsAdmin: false}))
	recorder := httptest.NewRecorder()
	server.handleAdminHelpPages(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("non-admin status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
	withAdmin := func(r *http.Request) *http.Request {
		return r.WithContext(admin.WithContext(r.Context(), &admin.Account{ID: 1, Username: "administrator", Role: "superadmin", Enabled: true}))
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/administration/pages/help?lang=fr", nil)
	frenchRequest = withAdmin(frenchRequest)
	frenchPage := httptest.NewRecorder()
	server.handleAdminHelpPages(frenchPage, frenchRequest)
	if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), "Pages : Aide") || !strings.Contains(frenchPage.Body.String(), "Instructions MCP du projet") {
		t.Fatalf("French admin MCP help page = %d %s", frenchPage.Code, frenchPage.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/server/administration/pages/help", strings.NewReader("mcp_help=changed"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = withAdmin(request)
	recorder = httptest.NewRecorder()
	server.handleAdminHelpPages(recorder, request)
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "form expired") {
		t.Fatalf("missing CSRF response = %d %q", recorder.Code, recorder.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/server/administration/pages/help", strings.NewReader("mcp_help=%23+Safe%0A%0A%3Cscript%3Ealert(1)%3C%2Fscript%3E"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = withAdmin(request)
	token, err := csrf.GenerateToken(sessionID(request))
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/server/administration/pages/help", strings.NewReader(url.Values{"mcp_help": {"# Safe\n\n<script>alert(1)</script>"}, "csrf_token": {token}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = withAdmin(request)
	recorder = httptest.NewRecorder()
	server.handleAdminHelpPages(recorder, request)
	if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Location") != "/server/administration/pages/help?saved=1" {
		t.Fatalf("valid save response = %d Location %q body %q", recorder.Code, recorder.Header().Get("Location"), recorder.Body.String())
	}
	stored, err := os.ReadFile(filepath.Join(configDir, "server.d", "pages.yml"))
	if err != nil || !strings.Contains(string(stored), "# Safe") || !strings.Contains(string(stored), "<script>") {
		t.Fatalf("persisted help content = %q, error %v", stored, err)
	}
	cfg.Server.MCPHelp = "# Safe\n\n<script>alert(1)</script>"
	publicRenderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	server.templateRenderer = publicRenderer
	public := httptest.NewRecorder()
	server.handleServerMCPHelp(public, httptest.NewRequest(http.MethodGet, "/server/help/mcp", nil))
	if public.Code != http.StatusOK || strings.Contains(public.Body.String(), "<script>alert(1)</script>") || !strings.Contains(public.Body.String(), "Safe") {
		t.Fatalf("sanitized public help = %d %q", public.Code, public.Body.String())
	}
}

func TestAdminUsersPageMasksEmailsAndCannotEditAccounts(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	userService := users.NewService(db)
	account, err := userService.Register(context.Background(), &users.CreateUserRequest{Username: "page-user", Email: "user@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.ApplicationName = "TachyonCI"
	csrf := NewCSRFManager()
	server := &Server{config: cfg, userService: userService, templateRenderer: renderer, csrfManager: csrf}
	adminCtx := func(request *http.Request) *http.Request {
		return request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "administrator", Role: "superadmin", Enabled: true}))
	}

	page := httptest.NewRecorder()
	server.handleAdminUsers(page, adminCtx(httptest.NewRequest(http.MethodGet, "/server/administration/users", nil)))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "page-user") || !strings.Contains(page.Body.String(), users.MaskEmailAddress(account.Email)) || strings.Contains(page.Body.String(), account.Email) || strings.Contains(page.Body.String(), `name="password"`) || strings.Contains(page.Body.String(), `name="user_id"`) {
		t.Fatalf("admin users page = %d %q", page.Code, page.Body.String())
	}
	frenchUsersRequest := httptest.NewRequest(http.MethodGet, "/server/administration/users?lang=fr", nil)
	frenchUsersPage := httptest.NewRecorder()
	server.handleAdminUsers(frenchUsersPage, adminCtx(frenchUsersRequest))
	if frenchUsersPage.Code != http.StatusOK || !strings.Contains(frenchUsersPage.Body.String(), "Gérez les coordonnées des comptes") || !strings.Contains(frenchUsersPage.Body.String(), "E-mail (masqué)") {
		t.Fatalf("French admin users page = %d %q", frenchUsersPage.Code, frenchUsersPage.Body.String())
	}
	profileRequest := httptest.NewRequest(http.MethodGet, "/users", nil)
	profileRequest = profileRequest.WithContext(context.WithValue(profileRequest.Context(), users.UserContextKey, account))
	profile := httptest.NewRecorder()
	server.handleUserProfile(profile, profileRequest)
	if profile.Code != http.StatusOK || !strings.Contains(profile.Body.String(), "Your profile") || !strings.Contains(profile.Body.String(), "user@example.test") {
		t.Fatalf("user profile page = %d %q", profile.Code, profile.Body.String())
	}
	frenchProfileRequest := httptest.NewRequest(http.MethodGet, "/users?lang=fr", nil)
	frenchProfileRequest = frenchProfileRequest.WithContext(context.WithValue(frenchProfileRequest.Context(), users.UserContextKey, account))
	frenchProfile := httptest.NewRecorder()
	server.handleUserProfile(frenchProfile, frenchProfileRequest)
	if frenchProfile.Code != http.StatusOK || !strings.Contains(frenchProfile.Body.String(), "Gérez les détails de votre compte") || !strings.Contains(frenchProfile.Body.String(), "Enregistrer le profil") {
		t.Fatalf("French user profile page = %d %q", frenchProfile.Code, frenchProfile.Body.String())
	}
	accountSettingsRequest := httptest.NewRequest(http.MethodGet, "/users/settings?lang=fr", nil)
	accountSettingsRequest = accountSettingsRequest.WithContext(context.WithValue(accountSettingsRequest.Context(), users.UserContextKey, account))
	accountSettingsPage := httptest.NewRecorder()
	server.handleUserSettings(accountSettingsPage, accountSettingsRequest)
	if accountSettingsPage.Code != http.StatusOK || !strings.Contains(accountSettingsPage.Body.String(), "Paramètres du compte") || !strings.Contains(accountSettingsPage.Body.String(), "Nom d’affichage") {
		t.Fatalf("French account settings page = %d %q", accountSettingsPage.Code, accountSettingsPage.Body.String())
	}
	tokenPageRequest := httptest.NewRequest(http.MethodGet, "/users/tokens", nil)
	tokenPageRequest = tokenPageRequest.WithContext(context.WithValue(tokenPageRequest.Context(), users.UserContextKey, account))
	tokenPage := httptest.NewRecorder()
	server.handleUserTokens(tokenPage, tokenPageRequest)
	if tokenPage.Code != http.StatusOK || !strings.Contains(tokenPage.Body.String(), "Create a token") {
		t.Fatalf("user tokens page = %d %q", tokenPage.Code, tokenPage.Body.String())
	}
	localizedRequest := httptest.NewRequest(http.MethodGet, "/users/tokens?lang=fr", nil)
	localizedRequest = localizedRequest.WithContext(context.WithValue(localizedRequest.Context(), users.UserContextKey, account))
	localizedPage := httptest.NewRecorder()
	server.handleUserTokens(localizedPage, localizedRequest)
	if localizedPage.Code != http.StatusOK || !strings.Contains(localizedPage.Body.String(), "Créer un jeton") || strings.Contains(localizedPage.Body.String(), "Create a token") {
		t.Fatalf("French user tokens page = %d %q", localizedPage.Code, localizedPage.Body.String())
	}
	invalidMethod := httptest.NewRequest(http.MethodPut, "/users/tokens?lang=fr", nil)
	invalidMethod = invalidMethod.WithContext(context.WithValue(invalidMethod.Context(), users.UserContextKey, account))
	methodResponse := httptest.NewRecorder()
	server.handleUserTokens(methodResponse, invalidMethod)
	if methodResponse.Code != http.StatusMethodNotAllowed || !strings.Contains(methodResponse.Body.String(), "Méthode non autorisée.") {
		t.Fatalf("French unsupported-method response = %d %q", methodResponse.Code, methodResponse.Body.String())
	}
	createForm := url.Values{"name": {"from-page"}, "scope": {"read"}}
	createRequest := httptest.NewRequest(http.MethodPost, "/users/tokens", strings.NewReader(createForm.Encode()))
	csrfToken, err := csrf.GenerateToken(sessionID(createRequest))
	if err != nil {
		t.Fatal(err)
	}
	invalidForm := url.Values{"name": {"bad-scope"}, "scope": {"unknown"}, "csrf_token": {csrfToken}}
	invalidRequest := httptest.NewRequest(http.MethodPost, "/users/tokens?lang=fr", strings.NewReader(invalidForm.Encode()))
	invalidRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidRequest = invalidRequest.WithContext(context.WithValue(invalidRequest.Context(), users.UserContextKey, account))
	invalidResponse := httptest.NewRecorder()
	server.handleUserTokens(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusBadRequest || !strings.Contains(invalidResponse.Body.String(), "Vérifiez le nom, la portée et l’expiration du jeton.") {
		t.Fatalf("French token validation response = %d %q", invalidResponse.Code, invalidResponse.Body.String())
	}
	createForm.Set("csrf_token", csrfToken)
	createRequest = httptest.NewRequest(http.MethodPost, "/users/tokens", strings.NewReader(createForm.Encode()))
	createRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	createRequest = createRequest.WithContext(context.WithValue(createRequest.Context(), users.UserContextKey, account))
	createdTokenPage := httptest.NewRecorder()
	server.handleUserTokens(createdTokenPage, createRequest)
	if createdTokenPage.Code != http.StatusOK || !strings.Contains(createdTokenPage.Body.String(), "Copy your new token") || !strings.Contains(createdTokenPage.Body.String(), "usr_") {
		t.Fatalf("created user token page = %d %q", createdTokenPage.Code, createdTokenPage.Body.String())
	}
	pageTokens, err := userService.ListAPITokens(context.Background(), account.ID)
	if err != nil || len(pageTokens) != 1 {
		t.Fatalf("page-created tokens = (%+v, %v)", pageTokens, err)
	}
	tokenID := strconv.FormatInt(pageTokens[0].ID, 10)
	revokeForm := url.Values{"csrf_token": {csrfToken}}
	revokeRequest := httptest.NewRequest(http.MethodPost, "/users/tokens/"+tokenID+"/delete", strings.NewReader(revokeForm.Encode()))
	revokeRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokeRequest.SetPathValue("token_id", tokenID)
	revokeRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	revokeRequest = revokeRequest.WithContext(context.WithValue(revokeRequest.Context(), users.UserContextKey, account))
	revoked := httptest.NewRecorder()
	server.handleUserTokenDeleteForm(revoked, revokeRequest)
	if revoked.Code != http.StatusSeeOther || revoked.Header().Get("Location") != "/users/tokens?revoked=1" {
		t.Fatalf("revoke token page = %d Location %q body %q", revoked.Code, revoked.Header().Get("Location"), revoked.Body.String())
	}
	unauthenticated := httptest.NewRecorder()
	server.handleUserProfile(unauthenticated, httptest.NewRequest(http.MethodGet, "/users", nil))
	if unauthenticated.Code != http.StatusSeeOther || unauthenticated.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("anonymous profile request = %d Location %q", unauthenticated.Code, unauthenticated.Header().Get("Location"))
	}
	profilePost := httptest.NewRequest(http.MethodPost, "/users", nil)
	profileToken, err := csrf.GenerateToken(sessionID(profilePost))
	if err != nil {
		t.Fatal(err)
	}
	profileForm := url.Values{"csrf_token": {profileToken}, "email": {"profile@example.test"}}
	profilePost = httptest.NewRequest(http.MethodPost, "/users", strings.NewReader(profileForm.Encode()))
	profilePost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	profilePost = profilePost.WithContext(context.WithValue(profilePost.Context(), users.UserContextKey, account))
	profileSave := httptest.NewRecorder()
	server.handleUserProfile(profileSave, profilePost)
	if profileSave.Code != http.StatusSeeOther || profileSave.Header().Get("Location") != "/users?saved=1" {
		t.Fatalf("user profile update = %d Location %q body %q", profileSave.Code, profileSave.Header().Get("Location"), profileSave.Body.String())
	}
	profiledAccount, err := userService.GetByID(context.Background(), account.ID)
	if err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/server/administration/users", nil)
	token, err := csrf.GenerateToken(sessionID(request))
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {token}, "user_id": {strconv.Itoa(account.ID)}, "email": {"updated@example.test"}}
	request = httptest.NewRequest(http.MethodPost, "/server/administration/users", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = adminCtx(request)
	updated := httptest.NewRecorder()
	server.handleAdminUsers(updated, request)
	if updated.Code != http.StatusBadRequest {
		t.Fatalf("admin user email update = %d, want 400; body %q", updated.Code, updated.Body.String())
	}
	stored, err := userService.GetByID(context.Background(), account.ID)
	if err != nil || stored.Email != profiledAccount.Email {
		t.Fatalf("admin email update changed the account = (%+v, %v)", stored, err)
	}
	passwordForm := url.Values{"csrf_token": {token}, "user_id": {strconv.Itoa(account.ID)}, "email": {stored.Email}, "password": {"admin-imposed-password-123"}}
	passwordRequest := httptest.NewRequest(http.MethodPost, "/server/administration/users", strings.NewReader(passwordForm.Encode()))
	passwordRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	passwordRequest = adminCtx(passwordRequest)
	passwordResponse := httptest.NewRecorder()
	server.handleAdminUsers(passwordResponse, passwordRequest)
	if passwordResponse.Code != http.StatusForbidden {
		t.Fatalf("admin-imposed password update = %d, want %d", passwordResponse.Code, http.StatusForbidden)
	}
	if verified, err := userService.VerifyCurrentPassword(context.Background(), account.ID, "correct-horse-battery"); err != nil || verified == nil {
		t.Fatalf("admin password attempt changed the user's password: %v", err)
	}
}

func TestLoginPageUsesTheSharedPublicShell(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.ApplicationName = "TachyonCI"
	cfg.Server.APIVersion = "v1"
	server := &Server{config: cfg, templateRenderer: renderer, csrfManager: NewCSRFManager()}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/login", nil)
	request.Header.Set("Accept", "text/html")
	recorder := httptest.NewRecorder()
	server.renderLoginPage(recorder, request, "")
	body := recorder.Body.String()
	for _, required := range []string{`<header class="site-header">`, `<footer class="site-footer">`, `href="/" class="site-brand" aria-label="TachyonCI Home"`, `name="csrf_token"`, `name="identifier"`, `name="password"`, `noindex,nofollow`} {
		if !strings.Contains(body, required) {
			t.Errorf("login page does not contain %q", required)
		}
	}
	csrfToken := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(body)
	if len(csrfToken) != 2 || csrfToken[1] == "" {
		t.Fatal("login form did not include a generated CSRF token")
	}
	cookieHeader := strings.Join(recorder.Header().Values("Set-Cookie"), ";")
	if !strings.Contains(cookieHeader, csrfCookieName+"="+csrfToken[1]) {
		t.Fatalf("login response did not set the matching CSRF cookie (set-cookie count=%d, token matches=%t)", len(recorder.Header().Values("Set-Cookie")), strings.Contains(cookieHeader, csrfCookieName+"="))
	}
}

func TestLoginHandlerValidatesMethodsAndRendersCredentialErrors(t *testing.T) {
	server := newRouterIntegrationServerWithUsers(t, false)
	request := func(method, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/server/auth/login", strings.NewReader(body))
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		server.handleLoginPage(response, req)
		return response
	}
	if response := request(http.MethodPut, ""); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("unsupported login method = %d Allow=%q", response.Code, response.Header().Get("Allow"))
	}
	if response := request(http.MethodPost, "%"); response.Code != http.StatusBadRequest {
		t.Fatalf("malformed login form = %d %s", response.Code, response.Body.String())
	}
	account, err := server.adminService.CreatePrimary(context.Background(), server.TakeSetupTokenForConsole(), admin.CreateRequest{
		Username: "login-handler-admin", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create login test administrator: %v", err)
	}
	if err := server.adminService.CompleteSetup(context.Background()); err != nil {
		t.Fatalf("complete administrator setup: %v", err)
	}
	response := request(http.MethodPost, "username="+url.QueryEscape(account.Username)+"&password=invalid-password")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Invalid username or password.") {
		t.Fatalf("invalid credential response = %d %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPost, "identifier="+url.QueryEscape(account.Username)+"&password=correct-horse-battery")
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration" {
		t.Fatalf("valid administrator login = %d Location=%q", response.Code, response.Header().Get("Location"))
	}
	var adminCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == admin.AdminCookieName {
			adminCookie = cookie
		}
	}
	if adminCookie == nil || !adminCookie.HttpOnly || adminCookie.Value == "" {
		t.Fatalf("administrator login cookie = %#v", adminCookie)
	}
}

func TestLoginHandlerIssuesRegularUserSession(t *testing.T) {
	server := newRouterIntegrationServer(t)
	account, err := server.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "login-handler-user", Email: "login-handler@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("register login test user: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(
		"identifier="+url.QueryEscape(account.Username)+"&password=correct-horse-battery",
	))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	server.handleLoginPage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("valid user login = %d Location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var userCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == users.AuthCookieName {
			userCookie = cookie
		}
	}
	if userCookie == nil || !userCookie.HttpOnly || userCookie.Value == "" {
		t.Fatalf("user login cookie = %#v", userCookie)
	}
}

func TestPreferencesLanguageOptionsShowDetectedNativeLanguage(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.ApplicationName = "TachyonCI"
	server := &Server{config: cfg, templateRenderer: renderer, csrfManager: NewCSRFManager()}
	request := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	request.Header.Set("Accept-Language", "fr-CA,fr;q=0.9,en;q=0.8")
	recorder := httptest.NewRecorder()
	server.handlePreferences(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("preferences page = %d %q", recorder.Code, recorder.Body.String())
	}
	for _, required := range []string{`Automatic (Français)`, `value="fr" lang="fr"`} {
		if !strings.Contains(recorder.Body.String(), required) {
			t.Errorf("preferences page does not contain %q", required)
		}
	}
}
