package server

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestServiceWorkerIsBuildStampedAndNetworkOnlyForAPI(t *testing.T) {
	recorder := httptest.NewRecorder()
	(&Server{}).handleServiceWorker(recorder, httptest.NewRequest("GET", "/sw.js", nil))
	body := recorder.Body.String()
	if recorder.Header().Get("Cache-Control") != "no-cache" || recorder.Header().Get("ETag") != `"`+buildStamp()+`"` {
		t.Fatalf("worker cache headers = %q, etag %q", recorder.Header().Get("Cache-Control"), recorder.Header().Get("ETag"))
	}
	for _, required := range []string{buildStamp(), "X-Offline-Cache", "X-Offline-Variant", "X-TACHYONCI-Offline-Navigation", "casci-cache-", "OFFLINE_VARIANT", "/__offline/current-variant", "VARIANT_KEY", "await currentVariant(c)", "rest.slice(slash)===p&&x.search===search", "startsWith('/api/')", "SKIP_WAITING", "This page could not be loaded and no cached copy is available", "deadline=Date.now()+TIMEOUT", "remaining<=0", "bounded(request(),remaining)", "self.navigator.onLine===false", "target.origin===location.origin", "target.pathname+target.search", "unavailable_heading", "color-scheme", "content=\"10\"", "href=\"'+back", "503", "504"} {
		if !strings.Contains(body, required) {
			t.Errorf("worker missing %q", required)
		}
	}
	for _, forbidden := range []string{".endsWith(p)", "new Map()", "variants.get(", "attempt<2"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("worker must not use non-persistent or suffix-only offline state: %q", forbidden)
		}
	}
}

func TestHeadTemplateUsesTranslatedOfflineMetadata(t *testing.T) {
	head, err := templatesFS.ReadFile("template/partial/head.tmpl")
	if err != nil {
		t.Fatalf("read shared head template: %v", err)
	}
	for _, key := range []string{"title", "heading", "message", "unavailable_title", "unavailable_heading", "unavailable_message", "reload"} {
		if !strings.Contains(string(head), `{{t .Lang "offline.`+key+`"}}`) {
			t.Errorf("shared head template is missing translated offline.%s metadata", key)
		}
	}
	if !strings.Contains(string(head), `<meta name="offline-variant" content="{{.OfflineVariant}}">`) {
		t.Error("shared head template is missing the offline variant metadata")
	}
	for _, key := range []string{"update_unsaved", "update_reload"} {
		if !strings.Contains(string(head), `data-translation="pwa.`+key+`"`) {
			t.Errorf("shared head template is missing translated pwa.%s metadata", key)
		}
	}
}

func TestPublicOfflineEligibilityExcludesPrivateAndFormPages(t *testing.T) {
	for _, path := range []string{"/", "/server/about", "/server/privacy", "/server/terms", "/server/help"} {
		req := httptest.NewRequest("GET", path, nil)
		if !eligiblePublicPage(req) {
			t.Errorf("expected public offline page: %s", path)
		}
	}
	for _, path := range []string{"/server/auth/login", "/server/preferences", "/server/contact", "/server/administration", "/api/v1/projects"} {
		req := httptest.NewRequest("GET", path, nil)
		if eligiblePublicPage(req) {
			t.Errorf("private/form page eligible for offline cache: %s", path)
		}
	}
	private := httptest.NewRequest("GET", "/", nil)
	private.AddCookie(&http.Cookie{Name: "owner_token", Value: "secret"})
	if !hasPrivateCookie(private) {
		t.Fatal("owner token cookie was not recognized")
	}
}

func TestLegacyOfflineNavigationHeaderRemainsAccepted(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set(legacyOfflineNavigationHeader, "1")
	if !isPageNavigation(request) {
		t.Fatal("legacy offline-navigation header was not accepted during service-worker transition")
	}
}

func TestOfflineStringsAreTranslatedForEverySupportedLocale(t *testing.T) {
	for _, locale := range i18n.SupportedLocales() {
		for _, key := range []string{"offline.title", "offline.heading", "offline.message", "offline.unavailable_title", "offline.unavailable_heading", "offline.unavailable_message", "offline.reload", "pwa.update_unsaved", "pwa.update_reload", "update.available", "update.now", "update.later", "help_content.install_title", "help_content.install_action", "help_content.install_firefox_desktop", "preferences_content.ccpa_opt_out"} {
			if value := i18n.T(locale.Language, key); value == "" || value == key {
				t.Errorf("locale %s has no translation for %s", locale.Language, key)
			}
		}
	}
}

func TestBuildLifecycleAddsBuildStampAndPurgesOnlyChangedPublicNavigation(t *testing.T) {
	server := &Server{}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Vary", "Accept-Encoding")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<main>public page</main>"))
	})
	handler := server.buildLifecycleMiddleware(next)

	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	request.Header.Set("Sec-Fetch-Dest", "document")
	request.AddCookie(&http.Cookie{Name: buildCookieName, Value: "older-build"})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "shared-header-form-token"})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Header().Get("X-Build") != buildStamp() {
		t.Fatalf("X-Build = %q, want %q", recorder.Header().Get("X-Build"), buildStamp())
	}
	if recorder.Header().Get("X-Offline-Cache") != "public" {
		t.Fatalf("public navigation X-Offline-Cache = %q", recorder.Header().Get("X-Offline-Cache"))
	}
	if got, want := recorder.Header().Get("X-Offline-Variant"), "dark.en.unknown"; got != want {
		t.Fatalf("public navigation X-Offline-Variant = %q, want %q", got, want)
	}
	for _, required := range []string{"Cookie", "Accept-Language", "Accept-Encoding"} {
		if !headerHasVary(recorder.Header(), required) {
			t.Errorf("public navigation Vary is missing %q: %v", required, recorder.Header().Values("Vary"))
		}
	}
	if recorder.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("build mismatch Clear-Site-Data = %q", recorder.Header().Get("Clear-Site-Data"))
	}
	legacyCookieExpired := false
	for _, value := range recorder.Header().Values("Set-Cookie") {
		if strings.HasPrefix(value, legacyBuildCookieName+"=") && strings.Contains(value, "Max-Age=0") {
			legacyCookieExpired = true
		}
	}
	if !legacyCookieExpired {
		t.Fatalf("legacy build cookie was not expired: %v", recorder.Header().Values("Set-Cookie"))
	}
	if strings.Contains(recorder.Header().Get("Clear-Site-Data"), "cookies") {
		t.Fatal("build mismatch purge must preserve session and preference cookies")
	}

	request = httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	request.Header.Set("Sec-Fetch-Dest", "document")
	request.AddCookie(&http.Cookie{Name: buildCookieName, Value: "older-build"})
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Header().Get("X-Build") != buildStamp() || recorder.Header().Get("X-Offline-Cache") != "" || recorder.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("private navigation headers = %v", recorder.Header())
	}

	request = httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("Sec-Fetch-Mode", "cors")
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Header().Get("X-Offline-Cache") != "" || headerHasVary(recorder.Header(), "Cookie") || headerHasVary(recorder.Header(), "Accept-Language") {
		t.Fatalf("non-navigation response received offline-cache headers: %v", recorder.Header())
	}

	request = httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set(offlineNavigationHeader, "1")
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Header().Get("X-Offline-Cache") != "public" {
		t.Fatalf("service-worker forwarded page navigation did not receive offline-cache headers: %v", recorder.Header())
	}
}

func TestOfflineVariantUsesRenderedThemeLanguageAndConsent(t *testing.T) {
	themes := []string{"dark", "light", "auto"}
	for _, locale := range i18n.SupportedLocales() {
		for _, theme := range themes {
			for consentMask := 0; consentMask < 8; consentMask++ {
				request := httptest.NewRequest(http.MethodGet, "/server/about?lang="+locale.Language, nil)
				consent := consentState{
					Essential:   consentMask&1 != 0,
					Preferences: consentMask&2 != 0,
					Analytics:   consentMask&4 != 0,
					Timestamp:   123,
				}
				encoded, err := json.Marshal(consent)
				if err != nil {
					t.Fatalf("marshal consent variant: %v", err)
				}
				request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded))})
				request.AddCookie(&http.Cookie{Name: "theme", Value: theme})
				want := theme + "." + locale.Language + ".e" + strconv.Itoa(consentMask&1) + "p" + strconv.Itoa((consentMask>>1)&1) + "a" + strconv.Itoa((consentMask>>2)&1)
				if got := offlineVariant(theme, locale.Language, request); got != want {
					t.Errorf("offlineVariant(%q, %q, consent %03b) = %q, want %q", theme, locale.Language, consentMask, got, want)
				}
			}
		}
	}
	for _, cookie := range []string{"", "not-json", "%zz"} {
		request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
		if cookie != "" {
			request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: cookie})
		}
		if got, want := offlineVariant("dark", "en", request), "dark.en.unknown"; got != want {
			t.Errorf("offlineVariant with consent %q = %q, want %q", cookie, got, want)
		}
	}
}

func headerHasVary(header http.Header, name string) bool {
	for _, value := range header.Values("Vary") {
		for _, existing := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(existing), name) {
				return true
			}
		}
	}
	return false
}

func TestAppScriptKeepsCredentialsOutOfBrowserStorage(t *testing.T) {
	app, err := fs.ReadFile(staticRoot, "js/app.js")
	if err != nil {
		t.Fatalf("read embedded app.js: %v", err)
	}
	for _, forbidden := range []string{"localStorage.getItem('auth_token')", "localStorage.setItem('auth_token'", "setAuthToken", "getAuthToken"} {
		if strings.Contains(string(app), forbidden) {
			t.Errorf("app.js contains forbidden browser credential storage %q", forbidden)
		}
	}
	for _, required := range []string{"AbortController", "30000", "X-Build", "tachyonci_recovered", "offline-reload", "base-url", "`${basePath()}/api/`", "navigator.serviceWorker.register(`${root}/sw.js?", "const update = () => registration.update().catch(() => {});", "document.addEventListener('visibilitychange'", "window.addEventListener('online', update)", "window.setInterval(update, 60 * 60 * 1000)", "document.querySelector('[data-install-action]')", "window.addEventListener('beforeinstallprompt'", "document.querySelectorAll('#cookie-consent form')", "[data-js-cookie-preferences]", "showModal()", "new FormData(form)", "showUpdateNotification", "isInstalledApp()", "labels.updateAvailable", "labels.updateNow", "labels.updateLater", "translations['pwa.update_reload']", "window.setTimeout(recoverStuckPage, 10000)", "Promise.allSettled", "registrations.map(registration => registration.unregister())", "document.body.replaceChildren()", "navigator.serviceWorker.addEventListener('controllerchange'", "acceptedWorkerUpdate", "workerUpdateTimeout = window.setTimeout(reloadAfterWorkerUpdate, 5000)", "}).catch(reloadAfterWorkerUpdate)", "if (!isInstalledApp())", "registration.waiting.postMessage({ type: 'SKIP_WAITING' })", "window.location.reload()"} {
		if !strings.Contains(string(app), required) {
			t.Errorf("app.js is missing required update recovery behavior %q", required)
		}
	}
	for _, forbidden := range []string{"function showInstallPrompt", "className = 'pwa-install", "translations['pwa.install_button']", "navigator.userAgent", "document.querySelectorAll('#cookie-preferences')"} {
		if strings.Contains(string(app), forbidden) {
			t.Errorf("app.js contains forbidden automatic install-promotion behavior %q", forbidden)
		}
	}
}

func TestAppScriptPreservesSubmitWidthWithAllowedCustomProperty(t *testing.T) {
	app, err := fs.ReadFile(staticRoot, "js/app.js")
	if err != nil {
		t.Fatalf("read embedded app.js: %v", err)
	}
	script := string(app)
	for _, required := range []string{
		"button.style.getPropertyValue('--btn-hold-width')",
		"button.style.setProperty('--btn-hold-width'",
		"button.style.removeProperty('--btn-hold-width')",
	} {
		if !strings.Contains(script, required) {
			t.Errorf("app.js is missing submit-width custom-property behavior %q", required)
		}
	}
	if strings.Contains(script, "button.style.minWidth") {
		t.Fatal("app.js must not write the min-width style property directly")
	}
}

func TestUpdateAppStartsFallbackBeforeServiceWorkerReady(t *testing.T) {
	app, err := fs.ReadFile(staticRoot, "js/app.js")
	if err != nil {
		t.Fatalf("read embedded app.js: %v", err)
	}
	updateStart := strings.Index(string(app), "function updateApp() {")
	if updateStart < 0 {
		t.Fatal("app.js is missing updateApp")
	}
	update := string(app[updateStart:])
	timer := strings.Index(update, "workerUpdateTimeout = window.setTimeout(reloadAfterWorkerUpdate, 5000)")
	ready := strings.Index(update, "navigator.serviceWorker.ready.then(registration => {")
	if timer < 0 || ready < 0 || timer > ready {
		t.Fatal("updateApp must start its five-second fallback before awaiting serviceWorker.ready")
	}
	if !strings.Contains(update, "if (acceptedWorkerUpdate) return;") {
		t.Fatal("updateApp must not reset its fallback after the user accepts an update")
	}
	if !strings.Contains(update[ready:], "}).catch(reloadAfterWorkerUpdate)") {
		t.Fatal("updateApp must reload when serviceWorker.ready rejects")
	}
}

func TestAppScriptMigratesOfflineStringsCacheName(t *testing.T) {
	app, err := fs.ReadFile(staticRoot, "js/app.js")
	if err != nil {
		t.Fatalf("read embedded app.js: %v", err)
	}
	for _, required := range []string{"tachyonci-offline-strings", "casci-offline-strings"} {
		if !strings.Contains(string(app), required) {
			t.Errorf("app.js is missing offline cache migration name %q", required)
		}
	}
}

func TestManifestReferencesInstallableEmbeddedIcons(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{ApplicationName: "TachyonCI"}}}
	recorder := httptest.NewRecorder()
	srv.handleManifest(recorder, httptest.NewRequest(http.MethodGet, "/manifest.json", nil))
	var manifest struct {
		Icons []struct {
			Src     string `json:"src"`
			Sizes   string `json:"sizes"`
			Purpose string `json:"purpose"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	want := map[string]bool{
		"16x16": false, "32x32": false, "72x72": false, "96x96": false,
		"128x128": false, "144x144": false, "152x152": false, "180x180": false,
		"192x192": false, "384x384": false, "512x512": false,
	}
	maskable := map[string]bool{"192x192": false, "512x512": false}
	for _, icon := range manifest.Icons {
		if _, ok := want[icon.Sizes]; ok {
			want[icon.Sizes] = true
		}
		if icon.Purpose == "maskable" {
			if _, ok := maskable[icon.Sizes]; ok {
				maskable[icon.Sizes] = true
			}
		}
		asset := strings.TrimPrefix(strings.SplitN(icon.Src, "?", 2)[0], "/static/")
		if _, err := fs.Stat(staticRoot, asset); err != nil {
			t.Errorf("manifest icon %q is missing from embedded assets: %v", icon.Src, err)
		}
	}
	for size, found := range want {
		if !found {
			t.Errorf("manifest is missing %s icon", size)
		}
	}
	for size, found := range maskable {
		if !found {
			t.Errorf("manifest is missing its maskable %s icon", size)
		}
	}
}

func TestManifestAndServiceWorkerHonorBaseURL(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{ApplicationName: "TachyonCI", BaseURL: "/tachyonci"}}}
	manifestResponse := httptest.NewRecorder()
	srv.handleManifest(manifestResponse, httptest.NewRequest(http.MethodGet, "/manifest.json", nil))
	var manifest struct {
		StartURL string `json:"start_url"`
		Scope    string `json:"scope"`
		Icons    []struct {
			Src string `json:"src"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(manifestResponse.Body.Bytes(), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.StartURL != "/tachyonci/?source=pwa" || manifest.Scope != "/tachyonci/" {
		t.Fatalf("manifest paths = (%q, %q)", manifest.StartURL, manifest.Scope)
	}
	for _, icon := range manifest.Icons {
		if !strings.HasPrefix(icon.Src, "/tachyonci/static/") {
			t.Errorf("manifest icon path is not prefixed: %q", icon.Src)
		}
	}

	workerResponse := httptest.NewRecorder()
	srv.handleServiceWorker(workerResponse, httptest.NewRequest(http.MethodGet, "/sw.js", nil))
	if got := workerResponse.Header().Get("Service-Worker-Allowed"); got != "/tachyonci/" {
		t.Fatalf("Service-Worker-Allowed = %q", got)
	}
	for _, want := range []string{`BASE="/tachyonci"`, `/tachyonci/static/js/app.js`, `startsWith('/api/')`} {
		if !strings.Contains(workerResponse.Body.String(), want) {
			t.Errorf("service worker is missing prefixed behavior %q", want)
		}
	}
}

func TestFaviconServesEmbeddedIconForGetAndHead(t *testing.T) {
	srv := &Server{}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		recorder := httptest.NewRecorder()
		srv.handleFavicon(recorder, httptest.NewRequest(method, "/favicon.ico", nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s status = %d", method, recorder.Code)
		}
		if got := recorder.Header().Get("Content-Type"); got != "image/vnd.microsoft.icon" && got != "image/x-icon" {
			t.Fatalf("%s Content-Type = %q", method, got)
		}
		if method == http.MethodGet && recorder.Body.Len() == 0 {
			t.Fatal("GET returned an empty favicon")
		}
		if method == http.MethodHead && recorder.Body.Len() != 0 {
			t.Fatal("HEAD returned a response body")
		}
	}
}
