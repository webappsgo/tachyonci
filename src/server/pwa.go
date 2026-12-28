package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

const buildCookieName = "tachyonci_build"
const legacyBuildCookieName = "casci_build"
const offlineNavigationHeader = "X-TACHYONCI-Offline-Navigation"
const legacyOfflineNavigationHeader = "X-CASCI-Offline-Navigation"

func buildStamp() string {
	commit := config.CommitID()
	if len(commit) > 7 {
		commit = commit[:7]
	}
	if commit == "" {
		commit = "unknown"
	}
	version := config.Version()
	if version == "" {
		version = "0.0.0"
	}
	return version + "-" + commit
}

func (s *Server) buildLifecycleMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		stamp := buildStamp()
		w.Header().Set("X-Build", stamp)
		w.Header().Set("ETag", `"`+stamp+`"`)
		if isPageNavigation(r) {
			http.SetCookie(w, &http.Cookie{Name: legacyBuildCookieName, Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0), Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode})
			if cookie, err := r.Cookie(buildCookieName); err == nil && cookie.Value != stamp && eligiblePublicPage(r) {
				w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
			}
			secure := s.requestCookieSecure(r)
			http.SetCookie(w, &http.Cookie{Name: buildCookieName, Value: stamp, Path: "/", MaxAge: 31536000, Secure: secure, SameSite: http.SameSiteLaxMode})
		}
		publicPath := eligiblePublicPage(r)
		navigation := isPageNavigation(r)
		privateCookie := hasPrivateCookie(r)
		if !publicPath || !navigation || privateCookie {
			next.ServeHTTP(w, r)
			return
		}
		capture := httptest.NewRecorder()
		next.ServeHTTP(capture, r)
		addVaryHeaders(capture.Header(), "Cookie", "Accept-Language")
		if capture.Code >= 200 && capture.Code < 300 && capture.Header().Get("Location") == "" && strings.HasPrefix(capture.Header().Get("Content-Type"), "text/html") {
			capture.Header().Set("X-Offline-Cache", "public")
			capture.Header().Set("X-Offline-Variant", s.offlineVariantForRequest(r))
		}
		for key, values := range capture.Header() {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		w.WriteHeader(capture.Code)
		_, _ = io.Copy(w, bytes.NewReader(capture.Body.Bytes()))
	})
}

func addVaryHeaders(header http.Header, required ...string) {
	for _, name := range required {
		found := false
		for _, value := range header.Values("Vary") {
			for _, existing := range strings.Split(value, ",") {
				if strings.EqualFold(strings.TrimSpace(existing), name) {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			header.Add("Vary", name)
		}
	}
}

func isPageNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet || strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/static/") {
		return false
	}
	if r.Header.Get(offlineNavigationHeader) == "1" || r.Header.Get(legacyOfflineNavigationHeader) == "1" {
		return strings.Contains(r.Header.Get("Accept"), "text/html")
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" && mode != "navigate" {
		return false
	}
	if dest := r.Header.Get("Sec-Fetch-Dest"); dest != "" && dest != "document" {
		return false
	}
	return true
}

func eligiblePublicPage(r *http.Request) bool {
	if r.URL.Path == "/" {
		return true
	}
	switch r.URL.Path {
	case "/server/about", "/server/privacy", "/server/terms", "/server/security", "/server/help", "/server/healthz":
		return true
	default:
		return false
	}
}

func hasPrivateCookie(r *http.Request) bool {
	for _, c := range r.Cookies() {
		if c.Name == csrfCookieName {
			continue
		}
		name := strings.ToLower(c.Name)
		if name == "auth_token" || name == "session" || strings.Contains(name, "session") || strings.Contains(name, "owner") || strings.Contains(name, "token") {
			return true
		}
	}
	return false
}

func offlineVariant(theme, language string, r *http.Request) string {
	consent := "unknown"
	if cookie, err := r.Cookie("cookie_consent"); err == nil {
		decoded, decodeErr := url.PathUnescape(cookie.Value)
		var state consentState
		if decodeErr == nil && json.Unmarshal([]byte(decoded), &state) == nil {
			consent = fmt.Sprintf("e%dp%da%d", boolDigit(state.Essential), boolDigit(state.Preferences), boolDigit(state.Analytics))
		}
	}
	return theme + "." + language + "." + consent
}

func (s *Server) offlineVariantForRequest(r *http.Request) string {
	theme := "dark"
	if s.config != nil && s.config.Server.UI.Theme != "" {
		theme = s.config.Server.UI.Theme
	}
	if hasPreferencesConsent(r) {
		if cookie, err := r.Cookie("theme"); err == nil {
			switch cookie.Value {
			case "dark", "light", "auto":
				theme = cookie.Value
			}
		}
	}
	return offlineVariant(theme, i18n.Normalize(requestPageLanguage(r)), r)
}

func boolDigit(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (s *Server) staticHandler() http.Handler {
	files := http.StripPrefix("/static/", http.FileServer(http.FS(staticRoot)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		if r.URL.Query().Get("v") == buildStamp() {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("ETag", `"`+buildStamp()+`"`)
		}
		files.ServeHTTP(w, r)
	})
}

func (s *Server) handleFavicon(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	data, err := staticFS.ReadFile("static/images/favicon.ico")
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.favicon_unavailable")
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	http.ServeContent(w, r, "favicon.ico", time.Time{}, bytes.NewReader(data))
}

func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", `"`+buildStamp()+`"`)
	w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
	if r.Method == http.MethodHead {
		return
	}
	name := s.config.Server.ApplicationName
	if name == "" {
		name = "TachyonCI"
	}
	baseURL := baseURLFromRequest(r, configuredBaseURL(s))
	manifest := map[string]any{"name": name, "short_name": name, "description": resolveBrandingText(s.config.Server.Tagline, s.config.Server.TaglineTranslations, requestPageLanguage(r)), "start_url": prefixedPath(baseURL, "/?source=pwa"), "scope": prefixedPath(baseURL, "/"), "display": "standalone", "orientation": "any", "background_color": "#171923", "theme_color": "#000000", "categories": []string{"utilities"}, "icons": []map[string]string{
		{"src": prefixedPath(baseURL, stampedAsset("icons/favicon-16.png", buildStamp())), "sizes": "16x16", "type": "image/png"},
		{"src": prefixedPath(baseURL, stampedAsset("icons/favicon-32.png", buildStamp())), "sizes": "32x32", "type": "image/png"},
		{"src": prefixedPath(baseURL, stampedAsset("icons/icon-72.png", buildStamp())), "sizes": "72x72", "type": "image/png"},
		{"src": prefixedPath(baseURL, stampedAsset("icons/icon-96.png", buildStamp())), "sizes": "96x96", "type": "image/png"},
		{"src": prefixedPath(baseURL, stampedAsset("icons/icon-128.png", buildStamp())), "sizes": "128x128", "type": "image/png"},
		{"src": prefixedPath(baseURL, stampedAsset("icons/icon-144.png", buildStamp())), "sizes": "144x144", "type": "image/png"},
		{"src": prefixedPath(baseURL, stampedAsset("icons/icon-152.png", buildStamp())), "sizes": "152x152", "type": "image/png"},
		{"src": prefixedPath(baseURL, stampedAsset("icons/icon-180.png", buildStamp())), "sizes": "180x180", "type": "image/png"},
		{"src": prefixedPath(baseURL, stampedAsset("icons/icon-192.png", buildStamp())), "sizes": "192x192", "type": "image/png", "purpose": "any"},
		{"src": prefixedPath(baseURL, stampedAsset("icons/icon-192-maskable.png", buildStamp())), "sizes": "192x192", "type": "image/png", "purpose": "maskable"},
		{"src": prefixedPath(baseURL, stampedAsset("icons/icon-384.png", buildStamp())), "sizes": "384x384", "type": "image/png"},
		{"src": prefixedPath(baseURL, stampedAsset("icons/icon-512.png", buildStamp())), "sizes": "512x512", "type": "image/png", "purpose": "any"},
		{"src": prefixedPath(baseURL, stampedAsset("icons/icon-maskable-512.png", buildStamp())), "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
	}}
	_ = json.NewEncoder(w).Encode(manifest)
}

func (s *Server) handleServiceWorker(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	stamp := buildStamp()
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", `"`+stamp+`"`)
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	baseURL := baseURLFromRequest(r, configuredBaseURL(s))
	w.Header().Set("Service-Worker-Allowed", prefixedPath(baseURL, "/"))
	if r.Method == http.MethodHead {
		return
	}
	app := "tachyonci"
	worker := fmt.Sprintf(`const VERSION=%q, BASE=%q, CACHE=%q, STRINGS=%q, PRECACHE=[%q,%q,%q,%q,%q,%q,%q,%q,%q];
const ROOT=BASE==='/'?'':BASE;
const TIMEOUT=8000;
const VARIANT_KEY=new URL(ROOT+'/__offline/current-variant',location.origin);
const validVariant=v=>/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(v);
const offlineKey=(variant,p,search)=>new URL(ROOT+'/__offline/'+variant+p+search,location.origin);
self.addEventListener('install',e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(PRECACHE))));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>(k.startsWith(%q+'-cache-')||k.startsWith('casci-cache-')||k==='casci-offline-strings')&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
async function currentVariant(cache){const stored=await cache.match(VARIANT_KEY);return stored?await stored.text():''}
async function deleteOfflineCopies(cache,p,search){const prefix=ROOT+'/__offline/';for(const key of await cache.keys()){const x=new URL(key.url);if(!x.pathname.startsWith(prefix))continue;const rest=x.pathname.slice(prefix.length),slash=rest.indexOf('/');if(slash>0&&rest.slice(slash)===p&&x.search===search)await cache.delete(key)}}
self.addEventListener('message',e=>{const d=e.data||{};if(d.type==='SKIP_WAITING')self.skipWaiting();if(d.type==='OFFLINE_VARIANT'&&e.source&&validVariant(d.variant||''))e.waitUntil(caches.open(CACHE).then(c=>c.put(VARIANT_KEY,new Response(d.variant))))});
function offline(url){const esc=x=>String(x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));let back='/';try{const target=new URL(url||location.href,location.origin);if(target.origin===location.origin)back=esc(target.pathname+target.search)}catch(_){}return caches.open(STRINGS).then(c=>c.match(ROOT+'/offline-strings.json')).then(async r=>{let s={lang:'en',dir:'ltr',title:'Offline',heading:'You are offline',message:'This page could not be loaded and no cached copy is available.',unavailable_title:'Unavailable',unavailable_heading:'This page could not be loaded',unavailable_message:'The site did not respond. It may be restarting; this page tries again automatically.',reload:'Reload'};try{if(r)s=Object.assign(s,await r.json())}catch(_){}const isOffline=self.navigator.onLine===false,title=isOffline?s.title:s.unavailable_title,heading=isOffline?s.heading:s.unavailable_heading,message=isOffline?s.message:s.unavailable_message;return new Response('<!doctype html><html lang="'+esc(s.lang)+'" dir="'+esc(s.dir)+'"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><meta http-equiv="refresh" content="10"><title>'+esc(title)+'</title></head><body><main><h1>'+esc(heading)+'</h1><p>'+esc(message)+'</p><p><a href="'+back+'">'+esc(s.reload)+'</a></p></main></body></html>',{status:503,statusText:'Service Unavailable',headers:{'Content-Type':'text/html; charset=utf-8'}})}).catch(()=>new Response('<!doctype html><html><head><meta charset="utf-8"><meta name="color-scheme" content="dark light"><meta http-equiv="refresh" content="10"><title>Offline</title></head><body><main><h1>Unable to load the site</h1><a href="'+back+'">Try again</a></main></body></html>',{status:503,statusText:'Service Unavailable',headers:{'Content-Type':'text/html; charset=utf-8'}}))}
function bounded(p,ms=TIMEOUT){return Promise.race([p,new Promise((_,reject)=>setTimeout(()=>reject(Error('timeout')),ms))])}
async function fetchNavigation(q){const deadline=Date.now()+TIMEOUT,request=()=>fetch(new Request(q,{mode:'same-origin',headers:new Headers([...q.headers,['X-TACHYONCI-Offline-Navigation','1']])}));try{return await bounded(request(),deadline-Date.now())}catch(error){const remaining=deadline-Date.now();if(remaining<=0)throw error;return bounded(request(),remaining)}}
self.addEventListener('fetch',e=>{const q=e.request,u=new URL(q.url),p=ROOT&&u.pathname.startsWith(ROOT+'/')?u.pathname.slice(ROOT.length):u.pathname;if(q.method!=='GET'||u.origin!==location.origin||p.startsWith('/api/'))return;if(q.mode==='navigate'){e.respondWith(fetchNavigation(q).then(async r=>{const c=await caches.open(CACHE),v=r.headers.get('X-Offline-Variant')||'';if(r.ok&&!r.redirected&&r.headers.get('X-Offline-Cache')==='public'&&validVariant(v)){try{await c.put(offlineKey(v,p,u.search),r.clone())}catch(_){}}else{try{await deleteOfflineCopies(c,p,u.search)}catch(_){}}return r}).catch(async()=>{const c=await caches.open(CACHE),v=await currentVariant(c);return(v&&await c.match(offlineKey(v,p,u.search)))||await offline(q.url)}).catch(()=>offline(q.url)));return}if(p.startsWith('/static/'))e.respondWith(caches.match(q).then(r=>r||fetch(q).then(n=>{if(n.ok&&!n.redirected)caches.open(CACHE).then(c=>c.put(q,n.clone()));return n})).catch(()=>new Response('',{status:504})).then(r=>r||new Response('',{status:504})));});
	`, stamp, baseURL, app+"-cache-"+stamp, app+"-offline-strings", prefixedPath(baseURL, "/static/js/app.js")+"?v="+stamp, prefixedPath(baseURL, "/static/css/common.css")+"?v="+stamp, prefixedPath(baseURL, "/static/css/components.css")+"?v="+stamp, prefixedPath(baseURL, "/static/css/public.css")+"?v="+stamp, prefixedPath(baseURL, "/static/css/admin.css")+"?v="+stamp, prefixedPath(baseURL, "/static/icons/icon-192.png")+"?v="+stamp, prefixedPath(baseURL, "/static/icons/icon-512.png")+"?v="+stamp, prefixedPath(baseURL, "/static/icons/icon-maskable-512.png")+"?v="+stamp, prefixedPath(baseURL, "/static/images/favicon.ico")+"?v="+stamp, app)
	_, _ = io.WriteString(w, worker)
}

func stampedAsset(asset, stamp string) string { return path.Clean("/static/"+asset) + "?v=" + stamp }
