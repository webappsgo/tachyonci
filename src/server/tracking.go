package server

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/tachyonci/src/config"
)

type trackingMarkup struct {
	tags string
	body string
}

func trackingJSString(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func trackingFor(settings config.TrackingConfig) (trackingMarkup, bool) {
	base := strings.TrimRight(settings.URL, "/")
	id := html.EscapeString(settings.ID)
	switch settings.Type {
	case "google":
		if strings.HasPrefix(settings.ID, "G-") {
			return trackingMarkup{
				tags: `<script async src="https://www.googletagmanager.com/gtag/js?id=` + url.QueryEscape(settings.ID) + `"></script>`,
				body: "window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}" +
					"gtag('js',new Date());gtag('config'," + trackingJSString(settings.ID) + ");",
			}, true
		}
		return trackingMarkup{
			tags: `<script async src="https://www.google-analytics.com/analytics.js"></script>`,
			body: "window.ga=window.ga||function(){(ga.q=ga.q||[]).push(arguments)};ga.l=+new Date;" +
				"ga('create'," + trackingJSString(settings.ID) + ",'auto');ga('send','pageview');",
		}, true
	case "matomo", "piwik":
		return trackingMarkup{body: "var _paq=window._paq=window._paq||[];_paq.push(['trackPageView']);" +
			"_paq.push(['enableLinkTracking']);_paq.push(['setTrackerUrl'," + trackingJSString(base+"/matomo.php") + "]);" +
			"_paq.push(['setSiteId'," + trackingJSString(settings.ID) + "]);var g=document.createElement('script');" +
			"g.async=true;g.src=" + trackingJSString(base+"/matomo.js") + ";document.head.appendChild(g);"}, true
	case "owa":
		return trackingMarkup{body: "var owa_baseUrl=" + trackingJSString(base+"/") + ";var owa_cmds=window.owa_cmds=window.owa_cmds||[];" +
			"owa_cmds.push(['setSiteId'," + trackingJSString(settings.ID) + "]);owa_cmds.push(['trackPageView']);owa_cmds.push(['trackClicks']);" +
			"var o=document.createElement('script');o.async=true;o.src=owa_baseUrl+'modules/base/js/owa.tracker-combined-min.js';document.head.appendChild(o);"}, true
	case "fathom":
		src := "https://cdn.usefathom.com/script.js"
		if base != "" {
			src = base + "/tracker.js"
		}
		return trackingMarkup{tags: `<script defer src="` + html.EscapeString(src) + `" data-site="` + id + `"></script>`}, true
	case "plausible":
		src := "https://plausible.io/js/script.js"
		if base != "" {
			src = base + "/js/script.js"
		}
		return trackingMarkup{tags: `<script defer data-domain="` + id + `" src="` + html.EscapeString(src) + `"></script>`}, true
	case "umami":
		return trackingMarkup{tags: `<script defer src="` + html.EscapeString(base) + `/script.js" data-website-id="` + id + `"></script>`}, true
	case "simple":
		return trackingMarkup{tags: `<script async defer src="https://scripts.simpleanalyticscdn.com/latest.js"></script>`}, true
	case "cloudflare":
		return trackingMarkup{tags: `<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='{"token": "` + id + `"}'></script>`}, true
	default:
		return trackingMarkup{}, false
	}
}

func (s *Server) trackingAllowed(r *http.Request) bool {
	_, analyticsAvailable := s.cookieConsentCategoryAvailability()
	if r == nil || !analyticsAvailable || s.overlayHostname(r) != "" || hasPrivacySignalOptOut(r) {
		return false
	}
	cookie, err := r.Cookie("cookie_consent")
	if err != nil {
		return false
	}
	decoded, err := url.PathUnescape(cookie.Value)
	if err != nil {
		return false
	}
	var state consentState
	return json.Unmarshal([]byte(decoded), &state) == nil && state.Essential && state.Analytics
}

func (s *Server) trackingMarkup(r *http.Request) (template.HTML, template.HTML) {
	if !s.trackingAllowed(r) {
		return "", ""
	}
	tracker, ok := trackingFor(s.config.Server.Tracking)
	if !ok {
		return "", ""
	}
	tags := tracker.tags
	if tracker.body != "" {
		tags += `<script async src="/server/tracking.js"></script>`
	}
	noscript := ""
	if s.config.Server.Tracking.Type == "simple" {
		noscript = `<noscript><img src="https://queue.simpleanalyticscdn.com/noscript.gif" alt="" referrerpolicy="no-referrer-when-downgrade"></noscript>`
	}
	return template.HTML(tags), template.HTML(noscript)
}

func (s *Server) handleTrackingScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if !s.trackingAllowed(r) {
		http.NotFound(w, r)
		return
	}
	tracker, ok := trackingFor(s.config.Server.Tracking)
	if !ok || tracker.body == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, tracker.body)
}

func trackingCSPOrigins(settings config.TrackingConfig) (script, connect string) {
	addURL := func(raw string) {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return
		}
		origin := parsed.Scheme + "://" + parsed.Host
		script += " " + origin
		connect += " " + origin
	}
	switch settings.Type {
	case "google":
		if strings.HasPrefix(settings.ID, "G-") {
			script += " https://www.googletagmanager.com"
			connect += " https://www.google-analytics.com https://region1.google-analytics.com"
		} else {
			script += " https://www.google-analytics.com"
			connect += " https://www.google-analytics.com"
		}
	case "matomo", "piwik", "owa":
		addURL(settings.URL)
	case "fathom":
		if settings.URL == "" {
			script += " https://cdn.usefathom.com"
			connect += " https://cdn.usefathom.com"
		} else {
			addURL(settings.URL)
		}
	case "plausible":
		if settings.URL == "" {
			script += " https://plausible.io"
			connect += " https://plausible.io"
		} else {
			addURL(settings.URL)
		}
	case "umami":
		addURL(settings.URL)
	case "simple":
		script += " https://scripts.simpleanalyticscdn.com"
		connect += " https://queue.simpleanalyticscdn.com"
	case "cloudflare":
		script += " https://static.cloudflareinsights.com"
		connect += " https://cloudflareinsights.com"
	}
	return script, connect
}
