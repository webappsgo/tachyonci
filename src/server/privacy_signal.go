package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
)

type privacySignalContextKey struct{}

type privacySignalState struct {
	Configured bool
	GPC        bool
	DNT        bool
}

func hasGPCOptOut(r *http.Request) bool {
	state, ok := r.Context().Value(privacySignalContextKey{}).(privacySignalState)
	if ok && state.Configured {
		return state.GPC
	}
	return r.Header.Get("Sec-GPC") == "1"
}

func hasPrivacySignalOptOut(r *http.Request) bool {
	state, ok := r.Context().Value(privacySignalContextKey{}).(privacySignalState)
	if ok && state.Configured {
		return state.GPC || state.DNT
	}
	return r.Header.Get("Sec-GPC") == "1"
}

func hasDNTOptOut(r *http.Request) bool {
	state, ok := r.Context().Value(privacySignalContextKey{}).(privacySignalState)
	if ok && state.Configured {
		return state.DNT
	}
	return false
}

func (s *Server) privacySignalMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		honorGPC, honorDNT := true, false
		if s.config != nil {
			honorGPC = s.config.Server.HonorSecGPC
			honorDNT = s.config.Server.HonorDNT
		}
		signal := privacySignalState{Configured: true, GPC: honorGPC && r.Header.Get("Sec-GPC") == "1", DNT: honorDNT && r.Header.Get("DNT") == "1"}
		r = r.WithContext(context.WithValue(r.Context(), privacySignalContextKey{}, signal))
		if !signal.GPC && !signal.DNT {
			next.ServeHTTP(w, r)
			return
		}
		state := consentState{Essential: true, Timestamp: time.Now().Unix()}
		encoded, err := json.Marshal(state)
		if err == nil && !hasEssentialOnlyConsent(r) {
			http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded)), Path: "/", MaxAge: 31536000, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode})
		}
		expireSiteCookie(w, r, s, "theme")
		expireSiteCookie(w, r, s, "lang")
		if signal.GPC && s.config != nil && s.config.Privacy.DataSold {
			http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "true", Path: "/", MaxAge: 31536000, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode})
		}
		if s.auditService != nil {
			details := "signal=dnt"
			action := "compliance.dnt_honored"
			if signal.GPC {
				details = "signal=sec-gpc"
				action = "compliance.gpc_honored"
			}
			if err := s.auditService.Log(r.Context(), &audit.AuditEvent{
				Timestamp: time.Now().UTC(), Action: action, Category: "compliance",
				Severity: "info", ActorType: "anonymous", Resource: r.URL.Path, Details: details,
				IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true,
			}); err != nil {
				log.Printf("write privacy-signal audit event: %v", err)
			}
		}
		next.ServeHTTP(w, r)
	})
}

func hasEssentialOnlyConsent(r *http.Request) bool {
	cookie, err := r.Cookie("cookie_consent")
	if err != nil {
		return false
	}
	decoded, err := url.PathUnescape(cookie.Value)
	if err != nil {
		return false
	}
	var state consentState
	return json.Unmarshal([]byte(decoded), &state) == nil && state.Essential && !state.Preferences && !state.Analytics
}
