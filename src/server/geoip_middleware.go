package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/geoip"
)

type geoIPRequestContextKey struct{}

// GeoIPRecordFromRequest returns the risk-signal record attached to a request.
func GeoIPRecordFromRequest(r *http.Request) (geoip.Record, bool) {
	if r == nil {
		return geoip.Record{}, false
	}
	record, ok := r.Context().Value(geoIPRequestContextKey{}).(geoip.Record)
	return record, ok
}

// GeoIPMiddleware applies configured country denies after the allowlist check.
// Lookup errors fail open and never replace authentication or authorization.
func (s *Server) GeoIPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s == nil || s.config == nil || s.isAllowlistedRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		settings := s.config.Server.GeoIP
		if s.torManager != nil {
			onionAddress := strings.TrimSpace(s.torManager.Status().OnionAddress)
			if onionAddress != "" && strings.EqualFold(s.overlayHostname(r), onionAddress) {
				record := geoip.Record{CountryCode: "TOR"}
				r = r.WithContext(context.WithValue(r.Context(), geoIPRequestContextKey{}, record))
				if settings.TorBehavior == "block" {
					blockGeoIPRequest(w, r)
					return
				}
				next.ServeHTTP(w, r)
				return
			}
		}
		address, err := netip.ParseAddr(loginClientAddress(r))
		if err != nil || !address.IsValid() {
			s.applyUnknownGeoIPPolicy(w, r, next, settings, geoip.Record{CountryCode: "UNKNOWN"})
			return
		}
		if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
			s.applyUnknownGeoIPPolicy(w, r, next, settings, geoip.Record{Address: address, CountryCode: "UNKNOWN"})
			return
		}
		if s.geoIPService == nil {
			s.logGeoIPUnavailable(errors.New("GeoIP database service is unavailable"))
			next.ServeHTTP(w, r)
			return
		}
		country, err := s.geoIPService.LookupCountry(r.Context(), address)
		if err != nil {
			if !errors.Is(err, geoip.ErrPrivateIP) {
				s.logGeoIPUnavailable(err)
			}
			next.ServeHTTP(w, r)
			return
		}
		if country == "" {
			s.applyUnknownGeoIPPolicy(w, r, next, settings, geoip.Record{Address: address, CountryCode: "UNKNOWN"})
			return
		}
		record := geoip.Record{Address: address, CountryCode: country}
		r = r.WithContext(context.WithValue(r.Context(), geoIPRequestContextKey{}, record))
		if countryIsBlocked(country, settings.AllowCountries, settings.DenyCountries) {
			blockGeoIPRequest(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) applyUnknownGeoIPPolicy(w http.ResponseWriter, r *http.Request, next http.Handler, settings config.GeoIPConfig, record geoip.Record) {
	r = r.WithContext(context.WithValue(r.Context(), geoIPRequestContextKey{}, record))
	if settings.UnknownBehavior == "block" {
		blockGeoIPRequest(w, r)
		return
	}
	next.ServeHTTP(w, r)
}

func blockGeoIPRequest(w http.ResponseWriter, r *http.Request) {
	log.Printf("security.geoip_blocked ip=%s country=%s request_id=%s", loginClientAddress(r), geoIPCountryForLog(r), requestIDForLog(r))
	message := i18n.T(requestPageLanguage(r), "errors.forbidden")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		apiresponse.ErrorWithStatus(w, http.StatusForbidden, "FORBIDDEN", message)
		return
	}
	http.Error(w, message, http.StatusForbidden)
}

func geoIPCountryForLog(r *http.Request) string {
	if record, ok := GeoIPRecordFromRequest(r); ok && record.CountryCode != "" {
		return record.CountryCode
	}
	return "UNKNOWN"
}

func countryIsBlocked(country string, allow, deny []string) bool {
	country = strings.ToUpper(strings.TrimSpace(country))
	if len(allow) > 0 {
		for _, code := range allow {
			if country == code {
				return false
			}
		}
		return true
	}
	for _, code := range deny {
		if country == code {
			return true
		}
	}
	return false
}

func (s *Server) logGeoIPUnavailable(err error) {
	if s.geoIPWarningLogged.CompareAndSwap(false, true) {
		log.Printf("WARN: GeoIP lookup unavailable; country policy fails open: %v", err)
	}
}

// ScheduledGeoIPUpdate refreshes all configured GeoIP source databases.
func (s *Server) ScheduledGeoIPUpdate(ctx context.Context) error {
	if s == nil || s.config == nil {
		return nil
	}
	if s.geoIPService == nil {
		return fmt.Errorf("GeoIP database service is unavailable")
	}
	updateErr := s.geoIPService.UpdateAll(ctx)
	stale := false
	for _, status := range s.geoIPService.Statuses() {
		if status.Stale || !status.Available {
			stale = true
			break
		}
	}
	if s.db != nil {
		const key = "geoip_outdated_notification_active"
		active, found, stateErr := s.db.GetAppSecretValue(ctx, key)
		if stateErr != nil {
			log.Printf("WARN: could not read GeoIP notification state: %v", stateErr)
		} else if stale {
			if !found || active != "true" {
				if err := s.NotifyAdministrators(ctx, "geoip_outdated", "GeoIP database outdated", "One or more GeoIP databases are outdated or unavailable.", "/server/"+s.config.Server.AdminPath+"/network/geoip", "", nil); err != nil {
					log.Printf("WARN: GeoIP outdated notification failed: %v", err)
				}
			}
			if err := s.db.SetAppSecretValue(ctx, key, "true"); err != nil {
				log.Printf("WARN: could not save GeoIP notification state: %v", err)
			}
		} else if found {
			if err := s.db.DeleteAppSecretValue(ctx, key); err != nil {
				log.Printf("WARN: could not clear GeoIP notification state: %v", err)
			}
		}
	}
	if updateErr != nil {
		return updateErr
	}
	return nil
}

func (s *Server) startGeoIPUpdateIfNeeded() {
	if s.geoIPService == nil || s.config == nil {
		return
	}
	for _, status := range s.geoIPService.Statuses() {
		if !status.Available || status.Stale {
			s.startBackgroundTask(func() {
				ctx, cancel := context.WithTimeout(s.ctx, 12*time.Minute)
				defer cancel()
				if err := s.geoIPService.UpdateAll(ctx); err != nil {
					log.Printf("WARN: GeoIP database update failed; existing data remains active: %v", err)
				}
			})
			return
		}
	}
}
