package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/geoip"
)

func (s *Server) handleAdminGeoIP(w http.ResponseWriter, r *http.Request, account *UserContext) {
	data := AdminSectionPageData{
		PageData:     PageData{Title: "GeoIP", Active: "geoip", User: account},
		Description:  "Configure country risk filtering and review the locally stored GeoIP database status.",
		GeoIPSection: true,
	}
	settings := cloneGeoIPConfig(s.config.Server.GeoIP)
	if r.URL.Query().Get("updating") == "1" {
		data.Notice = "GeoIP database refresh has been queued."
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = "The submitted form could not be read."
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = "The form expired. Reload the page and try again."
		} else {
			action := r.FormValue("action")
			if strings.TrimSuffix(r.URL.Path, "/network/geoip/update") != r.URL.Path {
				action = "update"
			}
			switch action {
			case "update":
				if s.geoIPService == nil {
					data.Error = "The GeoIP service is unavailable."
				} else if !s.geoIPUpdateInFlight.CompareAndSwap(false, true) {
					data.Error = "A GeoIP refresh is already running."
				} else {
					go func() {
						defer s.geoIPUpdateInFlight.Store(false)
						if err := s.ScheduledGeoIPUpdate(s.ctx); err != nil {
							log.Printf("WARN: queued GeoIP refresh failed: %v", err)
						}
					}()
					http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/network/geoip?updating=1", http.StatusSeeOther)
					return
				}
			case "save":
				settings.DenyCountries = parseCountryFormValues(r.FormValue("deny_countries"))
				settings.AllowCountries = parseCountryFormValues(r.FormValue("allow_countries"))
				settings.UnknownBehavior = strings.TrimSpace(r.FormValue("unknown_behavior"))
				settings.TorBehavior = strings.TrimSpace(r.FormValue("tor_behavior"))
				contentRestrictions, err := parseGeoIPContentRestrictions(r.FormValue("content_restrictions"))
				if err != nil {
					data.Error = "Enter valid JSON content restrictions."
				} else {
					settings.ContentRestrictions = contentRestrictions
				}
				presets, err := parseGeoIPPresetDefinitions(r.FormValue("presets"))
				if err != nil {
					data.Error = err.Error()
				} else {
					settings.Presets = presets
				}
				if name := strings.TrimSpace(r.FormValue("preset_name")); data.Error == "" && name != "" {
					var values []string
					switch r.FormValue("preset_source") {
					case "deny":
						values = settings.DenyCountries
					case "allow":
						values = settings.AllowCountries
					default:
						data.Error = "Choose whether to save the deny or allow country list."
					}
					if data.Error == "" {
						if settings.Presets == nil {
							settings.Presets = make(map[string][]string)
						}
						settings.Presets[name] = append([]string(nil), values...)
					}
				}
				if data.Error == "" {
					validated, err := config.NormalizeGeoIPConfig(settings)
					if err == nil {
						err = config.SetGeoIPConfig(validated)
					}
					if err != nil {
						data.Error = err.Error()
					} else {
						settings = validated
						s.config.Server.GeoIP = settings
						_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "admin.geoip_settings_saved", "geoip", 0, "country policy updated", true, nil)
						http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/network/geoip?saved=1", http.StatusSeeOther)
						return
					}
				}
			case "save_preset":
				name := strings.TrimSpace(r.FormValue("preset_name"))
				var values []string
				switch r.FormValue("preset_source") {
				case "deny":
					values = parseCountryFormValues(r.FormValue("deny_countries"))
				case "allow":
					values = parseCountryFormValues(r.FormValue("allow_countries"))
				default:
					data.Error = "Choose whether to save the deny or allow country list."
				}
				if data.Error == "" && name == "" {
					data.Error = "Enter a name for the country preset."
				}
				if data.Error == "" {
					if settings.Presets == nil {
						settings.Presets = make(map[string][]string)
					}
					settings.Presets[name] = values
					validated, err := config.NormalizeGeoIPConfig(settings)
					if err == nil {
						err = config.SetGeoIPConfig(validated)
					}
					if err != nil {
						data.Error = err.Error()
					} else {
						settings = validated
						s.config.Server.GeoIP = settings
						_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "admin.geoip_preset_saved", "geoip", 0, "preset="+name, true, nil)
						data.Notice = "Country preset saved."
					}
				}
			case "apply_preset":
				name := r.FormValue("preset")
				values, found := settings.Presets[name]
				if !found {
					data.Error = "Choose a saved country preset."
				} else {
					switch r.FormValue("preset_target") {
					case "deny":
						settings.DenyCountries = append([]string(nil), values...)
					case "allow":
						settings.AllowCountries = append([]string(nil), values...)
					default:
						data.Error = "Choose whether to apply the preset to the deny or allow list."
					}
					data.Notice = "Preset loaded into the form. Save the policy to apply it."
				}
			default:
				data.Error = "Choose a supported GeoIP action."
			}
		}
		if data.Error != "" {
			w.WriteHeader(http.StatusBadRequest)
		}
	}
	data.GeoIPDenyCountries = strings.Join(settings.DenyCountries, ", ")
	data.GeoIPAllowCountries = strings.Join(settings.AllowCountries, ", ")
	data.GeoIPUnknownBehavior = settings.UnknownBehavior
	data.GeoIPTorBehavior = settings.TorBehavior
	contentRestrictions, _ := json.MarshalIndent(settings.ContentRestrictions, "", "  ")
	data.GeoIPContentRestrictions = string(contentRestrictions)
	data.GeoIPPresetDefinitions = formatGeoIPPresetDefinitions(settings.Presets)
	for name, countries := range settings.Presets {
		data.GeoIPPresets = append(data.GeoIPPresets, AdminGeoIPPreset{Name: name, Country: strings.Join(countries, ", ")})
	}
	sort.Slice(data.GeoIPPresets, func(i, j int) bool { return data.GeoIPPresets[i].Name < data.GeoIPPresets[j].Name })
	if s.geoIPService != nil {
		statuses := s.geoIPService.Statuses()
		for _, database := range []geoip.Database{geoip.ASN, geoip.Country, geoip.CityIPv4, geoip.CityIPv6} {
			status := statuses[database]
			updated := "Never"
			if !status.UpdatedAt.IsZero() {
				updated = status.UpdatedAt.UTC().Format(time.RFC3339)
			}
			data.GeoIPDatabases = append(data.GeoIPDatabases, AdminGeoIPDatabase{Name: string(database), Available: status.Available, Stale: status.Stale, UpdatedAt: updated, Error: status.Error})
		}
	}
	if r.URL.Query().Get("saved") == "1" {
		data.Notice = "GeoIP settings saved."
	}
	s.populatePageData(&data.PageData, r)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func parseGeoIPContentRestrictions(value string) (map[string][]string, error) {
	restrictions := make(map[string][]string)
	if strings.TrimSpace(value) == "" {
		return restrictions, nil
	}
	if err := json.Unmarshal([]byte(value), &restrictions); err != nil {
		return nil, err
	}
	return restrictions, nil
}

func parseGeoIPPresetDefinitions(value string) (map[string][]string, error) {
	presets := make(map[string][]string)
	for lineNumber, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, countries, found := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !found || name == "" {
			return nil, fmt.Errorf("preset line %d must use name: CODE,CODE", lineNumber+1)
		}
		if _, duplicate := presets[name]; duplicate {
			return nil, fmt.Errorf("preset line %d repeats a name", lineNumber+1)
		}
		presets[name] = parseCountryFormValues(countries)
	}
	return presets, nil
}

func formatGeoIPPresetDefinitions(presets map[string][]string) string {
	names := make([]string, 0, len(presets))
	for name := range presets {
		names = append(names, name)
	}
	sort.Strings(names)
	lines := make([]string, 0, len(names))
	for _, name := range names {
		lines = append(lines, name+": "+strings.Join(presets[name], ","))
	}
	return strings.Join(lines, "\n")
}

func parseCountryFormValues(value string) []string {
	values := strings.FieldsFunc(value, func(character rune) bool { return character == ',' || character == '\n' || character == '\r' })
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, item := range values {
		item = strings.ToUpper(strings.TrimSpace(item))
		if item != "" {
			if _, exists := seen[item]; exists {
				continue
			}
			seen[item] = struct{}{}
			result = append(result, item)
		}
	}
	return result
}
