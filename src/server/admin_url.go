package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

type urlDetectionPatch struct {
	Learning     *bool   `json:"learning"`
	MinSamples   *int    `json:"min_samples"`
	SampleWindow *string `json:"sample_window"`
	LogChanges   *bool   `json:"log_changes"`
	LiveReload   *bool   `json:"live_reload"`
}

type urlSettingsPatch struct {
	URLDetection *urlDetectionPatch `json:"url_detection"`
	PublicOrigin *string            `json:"public_origin"`
}

func (s *Server) adminURLSettings(ctx context.Context) map[string]any {
	settings := s.resolvedURLSettings().URLDetection
	detected := s.detectedURLDomains(ctx, settings.SampleWindow)
	wildcard, _ := inferredDomainWildcard(detected)
	return map[string]any{
		"url_detection": map[string]any{
			"learning": settings.Learning, "min_samples": settings.MinSamples,
			"sample_window": settings.SampleWindow.String(), "log_changes": settings.LogChanges,
			"live_reload": settings.LiveReload,
		},
		"public_origin":    s.resolvedURLSettings().PublicOrigin,
		"detected_domains": detected, "inferred_wildcard": wildcard,
	}
}

func (s *Server) detectedURLDomains(ctx context.Context, window time.Duration) []string {
	if s.db == nil {
		return nil
	}
	cutoff := time.Now().UTC().Add(-window).Unix()
	set := make(map[string]struct{})
	query := bindServerSQL(`SELECT host, observed_at FROM learned_origins WHERE source = 'trusted_proxy' ORDER BY host`, s.db.GetType())
	if err := s.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var host string
			var observedAt int64
			if rows.Scan(&host, &observedAt) != nil || observedAt < cutoff {
				continue
			}
			_, hostname, _, valid := parsePublicHost(host)
			if valid {
				set[hostname] = struct{}{}
			}
		}
		return rows.Err()
	}); err != nil {
		return nil
	}
	for _, value := range s.resolvedURLSettings().URLDomains {
		if _, hostname, _, valid := parsePublicHost(value); valid {
			set[hostname] = struct{}{}
		}
	}
	domains := make([]string, 0, len(set))
	for hostname := range set {
		domains = append(domains, hostname)
	}
	sort.Strings(domains)
	return domains
}

func (s *Server) handleAdminURLPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	if r.Method == http.MethodPost {
		s.urlResolverUpdateMu.Lock()
		defer s.urlResolverUpdateMu.Unlock()
	}
	urlSettings := s.resolvedURLSettings()
	settings := urlSettings.URLDetection
	publicOrigin := urlSettings.PublicOrigin
	data := AdminSectionPageData{
		PageData:         PageData{Title: "URL Detection", Active: "url", User: account},
		Description:      "Configure trusted-proxy hostname learning and the fixed origin used by activation links.",
		URLDetectionPage: true, URLDetection: settings, PublicOrigin: publicOrigin,
		URLSampleWindow: settings.SampleWindow.String(),
		DetectedDomains: s.detectedURLDomains(r.Context(), settings.SampleWindow),
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = "The submitted form could not be read."
		} else if s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = "The form expired. Reload the page and try again."
		} else {
			settings.Learning = formCheckboxEnabled(r, "learning")
			settings.LogChanges = formCheckboxEnabled(r, "log_changes")
			settings.LiveReload = formCheckboxEnabled(r, "live_reload")
			if n, err := strconv.Atoi(strings.TrimSpace(r.FormValue("min_samples"))); err == nil {
				settings.MinSamples = n
			} else {
				data.Error = "Minimum samples must be a whole number."
			}
			if window, err := time.ParseDuration(strings.TrimSpace(r.FormValue("sample_window"))); err == nil {
				settings.SampleWindow = window
			} else {
				data.Error = "Sample window must be a valid duration such as 5m."
			}
			publicOrigin = strings.TrimSpace(r.FormValue("public_origin"))
			if data.Error == "" {
				if err := config.SetURLSettings(settings, publicOrigin); err != nil {
					data.Error = err.Error()
				} else {
					s.config.Server.URLDetection = settings
					s.config.Server.PublicOrigin = publicOrigin
					s.refreshURLResolver()
					if s.auditService != nil {
						_ = s.auditService.LogAction(r.Context(), account.ID, account.Username, "config.updated", "server.url", 0, "changed_keys=server.url_detection,server.public_origin", true, nil)
					}
					http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/url?saved=1", http.StatusSeeOther)
					return
				}
			}
		}
		data.URLDetection, data.PublicOrigin = settings, publicOrigin
		w.WriteHeader(http.StatusBadRequest)
	} else if r.URL.Query().Get("saved") == "1" {
		data.Notice = "URL detection settings saved."
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) handleAdminURLSettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if r.Method == http.MethodPatch {
		defer func() { _ = r.Body.Close() }()
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
		decoder.DisallowUnknownFields()
		var patch urlSettingsPatch
		if err := decoder.Decode(&patch); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
			return
		}
		if err := decoder.Decode(&struct{}{}); err != io.EOF {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
			return
		}
		s.urlResolverUpdateMu.Lock()
		defer s.urlResolverUpdateMu.Unlock()
		settings := s.resolvedURLSettings().URLDetection
		changed := make([]string, 0, 6)
		if patch.URLDetection != nil {
			if patch.URLDetection.Learning != nil {
				settings.Learning = *patch.URLDetection.Learning
				changed = append(changed, "server.url_detection.learning")
			}
			if patch.URLDetection.MinSamples != nil {
				settings.MinSamples = *patch.URLDetection.MinSamples
				changed = append(changed, "server.url_detection.min_samples")
			}
			if patch.URLDetection.SampleWindow != nil {
				window, err := time.ParseDuration(strings.TrimSpace(*patch.URLDetection.SampleWindow))
				if err != nil || window <= 0 {
					apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "server.url_detection.sample_window must be a positive duration")
					return
				}
				settings.SampleWindow = window
				changed = append(changed, "server.url_detection.sample_window")
			}
			if patch.URLDetection.LogChanges != nil {
				settings.LogChanges = *patch.URLDetection.LogChanges
				changed = append(changed, "server.url_detection.log_changes")
			}
			if patch.URLDetection.LiveReload != nil {
				settings.LiveReload = *patch.URLDetection.LiveReload
				changed = append(changed, "server.url_detection.live_reload")
			}
		}
		publicOrigin := s.resolvedURLSettings().PublicOrigin
		if patch.PublicOrigin != nil {
			publicOrigin = strings.TrimSpace(*patch.PublicOrigin)
			changed = append(changed, "server.public_origin")
		}
		if len(changed) > 0 {
			if err := config.SetURLSettings(settings, publicOrigin); err != nil {
				apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
				return
			}
			s.config.Server.URLDetection = settings
			s.config.Server.PublicOrigin = publicOrigin
			s.refreshURLResolver()
			if s.auditService != nil {
				_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "config.updated", "server.url", 0, "changed_keys="+strings.Join(changed, ","), true, nil)
			}
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	apiresponse.Success(w, map[string]any{"settings": s.adminURLSettings(r.Context())})
}
