package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

func (s *Server) handleAdminTrackingPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	settings := s.config.Server.Tracking
	data := AdminSectionPageData{
		PageData:        PageData{Title: "Analytics Tracking", Active: "tracking", User: account},
		Description:     "Configure consent-gated analytics. Tracking scripts load only after a visitor grants analytics consent.",
		TrackingSection: true, TrackingType: settings.Type, TrackingIDValue: settings.ID, TrackingURL: settings.URL,
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = "The submitted form could not be read."
		} else if s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = "The form expired. Reload the page and try again."
		} else {
			settings = config.TrackingConfig{
				Type: strings.ToLower(strings.TrimSpace(r.FormValue("type"))),
				ID:   strings.TrimSpace(r.FormValue("site_id")),
				URL:  strings.TrimRight(strings.TrimSpace(r.FormValue("url")), "/"),
			}
			if err := config.SetTrackingConfig(settings); err != nil {
				data.Error = err.Error()
			} else {
				s.config.Server.Tracking = settings
				if s.auditService != nil {
					_ = s.auditService.LogAction(r.Context(), account.ID, account.Username, "admin.tracking_updated", "server.tracking", 0, "analytics provider settings updated", true, nil)
				}
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/tracking?saved=1", http.StatusSeeOther)
				return
			}
		}
		data.TrackingType, data.TrackingIDValue, data.TrackingURL = r.FormValue("type"), r.FormValue("site_id"), r.FormValue("url")
		w.WriteHeader(http.StatusBadRequest)
	} else if r.URL.Query().Get("saved") == "1" {
		data.Notice = "Analytics tracking settings saved."
	}
	if result := r.URL.Query().Get("test"); result == "success" {
		data.TrackingTestResult = "Connection succeeded."
	} else if result == "failed" {
		data.TrackingTestResult = "Connection failed. Check that the HTTPS endpoint is reachable and publicly hosted."
	}
	tracker, ok := trackingFor(config.TrackingConfig{Type: data.TrackingType, ID: data.TrackingIDValue, URL: data.TrackingURL})
	if ok {
		data.TrackingPreview = tracker.tags
		if tracker.body != "" {
			data.TrackingPreview += "\n<script async src=\"/server/tracking.js\"></script>\n\n" + tracker.body
		}
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) handleAdminTrackingTest(w http.ResponseWriter, r *http.Request) {
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
	if err := r.ParseForm(); err != nil || s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.form_invalid_or_expired")
		return
	}
	result := "failed"
	if err := probeTrackingURL(r.Context(), r.FormValue("url")); err == nil {
		result = "success"
		if s.auditService != nil {
			_ = s.auditService.LogAction(r.Context(), account.ID, account.Username, "admin.tracking_test_succeeded", "server.tracking", 0, "analytics endpoint reachable", true, nil)
		}
	}
	http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/tracking?test="+result, http.StatusSeeOther)
}

func probeTrackingURL(parent context.Context, raw string) error {
	parsed, err := url.ParseRequestURI(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return fmt.Errorf("tracking test requires a clean HTTPS URL")
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	host := parsed.Hostname()
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return fmt.Errorf("tracking endpoint could not be resolved")
	}
	for _, address := range addresses {
		if !publicTrackingAddress(address) {
			return fmt.Errorf("tracking endpoint must resolve only to public addresses")
		}
	}
	transport := &http.Transport{DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
		var lastErr error
		for _, address := range addresses {
			conn, dialErr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dialCtx, network, net.JoinHostPort(address.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	_, _ = io.CopyN(io.Discard, response.Body, 1024)
	_ = response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 400 {
		return fmt.Errorf("tracking endpoint returned HTTP %d", response.StatusCode)
	}
	return nil
}

func publicTrackingAddress(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	for _, value := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "64:ff9b::/96", "100::/64", "2001::/23", "2001:2::/48", "2001:db8::/32", "2002::/16", "3fff::/20"} {
		if netip.MustParsePrefix(value).Contains(address) {
			return false
		}
	}
	return true
}
