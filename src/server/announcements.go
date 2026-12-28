package server

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

const dismissedAnnouncementsCookie = "dismissed_announcements"

func (s *Server) handleAnnouncementDismiss(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
	if r.ParseForm() != nil || !s.validateSetupFormCSRF(r) {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.csrf_invalid")
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	if !validAnnouncementID(id) {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.announcement_id_invalid")
		return
	}
	ids := readDismissedAnnouncementIDs(r)
	found := false
	for _, existing := range ids {
		if existing == id {
			found = true
			break
		}
	}
	if !found {
		ids = append(ids, id)
	}
	value := strings.Join(ids, ",")
	if len(value) > 3000 {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.dismissed_announcements_limit")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: dismissedAnnouncementsCookie, Value: url.PathEscape(value), Path: "/", MaxAge: 31536000,
		Secure: s.requestCookieSecure(r), HttpOnly: false, SameSite: http.SameSiteLaxMode,
	})
	redirect := "/"
	if referer := r.Referer(); referer != "" {
		if parsed, err := url.Parse(referer); err == nil && parsed.IsAbs() && strings.EqualFold(parsed.Host, r.Host) {
			redirect = safeLocalRedirect(parsed.RequestURI())
		}
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

func readDismissedAnnouncementIDs(r *http.Request) []string {
	cookie, err := r.Cookie(dismissedAnnouncementsCookie)
	if err != nil || cookie.Value == "" {
		return nil
	}
	value, err := url.PathUnescape(cookie.Value)
	if err != nil {
		return nil
	}
	ids := strings.Split(value, ",")
	result := make([]string, 0, len(ids))
	for _, id := range ids {
		if validAnnouncementID(id) {
			result = append(result, id)
		}
	}
	return result
}

func validAnnouncementID(id string) bool {
	if id == "" || len(id) > 80 {
		return false
	}
	for _, char := range id {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' && char != '_' && char != '.' {
			return false
		}
	}
	return true
}

func (s *Server) activeAnnouncements(r *http.Request, now time.Time) []config.WebAnnouncement {
	if s.config == nil || !s.config.Server.Announcements.Enabled {
		return nil
	}
	dismissed := make(map[string]struct{})
	for _, id := range readDismissedAnnouncementIDs(r) {
		dismissed[id] = struct{}{}
	}
	active := make([]config.WebAnnouncement, 0, len(s.config.Server.Announcements.Messages))
	for _, announcement := range s.config.Server.Announcements.Messages {
		if now.Before(announcement.Start) || !now.Before(announcement.End) {
			continue
		}
		if _, isDismissed := dismissed[announcement.ID]; isDismissed {
			continue
		}
		active = append(active, announcement)
	}
	return active
}
