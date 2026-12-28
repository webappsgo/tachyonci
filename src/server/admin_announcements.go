package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

type adminAnnouncementsPageData struct {
	PageData
	Enabled bool
	Rows    []announcementFormRow
	Empty   bool
	Error   string
	Notice  string
}

type announcementFormRow struct {
	Index       int
	ID          string
	Type        string
	Title       string
	Message     string
	Start       string
	End         string
	Dismissible bool
	IsNew       bool
}

func (s *Server) handleAdminAnnouncementsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	settings := s.config.Server.Announcements
	page := adminAnnouncementsPageData{PageData: PageData{
		Title: "Announcements", Active: "announcements",
		User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true},
	}, Enabled: settings.Enabled, Empty: len(settings.Messages) == 0, Rows: announcementFormRows(settings.Messages)}
	s.populatePageData(&page.PageData, r)
	page.Title = i18n.T(page.Lang, "admin.announcements_page.title")
	s.SetCSRFCookie(w, page.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
			page.Error = "The form expired or could not be read. Reload the page and try again."
			w.WriteHeader(http.StatusBadRequest)
		} else {
			action := r.FormValue("action")
			if action == "" && r.FormValue("delete_index") != "" {
				action = "delete"
			}
			if action != "save" && action != "add" && action != "delete" {
				page.Error = "Choose a valid announcement action."
				w.WriteHeader(http.StatusBadRequest)
			} else if enabled, ok := parseBooleanFormValue(r.FormValue("enabled")); !ok {
				page.Error = "Choose whether announcements are enabled."
				w.WriteHeader(http.StatusBadRequest)
			} else if messages, rows, err := parseAnnouncementRows(r); err != nil {
				page.Error = err.Error()
				page.Rows = rows
				w.WriteHeader(http.StatusBadRequest)
			} else {
				page.Rows = rows
				if action == "delete" && r.FormValue("delete_index") == "" {
					page.Error = "Select an announcement to delete."
					w.WriteHeader(http.StatusBadRequest)
				} else if action == "add" && len(messages) <= len(settings.Messages) {
					page.Error = "Complete the new message row before adding it."
					w.WriteHeader(http.StatusBadRequest)
				}
				settings.Enabled, settings.Messages = enabled, messages
				if page.Error == "" {
					if err := config.SetWebAnnouncementsConfig(settings); err != nil {
						page.Error = "Announcement settings could not be saved."
						w.WriteHeader(http.StatusInternalServerError)
					} else {
						s.config.Server.Announcements = settings
						if s.auditService != nil {
							_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "admin.announcements_updated", "server.web.announcements", 0, r.FormValue("action"), true, nil)
						}
						http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/announcements?saved=1", http.StatusSeeOther)
						return
					}
				}
			}
		}
		page.Enabled = settings.Enabled
		if page.Rows == nil {
			page.Rows = announcementFormRows(settings.Messages)
		}
	} else if r.URL.Query().Get("saved") == "1" {
		page.Notice = "Announcement settings saved."
	}
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/announcements.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Announcements page could not be rendered", err)
	}
}

func announcementFormRows(messages []config.WebAnnouncement) []announcementFormRow {
	rows := make([]announcementFormRow, 0, len(messages)+1)
	for index, message := range messages {
		rows = append(rows, announcementFormRow{
			Index: index, ID: message.ID, Type: message.Type, Title: message.Title, Message: message.Message,
			Start: message.Start.UTC().Format("2006-01-02T15:04"), End: message.End.UTC().Format("2006-01-02T15:04"), Dismissible: message.Dismissible,
		})
	}
	rows = append(rows, announcementFormRow{Index: len(messages), IsNew: true})
	return rows
}

func parseAnnouncementRows(r *http.Request) ([]config.WebAnnouncement, []announcementFormRow, error) {
	ids, types := r.Form["id"], r.Form["type"]
	titles, messages := r.Form["title"], r.Form["message"]
	starts, ends := r.Form["start"], r.Form["end"]
	dismissible := r.Form["dismissible"]
	count := len(ids)
	for _, values := range [][]string{types, titles, messages, starts, ends, dismissible} {
		if len(values) != count {
			return nil, nil, fmt.Errorf("announcement fields do not contain the same number of rows")
		}
	}
	if deleteIndex := r.FormValue("delete_index"); deleteIndex != "" {
		index, err := strconv.Atoi(deleteIndex)
		if err != nil || index < 0 || index >= count {
			return nil, nil, fmt.Errorf("select a valid announcement row to delete")
		}
		ids = removeAnnouncementFormValue(ids, index)
		types = removeAnnouncementFormValue(types, index)
		titles = removeAnnouncementFormValue(titles, index)
		messages = removeAnnouncementFormValue(messages, index)
		starts = removeAnnouncementFormValue(starts, index)
		ends = removeAnnouncementFormValue(ends, index)
		dismissible = removeAnnouncementFormValue(dismissible, index)
	}
	if len(ids) > 51 {
		return nil, nil, fmt.Errorf("announcement list is too large")
	}
	rows := make([]announcementFormRow, 0, len(ids)+1)
	result := make([]config.WebAnnouncement, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for index := range ids {
		row := announcementFormRow{Index: index, ID: strings.TrimSpace(ids[index]), Type: strings.TrimSpace(types[index]), Title: strings.TrimSpace(titles[index]), Message: strings.TrimSpace(messages[index]), Start: starts[index], End: ends[index], Dismissible: dismissible[index] == "true"}
		rows = append(rows, row)
		if row.ID == "" && row.Type == "" && row.Title == "" && row.Message == "" && row.Start == "" && row.End == "" {
			continue
		}
		start, err := time.ParseInLocation("2006-01-02T15:04", row.Start, time.UTC)
		if err != nil {
			return nil, rows, fmt.Errorf("enter a valid start date and time in UTC")
		}
		end, err := time.ParseInLocation("2006-01-02T15:04", row.End, time.UTC)
		if err != nil {
			return nil, rows, fmt.Errorf("enter a valid end date and time in UTC")
		}
		message := config.WebAnnouncement{ID: row.ID, Type: strings.ToLower(row.Type), Title: row.Title, Message: row.Message, Start: start, End: end, Dismissible: row.Dismissible}
		if _, exists := seen[message.ID]; exists {
			return nil, rows, fmt.Errorf("announcement IDs must be unique")
		}
		seen[message.ID] = struct{}{}
		if !validAnnouncementID(message.ID) || message.Title == "" || message.Message == "" || !message.Start.Before(message.End) {
			return nil, rows, fmt.Errorf("announcement requires a valid ID, title, message, and increasing UTC date window")
		}
		if message.Type != "info" && message.Type != "warning" && message.Type != "error" && message.Type != "success" {
			return nil, rows, fmt.Errorf("announcement type must be info, warning, error, or success")
		}
		result = append(result, message)
	}
	if len(result) > 50 {
		return nil, rows, fmt.Errorf("announcement list may contain at most 50 messages")
	}
	rows = append(rows, announcementFormRow{Index: len(rows), IsNew: true})
	return result, rows, nil
}

func removeAnnouncementFormValue(values []string, index int) []string {
	return append(append([]string(nil), values[:index]...), values[index+1:]...)
}

func parseBooleanFormValue(value string) (bool, bool) {
	switch value {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func announcementFromForm(r *http.Request) (config.WebAnnouncement, error) {
	start, err := time.ParseInLocation("2006-01-02T15:04", r.FormValue("start"), time.UTC)
	if err != nil {
		return config.WebAnnouncement{}, fmt.Errorf("enter a valid start date and time in UTC")
	}
	end, err := time.ParseInLocation("2006-01-02T15:04", r.FormValue("end"), time.UTC)
	if err != nil {
		return config.WebAnnouncement{}, fmt.Errorf("enter a valid end date and time in UTC")
	}
	return config.WebAnnouncement{
		ID: strings.TrimSpace(r.FormValue("id")), Type: strings.ToLower(strings.TrimSpace(r.FormValue("type"))),
		Title: strings.TrimSpace(r.FormValue("title")), Message: strings.TrimSpace(r.FormValue("message")),
		Start: start, End: end, Dismissible: r.FormValue("dismissible") == "true",
	}, nil
}
