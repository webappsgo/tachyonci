package server

import (
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
)

type adminFooterPageData struct {
	PageData
	HTML        string
	Preview     string
	PreviewHTML template.HTML
	Error       string
	Notice      string
}

func (s *Server) handleAdminFooterPage(w http.ResponseWriter, r *http.Request) {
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
	page := adminFooterPageData{PageData: PageData{
		Title: "Footer", Active: "footer",
		User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true},
	}}
	s.populatePageData(&page.PageData, r)
	page.Title = i18n.T(page.Lang, "admin.footer_page.title")
	s.SetCSRFCookie(w, page.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxAdminPageBodyBytes+16*1024)
		if err := r.ParseForm(); err != nil || !s.validateSetupFormCSRF(r) {
			page.Error = "The form expired or could not be read. Reload the page and try again."
			w.WriteHeader(http.StatusBadRequest)
		} else {
			page.HTML = r.FormValue("html")
			if page.HTML == "" {
				if err := resetAdminPageContent("footer"); err != nil {
					page.Error = "The footer could not be reset."
				}
			} else if err := writeAdminPageContent("footer", "html", page.HTML); err != nil {
				page.Error = err.Error()
			}
			if page.Error == "" {
				_ = s.auditServiceLogConfigUpdated(r, account, "server.branding.content.footer")
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/footer?saved=1", http.StatusSeeOther)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
		}
	} else if r.URL.Query().Get("saved") == "1" {
		page.Notice = "Footer settings saved."
	}
	if page.HTML == "" {
		stored, err := readAdminPage(managedAdminPage{Slug: "footer", Title: "Footer"})
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Footer settings could not be read", err)
			return
		}
		page.HTML, _ = stored.Body.(string)
		if !stored.Exists {
			page.HTML = s.config.Server.Footer.CustomHTML
		}
	}
	page.Preview = string(sanitizeConfiguredFooter(page.HTML))
	if page.HTML != "" {
		preview, _, err := renderAdminPagePreview("footer", "html", page.HTML)
		if err == nil {
			page.Preview = string(preview)
			page.PreviewHTML = preview
		}
	} else {
		page.PreviewHTML = sanitizeConfiguredFooter(page.HTML)
	}
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/footer.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Footer page could not be rendered", err)
	}
}

func (s *Server) handleAdminFooterAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		value, err := s.adminFooterAPIValue()
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "footer settings could not be read")
			return
		}
		apiresponse.Success(w, value)
	case http.MethodPatch:
		var request struct {
			HTML *string `json:"html"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminPageBodyBytes+16*1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			var typeError *json.UnmarshalTypeError
			if errors.As(err, &typeError) {
				apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "html must be a string")
			} else {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid footer request")
			}
			return
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid footer request")
			return
		}
		if request.HTML == nil {
			apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "html must be a string")
			return
		}
		if *request.HTML == "" {
			if err := resetAdminPageContent("footer"); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "footer could not be reset")
				return
			}
		} else if err := writeAdminPageContent("footer", "html", *request.HTML); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		_ = s.auditServiceLogConfigUpdated(r, account, "server.branding.content.footer")
		value, err := s.adminFooterAPIValue()
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "saved footer could not be read")
			return
		}
		apiresponse.Success(w, value)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) adminFooterAPIValue() (map[string]string, error) {
	page, err := readAdminPage(managedAdminPage{Slug: "footer", Title: "Footer"})
	if err != nil {
		return nil, err
	}
	value, _ := page.Body.(string)
	if !page.Exists {
		value = s.config.Server.Footer.CustomHTML
	}
	preview := string(sanitizeConfiguredFooter(value))
	if value != "" {
		if rendered, _, renderErr := renderAdminPagePreview("footer", "html", value); renderErr == nil {
			preview = string(rendered)
		}
	}
	return map[string]string{"html": value, "sanitized_preview": preview, "rendered_preview": preview}, nil
}
