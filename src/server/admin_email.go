package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	users "github.com/webappsgo/tachyonci/src/user"
)

type smtpSettingsRequest struct {
	SMTP json.RawMessage `json:"smtp"`
	From json.RawMessage `json:"from"`
}

type smtpPatch struct {
	Host     *string
	Port     *int
	Username *string
	Password json.RawMessage
	TLS      *string
}

type smtpFromPatch struct {
	Name  *string
	Email *string
}

type smtpSettingsResponse struct {
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Username           string `json:"username"`
	PasswordConfigured bool   `json:"password_configured"`
	TLS                string `json:"tls"`
	FromName           string `json:"from_name"`
	FromEmail          string `json:"from_email"`
	Configured         bool   `json:"configured"`
	Enabled            bool   `json:"enabled"`
}

type emailSettingsAPIResponse struct {
	SMTP struct {
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		TLS      string `json:"tls"`
	} `json:"smtp"`
	From struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"from"`
	Available          bool `json:"available"`
	PasswordConfigured bool `json:"password_configured"`
}

type adminEmailPageData struct {
	PageData
	Settings  smtpSettingsResponse
	Recipient string
	Error     string
	Notice    string
}

type adminEmailTemplatesPageData struct {
	PageData
	Templates       []emailTemplate
	Selected        emailTemplate
	Variables       []string
	SampleVariables map[string]string
	Recipient       string
	Preview         string
	Error           string
	Notice          string
}

// handleAdminEmailAPI serves the settings resource and its connection test.
// The primary router registers this handler behind requireAdminUserAPI.
func (s *Server) handleAdminEmailAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/email"
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	if strings.HasPrefix(path, "templates") {
		s.handleAdminEmailTemplatesAPI(w, r, strings.TrimPrefix(path, "templates"), account.Email)
		return
	}
	if path != "" && path != "test" {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
		return
	}
	if path == "test" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
			return
		}
		var request struct {
			Recipient string `json:"recipient"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			var syntaxError *json.SyntaxError
			if errors.As(err, &syntaxError) {
				apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.email_test_request_invalid")
			} else {
				apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid test email request")
			}
			return
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.email_test_request_invalid")
			return
		}
		if request.Recipient == "" {
			request.Recipient = account.Email
			if request.Recipient == "" && s.adminService != nil {
				primary, err := s.adminService.GetPrimary(r.Context())
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					apiresponse.ErrorWithStatus(w, http.StatusInternalServerError, "INTERNAL_ERROR", "email recipient could not be resolved")
					return
				}
				if primary != nil {
					request.Recipient = primary.Email
				}
			}
		}
		if request.Recipient == "" {
			apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "RECIPIENT_REQUIRED", "a test email recipient is required")
			return
		}
		address, err := mail.ParseAddress(request.Recipient)
		if err != nil || address.Address != request.Recipient {
			apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "a valid test recipient is required")
			return
		}
		tmpl, err := s.loadEmailTemplate("test")
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, "unknown email template")
			return
		}
		variables := make(map[string]string, len(emailTemplateVariables))
		for key, value := range emailTemplateVariables {
			variables[key] = value
		}
		variables["app_name"] = s.config.Server.ApplicationName
		variables["app_url"] = s.authLifecycleBaseURL(r)
		variables["recipient_email"] = request.Recipient
		subject, body, err := renderEmailTemplate(tmpl, variables)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "email template could not be rendered")
			return
		}
		if s.emailMailer == nil || !s.emailMailer.Configured() {
			apiresponse.ErrorWithStatus(w, http.StatusBadGateway, "EMAIL_DELIVERY_FAILED", "test email delivery failed")
			return
		}
		mailer := s.emailMailer
		message := EmailMessage{To: request.Recipient, Subject: "[TEST] " + subject, Text: body}
		s.startBackgroundTask(func() {
			if err := mailer.Send(context.Background(), message); err != nil {
				return
			}
		})
		if s.auditService != nil {
			_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "email.test_queued", "email", 0, "recipient="+users.MaskEmailAddress(request.Recipient), true, nil)
		}
		apiresponse.Write(w, http.StatusAccepted, map[string]any{"queued": true, "recipient": users.MaskEmailAddress(request.Recipient)})
		return
	}
	switch r.Method {
	case http.MethodGet:
		apiresponse.Success(w, s.emailSettingsAPIValue())
	case http.MethodPatch:
		var request smtpSettingsRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			var syntaxError *json.SyntaxError
			if errors.As(err, &syntaxError) {
				apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.smtp_settings_invalid")
			} else {
				apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "errors.smtp_settings_invalid")
			}
			return
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.smtp_settings_invalid")
			return
		}
		settings, err := request.config(s.config.Server.Email)
		if err != nil {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "errors.smtp_settings_invalid")
			return
		}
		if err := config.SaveSMTPSettings(settings, s.config.EncryptionKey); err != nil {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "errors.smtp_settings_invalid")
			return
		}
		probeCtx, cancelProbe := context.WithTimeout(r.Context(), 8*time.Second)
		s.config.Server.Email = probeSMTPSettings(probeCtx, settings, s.config.Server.Email)
		cancelProbe()
		s.emailMailer = NewSMTPMailer(s.config.Server.Email)
		apiresponse.Success(w, s.emailSettingsAPIValue())
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
	}
}

func decodeSMTPSettingsObject(raw json.RawMessage, target any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("settings section must be an object")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("settings section contains trailing data")
	}
	return nil
}

func validateSMTPSettingsNulls(raw json.RawMessage, nullable map[string]bool) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return errors.New("settings section must be an object")
	}
	for name, value := range fields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) && !nullable[name] {
			return errors.New("settings fields cannot be null")
		}
	}
	return nil
}

func (r smtpSettingsRequest) config(current config.EmailConfig) (config.SMTPSettings, error) {
	settings := config.SMTPSettings{
		Host: current.SMTPHost, Port: current.SMTPPort, Username: current.SMTPUsername,
		Password: current.SMTPPassword, TLS: current.SMTPTLS, FromName: current.FromName, FromEmail: current.FromEmail,
	}
	var smtp smtpPatch
	if err := validateSMTPSettingsNulls(r.SMTP, map[string]bool{"password": true}); err != nil {
		return config.SMTPSettings{}, err
	}
	if err := decodeSMTPSettingsObject(r.SMTP, &smtp); err != nil {
		return config.SMTPSettings{}, err
	}
	if smtp.Host != nil {
		settings.Host = *smtp.Host
	}
	if smtp.Port != nil {
		settings.Port = *smtp.Port
	}
	if smtp.Username != nil {
		settings.Username = *smtp.Username
	}
	if smtp.TLS != nil {
		settings.TLS = *smtp.TLS
	}
	if len(smtp.Password) > 0 {
		if bytes.Equal(bytes.TrimSpace(smtp.Password), []byte("null")) {
			settings.Password = ""
		} else {
			var password string
			if err := json.Unmarshal(smtp.Password, &password); err != nil {
				return config.SMTPSettings{}, errors.New("smtp.password must be a string or null")
			}
			if password != "" {
				settings.Password = password
			}
		}
	}
	var from smtpFromPatch
	if err := validateSMTPSettingsNulls(r.From, map[string]bool{}); err != nil {
		return config.SMTPSettings{}, err
	}
	if err := decodeSMTPSettingsObject(r.From, &from); err != nil {
		return config.SMTPSettings{}, err
	}
	if from.Name != nil {
		settings.FromName = *from.Name
	}
	if from.Email != nil {
		settings.FromEmail = *from.Email
	}
	return settings, nil
}

func emailConfigFromSettings(settings config.SMTPSettings, previous config.EmailConfig) config.EmailConfig {
	return config.EmailConfig{Configured: settings.Host != "", RequireEmailVerification: previous.RequireEmailVerification,
		Domain: previous.Domain, SMTPHost: settings.Host, SMTPPort: settings.Port, ConfiguredSMTPHost: settings.Host, ConfiguredSMTPPort: settings.Port, SMTPUsername: settings.Username,
		SMTPPassword: settings.Password, SMTPTLS: settings.TLS, FromName: settings.FromName, FromEmail: settings.FromEmail,
		EventsSSLExpiring: previous.EventsSSLExpiring, SSLExpiringDays: previous.SSLExpiringDays, NotificationEmailDefaults: previous.NotificationEmailDefaults}
}

func probeSMTPSettings(ctx context.Context, settings config.SMTPSettings, previous config.EmailConfig) config.EmailConfig {
	next := emailConfigFromSettings(settings, previous)
	if settings.Host == "" {
		detected, err := NewSMTPMailer(next).Detect(ctx)
		if err != nil {
			return next
		}
		detected.ConfiguredSMTPHost = ""
		detected.ConfiguredSMTPPort = settings.Port
		detected.NotificationEmailDefaults = next.NotificationEmailDefaults
		detected.EventsSSLExpiring = next.EventsSSLExpiring
		detected.SSLExpiringDays = next.SSLExpiringDays
		return detected
	}
	if NewSMTPMailer(next).TestConnection(ctx) == nil {
		next.Enabled = true
	}
	return next
}

func (s *Server) smtpSettingsMetadata() smtpSettingsResponse {
	e := s.config.Server.Email
	port := e.ConfiguredSMTPPort
	if port == 0 {
		port = e.SMTPPort
	}
	return smtpSettingsResponse{Host: e.ConfiguredSMTPHost, Port: port, Username: e.SMTPUsername, PasswordConfigured: e.SMTPPassword != "", TLS: e.SMTPTLS,
		FromName: e.FromName, FromEmail: e.FromEmail, Configured: e.ConfiguredSMTPHost != "", Enabled: e.Enabled}
}

func (s *Server) emailSettingsAPIValue() emailSettingsAPIResponse {
	settings := s.smtpSettingsMetadata()
	return emailSettingsAPIResponse{
		SMTP: struct {
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Username string `json:"username"`
			TLS      string `json:"tls"`
		}{Host: settings.Host, Port: settings.Port, Username: settings.Username, TLS: settings.TLS},
		From: struct {
			Name  string `json:"name"`
			Email string `json:"email"`
		}{Name: settings.FromName, Email: settings.FromEmail},
		Available: settings.Enabled, PasswordConfigured: settings.PasswordConfigured,
	}
}

func (s *Server) handleAdminEmailPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, i18n.T(requestPageLanguage(r), "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	page := adminEmailPageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "admin_email_page.title"), Active: "email", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}}, Settings: s.smtpSettingsMetadata(), Recipient: account.Email}
	s.populatePageData(&page.PageData, r)
	page.NoIndex = true
	token := s.GetCSRFToken(r)
	s.SetCSRFCookie(w, token, r)
	page.CSRFToken = token
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			page.Error = i18n.T(requestPageLanguage(r), "admin_email_page.error_read")
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.rejectCSRF(w, r)
			return
		} else {
			settings, err := s.smtpFormSettings(r)
			if err != nil {
				page.Error = i18n.T(requestPageLanguage(r), "admin_email_page.error_settings")
			} else if r.FormValue("action") == "test" {
				page.Recipient = r.FormValue("test_recipient")
				if page.Recipient == "" {
					page.Recipient = account.Email
				}
				address, addressErr := mail.ParseAddress(page.Recipient)
				if addressErr != nil || address.Address != page.Recipient {
					page.Error = i18n.T(requestPageLanguage(r), "admin_email_page.error_recipient")
				} else {
					ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
					defer cancel()
					testConfig := emailConfigFromSettings(settings, s.config.Server.Email)
					testConfig.Enabled = true
					tmpl, loadErr := s.loadEmailTemplate("test")
					if loadErr != nil {
						page.Error = i18n.T(requestPageLanguage(r), "admin_email_page.error_template")
					} else {
						subject, body, _ := renderEmailTemplate(tmpl, map[string]string{"app_name": s.config.Server.ApplicationName, "app_url": s.authLifecycleBaseURL(r), "recipient_email": page.Recipient})
						if err = NewSMTPMailer(testConfig).Send(ctx, EmailMessage{To: page.Recipient, Subject: "[TEST] " + subject, Text: body}); err != nil {
							page.Error = i18n.T(requestPageLanguage(r), "admin_email_page.error_delivery")
						} else {
							page.Notice = i18n.TranslateFormat(requestPageLanguage(r), "admin_email_page.test_sent", map[string]string{"recipient": page.Recipient})
							if s.auditService != nil {
								_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "email.test_sent", "email_template", 0, "template=test recipient="+page.Recipient, true, nil)
							}
						}
					}
				}
			} else if r.FormValue("action") == "save" {
				if err = config.SaveSMTPSettings(settings, s.config.EncryptionKey); err != nil {
					page.Error = i18n.T(requestPageLanguage(r), "admin_email_page.error_save")
				} else {
					probeCtx, cancelProbe := context.WithTimeout(r.Context(), 8*time.Second)
					s.config.Server.Email = probeSMTPSettings(probeCtx, settings, s.config.Server.Email)
					cancelProbe()
					s.emailMailer = NewSMTPMailer(s.config.Server.Email)
					http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/email?saved=1", http.StatusSeeOther)
					return
				}
			} else {
				page.Error = i18n.T(requestPageLanguage(r), "admin_email_page.error_action")
			}
		}
		if page.Error != "" {
			w.WriteHeader(http.StatusBadRequest)
		}
	} else if r.URL.Query().Get("saved") == "1" {
		page.Notice = i18n.T(requestPageLanguage(r), "admin_email_page.saved")
	}
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/email.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Email settings page could not be rendered.", err)
	}
}

func (s *Server) smtpFormSettings(r *http.Request) (config.SMTPSettings, error) {
	port, err := strconv.Atoi(r.FormValue("port"))
	if err != nil {
		return config.SMTPSettings{}, errors.New("invalid port")
	}
	password := s.config.Server.Email.SMTPPassword
	if supplied := r.FormValue("password"); supplied != "" {
		password = supplied
	}
	return config.SMTPSettings{Host: r.FormValue("host"), Port: port, Username: r.FormValue("username"), Password: password, TLS: r.FormValue("tls"), FromName: r.FormValue("from_name"), FromEmail: r.FormValue("from_email")}, nil
}

func (s *Server) handleAdminEmailTemplatesPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, i18n.T(requestPageLanguage(r), "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	data := adminEmailTemplatesPageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "email_templates_page.title"), Active: "email", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true}}, Recipient: account.Email}
	data.SampleVariables = s.emailTemplateSampleVariables(account.Email)
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	token := s.GetCSRFToken(r)
	s.SetCSRFCookie(w, token, r)
	data.CSRFToken = token
	w.Header().Set("Cache-Control", "no-store")
	name := r.PathValue("name")
	if name == "" {
		name = r.URL.Query().Get("name")
	}
	if name == "" {
		name = "welcome"
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	adminTemplatesPath := "/server/" + s.config.Server.AdminPath + "/email/templates"
	action := ""
	if r.Method == http.MethodPost {
		switch {
		case strings.HasSuffix(path, "/reset"):
			action = "reset"
		case strings.HasSuffix(path, "/preview"):
			action = "preview"
		case path == adminTemplatesPath+"/"+name:
			action = "save"
		default:
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, i18n.T(requestPageLanguage(r), "errors.method_not_allowed"), http.StatusMethodNotAllowed)
			return
		}
	}
	data.Variables, _ = emailTemplateVariablesFor(name)
	if r.Method == http.MethodGet {
		switch r.URL.Query().Get("saved") {
		case "1":
			data.Notice = i18n.T(data.Lang, "email_templates_page.notice_saved")
		case "reset":
			data.Notice = i18n.T(data.Lang, "email_templates_page.notice_reset")
		}
		switch r.URL.Query().Get("test") {
		case "sent":
			data.Notice = i18n.T(data.Lang, "email_templates_page.notice_test_sent")
		case "recipient":
			data.Error = i18n.T(data.Lang, "email_templates_page.error_recipient")
		case "smtp":
			data.Error = i18n.T(data.Lang, "email_templates_page.error_smtp")
		case "delivery":
			data.Error = i18n.T(data.Lang, "email_templates_page.error_delivery")
		case "template", "invalid":
			data.Error = i18n.T(data.Lang, "email_templates_page.error_test")
		}
	}
	loadSelected := func() error {
		var err error
		data.Selected, err = s.loadEmailTemplate(name)
		return err
	}
	if err := loadSelected(); err != nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			data.Error = i18n.T(data.Lang, "email_templates_page.error_form_read")
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.rejectCSRF(w, r)
			return
		} else {
			if r.FormValue("name") != "" && r.FormValue("name") != name {
				data.Error = i18n.T(data.Lang, "email_templates_page.error_route_name")
			}
			data.Recipient = r.FormValue("to")
			if data.Recipient == "" {
				data.Recipient = r.FormValue("recipient")
			}
			data.Selected, _ = s.loadEmailTemplate(name)
			if data.Error == "" {
				switch action {
				case "save":
					_, err := s.saveEmailTemplate(name, r.FormValue("subject"), r.FormValue("body"))
					if err != nil {
						data.Error = err.Error()
					} else {
						http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/email/templates?name="+name+"&saved=1", http.StatusSeeOther)
						return
					}
				case "reset":
					if r.FormValue("confirm") != name {
						data.Error = i18n.T(data.Lang, "email_templates_page.error_reset_confirm")
					} else if err := s.resetEmailTemplate(name); err != nil {
						data.Error = i18n.T(data.Lang, "email_templates_page.error_reset")
					} else {
						http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/email/templates?name="+name+"&saved=reset", http.StatusSeeOther)
						return
					}
				case "preview":
					_, body, err := s.previewEmailTemplate(name, r.FormValue("subject"), r.FormValue("body"), account.Email)
					if err != nil {
						data.Error = err.Error()
					} else {
						data.Selected.Subject = r.FormValue("subject")
						data.Selected.Body = r.FormValue("body")
						data.Preview = body
					}
				default:
					data.Error = i18n.T(data.Lang, "email_templates_page.error_action")
				}
			}
			if data.Error != "" {
				data.Selected.Subject = r.FormValue("subject")
				data.Selected.Body = r.FormValue("body")
				w.WriteHeader(http.StatusBadRequest)
			}
		}
	}
	var err error
	data.Templates, err = s.listEmailTemplates()
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Email templates could not be loaded.", err)
		return
	}
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/email_templates.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Email templates page could not be rendered.", err)
	}
}

func (s *Server) handleAdminEmailTemplateTestPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, i18n.T(requestPageLanguage(r), "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	name := r.PathValue("name")
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.rejectCSRF(w, r)
		return
	}
	testError := ""
	address, addressErr := mail.ParseAddress(r.FormValue("to"))
	if addressErr != nil || address.Address != r.FormValue("to") {
		testError = "recipient"
	} else if _, _, err := s.sendEmailTemplateTest(r.Context(), name, r.FormValue("to"), r.FormValue("subject"), r.FormValue("body"), account.Email); err != nil {
		switch {
		case errors.Is(err, errEmailSMTPUnavailable):
			testError = "smtp"
		case errors.Is(err, errEmailTemplateDelivery):
			testError = "delivery"
		case errors.Is(err, fs.ErrNotExist):
			testError = "template"
		default:
			testError = "invalid"
		}
	} else if s.auditService != nil {
		_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "email.template_test", "email_template", 0, "template="+name+" recipient="+r.FormValue("to"), true, nil)
	}
	query := url.Values{"name": {name}}
	if testError == "" {
		query.Set("test", "sent")
	} else {
		query.Set("test", testError)
	}
	http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/email/templates?"+query.Encode(), http.StatusSeeOther)
}
