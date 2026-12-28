package server

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

//go:embed template/email/*.tmpl
var emailTemplateDefaults embed.FS

type emailTemplate struct {
	Name    string `json:"name"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
	Custom  bool   `json:"custom"`
	Account bool   `json:"account_email"`
}

var emailTemplateVariable = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)

var globalEmailTemplateVariables = map[string]struct{}{
	"app_name": {}, "app_url": {}, "fqdn": {}, "onion_url": {}, "onion_address": {},
	"i2p_url": {}, "i2p_address": {}, "admin_email": {}, "recipient_email": {},
	"recipient_username": {}, "timestamp": {}, "year": {}, "remaining_count": {}, "recovery_link": {},
}

var emailTemplateVariables = map[string]string{
	"app_name": "TachyonCI", "app_url": "https://example.test", "fqdn": "example.test",
	"onion_url": "", "onion_address": "", "i2p_url": "", "i2p_address": "",
	"admin_email": "admin@example.test", "recipient_email": "user@example.com",
	"recipient_username": "sampleuser", "timestamp": "2026-11-27T12:00:00Z", "year": "2026",
	"reset_link":      "https://example.test/server/auth/password/reset/sample",
	"activation_link": "https://example.test/server/auth/activate/sample",
	"verify_link":     "https://example.test/server/auth/verify/sample", "expires": "24 hours",
	"ip": "192.168.1.100", "filename": "tachyonci_backup_2026-11-27.tar.gz", "size": "1.2 MB",
	"version": "1.0.0", "previous_version": "0.9.0", "new_version": "1.0.0", "channel": "stable",
	"reason": "planned maintenance", "attempts": "3", "uptime": "1 day", "task_name": "backup_daily", "error": "operation failed",
	"domain": "example.test", "expires_in": "7", "expiry_date": "2026-12-04T12:00:00Z", "valid_until": "2027-11-27T12:00:00Z", "next_retry": "next scheduled renewal", "path": "/var/lib/casapps/tachyonci",
	"used_percent": "90", "free": "1 GB", "threshold_percent": "85", "mode": "server",
	"login_url": "https://example.test/server/auth/login", "profile_url": "https://example.test/users/profile",
	"setup_url": "https://example.test/server/setup", "method": "password", "location": "Unknown",
	"device": "Web browser", "admin_url": "https://example.test/server/administration",
	"breach_id": "sample-incident", "severity": "high", "breach_type": "security incident",
	"detection_method": "automated monitoring", "breach_summary": "Review the incident details.",
	"trigger": "automated detection", "source_ip": "192.0.2.1", "affected_scope": "under investigation",
	"affected_users": "unknown", "affected_data": "under investigation", "auto_actions": "Access was restricted.",
	"compliance_requirements": "Follow applicable reporting requirements.", "notify_deadline": "as soon as required",
	"breach_date": "2026-11-27", "recommended_actions": "Review your account activity.",
	"contact_email": "security@example.test", "contact_phone": "", "dpo_contact": "",
	"regulatory_notice": "", "admin_username": "admin",
	"username": "sampleuser", "status": "received", "tracking_id": "sample-tracking-id",
	"remaining_count": "3", "recovery_link": "https://example.test/users/security/recovery",
	"since": "2026-11-27T11:00:00Z", "duration": "1 hour", "replayed": "12", "conflicts": "1",
	"cause": "self_healing", "recovered_at": "2026-11-27T12:00:00Z",
	"status_url": "https://example.test/server/security/report/sample-tracking-id",
}

var defaultEmailTemplateNames = map[string]bool{
	"welcome": true, "user_welcome": true, "admin_welcome": true,
	"password_reset": true, "password_reset_admin": true, "email_verify": true, "user_activation": true, "login_alert": true,
	"security_alert": true, "mfa_reminder": true, "2fa_enabled": true, "2fa_disabled": true,
	"recovery_key_used": true, "recovery_keys_low": true, "password_changed": true, "token_regenerated": true,
	"backup_complete": false, "backup_failed": false,
	"ssl_expiring": false, "ssl_renewed": false, "ssl_renewal_failed": false, "scheduler_error": false,
	"disk_low": false, "database_error": false, "database_recovered": false,
	"maintenance_entered": false, "self_healing_exhausted": false, "maintenance_recovered": false,
	"startup": false, "shutdown": false,
	"update_available": false, "update_installed": false, "update_failed": false, "update_staged": false,
	"breach_notification": true, "breach_admin_alert": false, "test": false,
	"username_reminder": true, "security_report_acknowledgment": false, "security_report_status": false,
}

var emailTemplateSpecificVariables = map[string][]string{
	"welcome":              {"login_url", "profile_url", "setup_url", "admin_url", "admin_username"},
	"user_welcome":         {"recipient_username", "login_url", "profile_url"},
	"admin_welcome":        {"admin_url", "admin_username"},
	"password_reset":       {"reset_link", "expires", "ip"},
	"password_reset_admin": {"recipient_email", "reset_link", "expires"},
	"user_activation":      {"activation_link", "expires"},
	"email_verify":         {"verify_link", "expires"},
	"login_alert":          {"ip", "location", "device"},
	"security_alert":       {"error"}, "mfa_reminder": {"setup_url"},
	"2fa_enabled": {"method"}, "2fa_disabled": {"method"}, "password_changed": {"method", "ip"},
	"recovery_key_used": {"remaining_count"}, "recovery_keys_low": {"remaining_count", "recovery_link"},
	"token_regenerated": {}, "backup_complete": {"filename", "size"}, "backup_failed": {"error"},
	"ssl_expiring": {"fqdn", "expires_in", "expiry_date"}, "ssl_renewed": {"fqdn", "valid_until"},
	"ssl_renewal_failed": {"fqdn", "error", "expires_in", "expiry_date", "next_retry"},
	"scheduler_error":    {"task_name", "error", "next_run"}, "disk_low": {"path", "used_percent", "free", "threshold_percent"},
	"database_error":         {"error", "since"},
	"database_recovered":     {"since", "duration", "replayed", "conflicts"},
	"maintenance_entered":    {"reason", "since"},
	"self_healing_exhausted": {"reason", "attempts", "since"},
	"maintenance_recovered":  {"cause", "recovered_at", "status"},
	"startup":                {"version", "mode"}, "shutdown": {"reason", "uptime"},
	"update_available": {"previous_version", "new_version", "channel"},
	"update_installed": {"previous_version", "new_version"}, "update_failed": {"new_version", "error"},
	"update_staged": {"new_version"}, "breach_notification": {"recipient_email", "recipient_username", "breach_id", "breach_date", "breach_summary", "affected_data", "recommended_actions", "regulatory_notice", "contact_email", "contact_phone", "dpo_contact"},
	"breach_admin_alert": {"severity", "breach_id", "breach_type", "detection_method", "source_ip", "breach_summary", "affected_scope", "affected_users", "auto_actions", "admin_url"},
	"test":               {}, "username_reminder": {"username"},
	"security_report_acknowledgment": {"tracking_id", "status_url"}, "security_report_status": {"tracking_id", "status", "status_url"},
}

func (s *Server) emailTemplateDirectory() string {
	return filepath.Join(paths.ConfigDir(), "template", "email")
}

func (s *Server) loadEmailTemplate(name string) (emailTemplate, error) {
	if !validEmailTemplateName(name) {
		return emailTemplate{}, fs.ErrNotExist
	}
	defaults, err := emailTemplateDefaults.ReadFile("template/email/" + name + ".tmpl")
	if err != nil {
		return emailTemplate{}, err
	}
	tmpl, err := parseEmailTemplate(name, string(defaults))
	if err != nil {
		return emailTemplate{}, err
	}
	tmpl.Account = defaultEmailTemplateNames[name]
	path := filepath.Join(s.emailTemplateDirectory(), name+".tmpl")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return tmpl, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return emailTemplate{}, errors.New("custom email template is not a regular file")
	}
	custom, err := os.ReadFile(path)
	if err != nil {
		return emailTemplate{}, err
	}
	tmpl, err = parseEmailTemplate(name, string(custom))
	if err != nil {
		return emailTemplate{}, err
	}
	tmpl.Custom = true
	tmpl.Account = defaultEmailTemplateNames[name]
	return tmpl, nil
}

func (s *Server) listEmailTemplates() ([]emailTemplate, error) {
	names := make([]string, 0, len(defaultEmailTemplateNames))
	for name := range defaultEmailTemplateNames {
		names = append(names, name)
	}
	sort.Strings(names)
	result := make([]emailTemplate, 0, len(names))
	for _, name := range names {
		tmpl, err := s.loadEmailTemplate(name)
		if err != nil {
			return nil, err
		}
		result = append(result, emailTemplate{Name: tmpl.Name, Subject: tmpl.Subject, Custom: tmpl.Custom, Account: tmpl.Account})
	}
	return result, nil
}

func (s *Server) saveEmailTemplate(name, subject, body string) (emailTemplate, error) {
	if !validEmailTemplateName(name) {
		return emailTemplate{}, fs.ErrNotExist
	}
	if strings.TrimSpace(subject) == "" {
		return emailTemplate{}, errors.New("subject cannot be empty")
	}
	if strings.TrimSpace(body) == "" {
		return emailTemplate{}, errors.New("body cannot be empty")
	}
	if err := validateEmailTemplateVariables(name, subject+"\n"+body); err != nil {
		return emailTemplate{}, err
	}
	content := "Subject: " + strings.TrimSpace(subject) + "\n---\n" + strings.TrimSpace(body) + "\n"
	parsed, err := parseEmailTemplate(name, content)
	if err != nil {
		return emailTemplate{}, err
	}
	dir := s.emailTemplateDirectory()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return emailTemplate{}, err
	}
	tmp, err := os.CreateTemp(dir, ".email-template-*.tmp")
	if err != nil {
		return emailTemplate{}, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return emailTemplate{}, err
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return emailTemplate{}, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return emailTemplate{}, err
	}
	if err := tmp.Close(); err != nil {
		return emailTemplate{}, err
	}
	if err := os.Rename(tmpName, filepath.Join(dir, name+".tmpl")); err != nil {
		return emailTemplate{}, err
	}
	parsed.Custom = true
	parsed.Account = defaultEmailTemplateNames[name]
	return parsed, nil
}

func (s *Server) resetEmailTemplate(name string) error {
	if !validEmailTemplateName(name) {
		return fs.ErrNotExist
	}
	path := filepath.Join(s.emailTemplateDirectory(), name+".tmpl")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("custom email template is not a regular file")
	}
	return os.Remove(path)
}

func (s *Server) previewEmailTemplate(name, subject, body string, administratorEmails ...string) (emailTemplate, string, error) {
	if !validEmailTemplateName(name) {
		return emailTemplate{}, "", fs.ErrNotExist
	}
	if strings.TrimSpace(subject) == "" || strings.TrimSpace(body) == "" {
		return emailTemplate{}, "", errors.New("subject and body are required")
	}
	if err := validateEmailTemplateVariables(name, subject+"\n"+body); err != nil {
		return emailTemplate{}, "", err
	}
	adminEmail := ""
	if len(administratorEmails) != 0 {
		adminEmail = administratorEmails[0]
	}
	samples := s.emailTemplateSampleVariables(adminEmail)
	if name == "maintenance_entered" || name == "self_healing_exhausted" {
		samples["reason"] = "database_connection"
	}
	render := func(value string) (string, error) {
		for key, replacement := range emailTemplateVariables {
			if sample, ok := samples[key]; ok {
				replacement = sample
			}
			value = strings.ReplaceAll(value, "{"+key+"}", replacement)
		}
		return value, nil
	}
	previewSubject, err := render(subject)
	if err != nil {
		return emailTemplate{}, "", err
	}
	previewBody, err := render(body)
	if err != nil {
		return emailTemplate{}, "", err
	}
	return emailTemplate{Name: name, Subject: previewSubject, Body: body}, previewBody, nil
}

func (s *Server) emailTemplateSampleVariables(adminEmail string) map[string]string {
	values := make(map[string]string, len(emailTemplateVariables))
	for name, value := range emailTemplateVariables {
		values[name] = value
	}
	if s != nil && s.config != nil {
		if s.config.Server.ApplicationName != "" {
			values["app_name"] = s.config.Server.ApplicationName
		}
		if baseURL := s.authLifecycleBaseURL(); baseURL != "" {
			values["app_url"] = baseURL
			values["fqdn"] = requestURLHostname(baseURL)
		}
	}
	if adminEmail != "" {
		values["admin_email"] = adminEmail
	}
	return values
}

func parseEmailTemplate(name, content string) (emailTemplate, error) {
	first, rest, ok := strings.Cut(content, "\n")
	if !ok || !strings.HasPrefix(first, "Subject: ") {
		return emailTemplate{}, errors.New("template must start with a subject line")
	}
	if !strings.HasPrefix(rest, "---\n") {
		return emailTemplate{}, errors.New("template must contain a --- separator")
	}
	body := strings.TrimPrefix(rest, "---\n")
	subject := strings.TrimSpace(strings.TrimPrefix(first, "Subject: "))
	body = strings.TrimSpace(body)
	if subject == "" || body == "" {
		return emailTemplate{}, errors.New("subject and body are required")
	}
	if err := validateEmailTemplateVariables(name, subject+"\n"+body); err != nil {
		return emailTemplate{}, err
	}
	return emailTemplate{Name: name, Subject: subject, Body: body}, nil
}

func validEmailTemplateName(name string) bool {
	_, ok := defaultEmailTemplateNames[name]
	return ok && name != "" && filepath.Base(name) == name
}

func validateEmailTemplateVariables(name, content string) error {
	known := make(map[string]struct{}, len(globalEmailTemplateVariables))
	for variable := range globalEmailTemplateVariables {
		known[variable] = struct{}{}
	}
	for _, variable := range emailTemplateSpecificVariables[name] {
		known[variable] = struct{}{}
	}
	defaultBody, err := emailTemplateDefaults.ReadFile("template/email/" + name + ".tmpl")
	if err != nil {
		return fmt.Errorf("read embedded email template %s: %w", name, err)
	}
	for _, match := range emailTemplateVariable.FindAllStringSubmatch(string(defaultBody), -1) {
		known[match[1]] = struct{}{}
	}
	for lineNumber, line := range strings.Split(content, "\n") {
		cleaned := emailTemplateVariable.ReplaceAllStringFunc(line, func(value string) string {
			match := emailTemplateVariable.FindStringSubmatch(value)
			if len(match) != 2 {
				return value
			}
			if _, ok := known[match[1]]; !ok {
				return value
			}
			return ""
		})
		for _, match := range emailTemplateVariable.FindAllStringSubmatch(line, -1) {
			if _, ok := known[match[1]]; !ok {
				return fmt.Errorf("unknown variable: {%s}; did you mean {%s}?", match[1], closestEmailTemplateVariable(match[1], known))
			}
		}
		if strings.ContainsAny(cleaned, "{}") {
			return fmt.Errorf("invalid template syntax at line %d", lineNumber+1)
		}
	}
	if defaultEmailTemplateNames[name] && !strings.Contains(content, "{recipient_email}") {
		return errors.New("account emails must include {recipient_email}")
	}
	return nil
}

func closestEmailTemplateVariable(input string, known map[string]struct{}) string {
	closest := "fqdn"
	bestDistance := len(input) + 1
	for candidate := range known {
		distance := emailVariableEditDistance(input, candidate)
		if distance < bestDistance {
			closest, bestDistance = candidate, distance
		}
	}
	return closest
}

func emailVariableEditDistance(left, right string) int {
	previous := make([]int, len(right)+1)
	for index := range previous {
		previous[index] = index
	}
	for leftIndex, leftRune := range left {
		current := make([]int, len(right)+1)
		current[0] = leftIndex + 1
		for rightIndex, rightRune := range right {
			cost := 0
			if leftRune != rightRune {
				cost = 1
			}
			current[rightIndex+1] = min(current[rightIndex]+1, previous[rightIndex+1]+1, previous[rightIndex]+cost)
		}
		previous = current
	}
	return previous[len(right)]
}

func emailTemplateVariablesFor(name string) ([]string, error) {
	if !validEmailTemplateName(name) {
		return nil, fs.ErrNotExist
	}
	content, err := emailTemplateDefaults.ReadFile("template/email/" + name + ".tmpl")
	if err != nil {
		return nil, err
	}
	variables := make(map[string]struct{}, len(globalEmailTemplateVariables))
	for name := range globalEmailTemplateVariables {
		variables[name] = struct{}{}
	}
	for _, name := range emailTemplateSpecificVariables[name] {
		variables[name] = struct{}{}
	}
	for _, match := range emailTemplateVariable.FindAllStringSubmatch(string(content), -1) {
		variables[match[1]] = struct{}{}
	}
	result := make([]string, 0, len(variables))
	for name := range variables {
		result = append(result, name)
	}
	sort.Strings(result)
	return result, nil
}

func renderEmailTemplate(tmpl emailTemplate, variables map[string]string) (string, string, error) {
	values := make(map[string]string, len(emailTemplateVariables)+len(variables))
	for key, value := range emailTemplateVariables {
		values[key] = value
	}
	for key, value := range variables {
		values[key] = value
	}
	render := func(source string) string {
		for key, value := range values {
			source = strings.ReplaceAll(source, "{"+key+"}", value)
		}
		return source
	}
	return render(tmpl.Subject), render(tmpl.Body), nil
}

// SendSystemEmailTemplate sends a configured non-account template to an
// operator contact during startup lifecycle transitions.
func SendSystemEmailTemplate(ctx context.Context, cfg *config.Config, name, recipient string, variables map[string]string) error {
	if cfg == nil || !cfg.Server.Email.Enabled {
		return errEmailSMTPUnavailable
	}
	address, err := mail.ParseAddress(strings.TrimSpace(recipient))
	if err != nil || address.Address != strings.TrimSpace(recipient) {
		return errors.New("invalid recipient address")
	}
	templateServer := &Server{config: cfg}
	tmpl, err := templateServer.loadEmailTemplate(name)
	if err != nil {
		return err
	}
	values := make(map[string]string, len(variables)+4)
	values["app_name"] = cfg.Server.ApplicationName
	values["app_url"] = strings.TrimSpace(cfg.Server.PublicOrigin)
	if values["app_url"] == "" && cfg.Server.Domain != "" {
		values["app_url"] = "https://" + cfg.Server.Domain
	}
	values["fqdn"] = cfg.Server.Domain
	values["timestamp"] = time.Now().UTC().Format(time.RFC3339)
	for key, value := range variables {
		values[key] = value
	}
	subject, body, err := renderEmailTemplate(tmpl, values)
	if err != nil {
		return err
	}
	return NewSMTPMailer(cfg.Server.Email).Send(ctx, EmailMessage{To: address.Address, Subject: subject, Text: body, HTML: plainTextToHTML(body)})
}

func (s *Server) handleAdminEmailTemplatesAPI(w http.ResponseWriter, r *http.Request, suffix, adminEmail string) {
	suffix = strings.Trim(suffix, "/")
	if suffix == "" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		templates, err := s.listEmailTemplates()
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "email templates could not be loaded")
			return
		}
		apiresponse.Success(w, templates)
		return
	}
	parts := strings.Split(suffix, "/")
	name := parts[0]
	if !validEmailTemplateName(name) {
		http.NotFound(w, r)
		return
	}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			tmpl, err := s.loadEmailTemplate(name)
			if err != nil {
				apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "email template could not be loaded")
				return
			}
			apiresponse.Success(w, tmpl)
		case http.MethodPut:
			var request struct {
				Subject string `json:"subject"`
				Body    string `json:"body"`
			}
			if !decodeEmailTemplateJSON(w, r, &request) {
				return
			}
			tmpl, err := s.saveEmailTemplate(name, request.Subject, request.Body)
			if err != nil {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
				return
			}
			apiresponse.Success(w, tmpl)
		default:
			w.Header().Set("Allow", "GET, PUT")
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		}
		return
	}
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	switch parts[1] {
	case "test":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		var request struct {
			To      string `json:"to"`
			Subject string `json:"subject"`
			Body    string `json:"body"`
		}
		if !decodeEmailTemplateJSON(w, r, &request) {
			return
		}
		if strings.TrimSpace(request.To) == "" {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "errors.recipient_address_required")
			return
		}
		address, addressErr := mail.ParseAddress(request.To)
		if addressErr != nil || address.Address != request.To {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "errors.recipient_address_required")
			return
		}
		template, subject, err := s.sendEmailTemplateTest(r.Context(), name, request.To, request.Subject, request.Body, adminEmail)
		if err != nil {
			if errors.Is(err, errEmailSMTPUnavailable) {
				apiresponse.ErrorWithStatus(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "SMTP delivery is not available")
			} else if errors.Is(err, errEmailTemplateDelivery) {
				apiresponse.ErrorWithStatus(w, http.StatusBadGateway, "EMAIL_DELIVERY_FAILED", "the test email could not be delivered")
			} else if errors.Is(err, fs.ErrNotExist) {
				http.NotFound(w, r)
			} else {
				apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "the email template could not be rendered or delivered")
			}
			return
		}
		if account := admin.FromContext(r.Context()); account != nil && s.auditService != nil {
			_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "email.template_test", "email_template", 0, "template="+name+" recipient="+request.To, true, nil)
		}
		apiresponse.Success(w, map[string]string{"sent_to": request.To, "template": template.Name, "subject": subject})
	case "reset":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		if err := s.resetEmailTemplate(name); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "email template could not be reset")
			return
		}
		tmpl, err := s.loadEmailTemplate(name)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "default email template could not be loaded")
			return
		}
		apiresponse.Success(w, tmpl)
	case "preview":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		var request struct {
			Subject string `json:"subject"`
			Body    string `json:"body"`
		}
		if !decodeEmailTemplateJSON(w, r, &request) {
			return
		}
		tmpl, body, err := s.previewEmailTemplate(name, request.Subject, request.Body, adminEmail)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
			return
		}
		apiresponse.Success(w, map[string]string{"name": name, "subject": tmpl.Subject, "body": body})
	default:
		http.NotFound(w, r)
	}
}

var errEmailSMTPUnavailable = errors.New("SMTP delivery is not available")
var errEmailTemplateDelivery = errors.New("email template test delivery failed")

func (s *Server) sendEmailTemplateTest(ctx context.Context, name, recipient, subject, body, adminEmail string) (emailTemplate, string, error) {
	address, err := mail.ParseAddress(recipient)
	if err != nil || address.Address != recipient {
		return emailTemplate{}, "", errors.New("invalid recipient address")
	}
	template, err := s.loadEmailTemplate(name)
	if err != nil {
		return emailTemplate{}, "", err
	}
	if strings.TrimSpace(subject) == "" {
		subject = template.Subject
	}
	if strings.TrimSpace(body) == "" {
		body = template.Body
	}
	if err := validateEmailTemplateVariables(name, subject+"\n"+body); err != nil {
		return emailTemplate{}, "", err
	}
	if s.emailMailer == nil || !s.emailMailer.Configured() {
		return emailTemplate{}, "", errEmailSMTPUnavailable
	}
	variables := s.emailTemplateSampleVariables(adminEmail)
	variables["recipient_email"] = recipient
	subject, renderedBody, err := renderEmailTemplate(emailTemplate{Name: name, Subject: subject, Body: body}, variables)
	if err != nil {
		return emailTemplate{}, "", err
	}
	subject = "[TEST] " + subject
	if err := s.emailMailer.Send(ctx, EmailMessage{To: recipient, Subject: subject, Text: renderedBody}); err != nil {
		return emailTemplate{}, "", fmt.Errorf("%w: %w", errEmailTemplateDelivery, err)
	}
	return emailTemplate{Name: name, Subject: subject, Body: body}, subject, nil
}

func decodeEmailTemplateJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid email template request")
		return false
	}
	return true
}
