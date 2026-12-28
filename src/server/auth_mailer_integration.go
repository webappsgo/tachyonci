package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

func (s *Server) sendAuthLifecycleEmail(ctx context.Context, recipient, subject, body string) error {
	if s == nil || s.config == nil || s.emailMailer == nil || !s.emailMailer.Configured() {
		return errors.New("email delivery is not configured")
	}
	return s.emailMailer.Send(ctx, EmailMessage{To: recipient, Subject: subject, Text: body, HTML: plainTextToHTML(body)})
}

func (s *Server) sendAuthLifecycleTemplate(ctx context.Context, name, recipient string, variables map[string]string, requests ...*http.Request) error {
	if s == nil || s.emailMailer == nil || !s.emailMailer.Configured() {
		return errors.New("email delivery is not configured")
	}
	tmpl, err := s.loadEmailTemplate(name)
	if err != nil {
		return err
	}
	baseURL := s.authLifecycleBaseURL()
	if len(requests) > 0 && requests[0] != nil {
		baseURL = s.authLifecycleBaseURL(requests[0])
	}
	fqdn := requestURLHostname(baseURL)
	values := map[string]string{
		"app_name":        s.config.Server.ApplicationName,
		"app_url":         baseURL,
		"fqdn":            fqdn,
		"recipient_email": recipient,
		"timestamp":       time.Now().UTC().Format(time.RFC3339),
		"year":            strconv.Itoa(time.Now().UTC().Year()),
	}
	for key, value := range variables {
		values[key] = value
	}
	subject, body, err := renderEmailTemplate(tmpl, values)
	if err != nil {
		return err
	}
	return s.emailMailer.Send(ctx, EmailMessage{To: recipient, Subject: subject, Text: body})
}

func requestURLHostname(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}
