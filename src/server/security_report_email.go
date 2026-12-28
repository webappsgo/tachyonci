package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/notification"
	"github.com/webappsgo/tachyonci/src/paths"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
)

func encryptResearcherMessage(ctx context.Context, message, keyReference string) (string, error) {
	keyText, err := loadResearcherPublicKey(ctx, keyReference)
	if err != nil {
		return "", err
	}
	entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(keyText))
	if err != nil || len(entities) == 0 {
		return "", errors.New("researcher public key is invalid")
	}
	var ciphertext bytes.Buffer
	writer, err := openpgp.Encrypt(&ciphertext, entities, nil, nil, nil)
	if err != nil {
		return "", err
	}
	if _, err := io.WriteString(writer, message); err != nil {
		_ = writer.Close()
		return "", err
	}
	if err := writer.Close(); err != nil {
		return "", err
	}
	return ciphertext.String(), nil
}

func loadResearcherPublicKey(ctx context.Context, reference string) (string, error) {
	if strings.HasPrefix(reference, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		return reference, nil
	}
	parsed, err := url.ParseRequestURI(reference)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return "", errors.New("researcher key URL is invalid")
	}
	host := parsed.Hostname()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return "", errors.New("researcher key host could not be resolved")
	}
	for _, address := range addresses {
		ip, ok := netip.AddrFromSlice(address.IP)
		if !ok || isPrivateResearcherKeyAddress(ip.Unmap()) {
			return "", errors.New("researcher key host is not public")
		}
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	if port != "443" {
		return "", errors.New("researcher key URL must use HTTPS port 443")
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var last error
		for _, address := range addresses {
			connection, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, net.JoinHostPort(address.IP.String(), port))
			if err == nil {
				return connection, nil
			}
			last = err
		}
		return nil, last
	}}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return "", err
	}
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("fetch researcher public key: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("researcher public key returned HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 64*1024+1))
	if err != nil || len(data) > 64*1024 {
		return "", errors.New("researcher public key response is invalid")
	}
	return string(data), nil
}

func isPrivateResearcherKeyAddress(address netip.Addr) bool {
	shared := netip.MustParsePrefix("100.64.0.0/10")
	return !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsUnspecified() || address.IsMulticast() || shared.Contains(address)
}

func (s *Server) sendResearcherAcknowledgment(r *http.Request, trackingID, token, email, keyReference string) bool {
	if s.emailMailer == nil || !s.emailMailer.Configured() || strings.TrimSpace(email) == "" {
		return false
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email {
		return false
	}
	if r == nil {
		return false
	}
	ctx := r.Context()
	base := s.authLifecycleBaseURL(r)
	if base == "" {
		return false
	}
	statusURL := base + "/server/security/report/" + trackingID + "?token=" + url.QueryEscape(token)
	tmpl, err := s.loadEmailTemplate("security_report_acknowledgment")
	if err != nil {
		_ = s.requestLogger.writeSecurity("security.report_acknowledgment_skipped reason=template")
		return false
	}
	subject, body, _ := renderEmailTemplate(tmpl, map[string]string{
		"app_name": s.config.Server.ApplicationName, "app_url": base, "fqdn": requestURLHostname(base),
		"recipient_email": email, "tracking_id": trackingID, "status_url": statusURL,
	})
	if keyReference != "" {
		encrypted, err := encryptResearcherMessage(ctx, body, keyReference)
		if err != nil {
			_ = s.requestLogger.writeSecurity("security.report_acknowledgment_skipped reason=researcher_key")
			return false
		}
		body = encrypted
	}
	if err := s.sendAuthLifecycleEmail(ctx, email, subject, body); err != nil {
		_ = s.requestLogger.writeSecurity("security.report_acknowledgment_skipped reason=delivery")
		return false
	}
	return true
}

func (s *Server) sendSecurityReportNotification(ctx context.Context, trackingID string) bool {
	if s == nil || s.config == nil || s.securityReportService == nil {
		return false
	}
	report, err := s.securityReportService.GetEncrypted(ctx, trackingID)
	if err != nil || len(report.BodyEncrypted) == 0 {
		return false
	}
	notified := s.sendSecurityReportWebhooks(ctx, report)
	if s.emailMailer == nil || !s.emailMailer.Configured() {
		return notified
	}
	securityRecipient := strings.TrimSpace(s.config.Server.Contact.Security.Email)
	if securityRecipient == "" {
		adminRecipient := strings.TrimSpace(s.config.Server.Contact.Admin.Email)
		if adminRecipient == "" {
			return notified
		}
		body := fmt.Sprintf("A security report was received.\nTracking ID: %s\nReview it in Security → Reports or export it with: %s --maintenance security export %s --output FILE\n", report.TrackingID, paths.ProjectName, report.TrackingID)
		return s.emailMailer.Send(ctx, EmailMessage{To: adminRecipient, Subject: "Security report received: " + report.TrackingID, Text: body}) == nil || notified
	}
	filename := report.TrackingID + ".encrypted"
	warning := "The attached security report is encrypted with the project's PGP key."
	contentType := "application/pgp-encrypted"
	if report.BodyAlgorithm != "pgp" {
		if report.BodyAlgorithm != "aes-256-gcm" {
			return false
		}
		filename = report.TrackingID + ".aes256gcm.enc"
		contentType = "application/octet-stream"
		warning = "The attached security report is encrypted with the server's security.encryption_key. Use the maintenance security export command to obtain the encrypted notification file."
	}
	body := fmt.Sprintf("An encrypted security report was received.\nTracking ID: %s\n%s\n", report.TrackingID, warning)
	message := EmailMessage{
		To: securityRecipient, Subject: "Encrypted security report: " + report.TrackingID, Text: body,
		Attachments: []EmailAttachment{{Name: filename, ContentType: contentType, Data: report.BodyEncrypted}},
	}
	return s.emailMailer.Send(ctx, message) == nil || notified
}

func (s *Server) sendSecurityReportWebhooks(ctx context.Context, report securityreports.EncryptedReport) bool {
	if s.config == nil {
		return false
	}
	if overlay, ok := ctx.Value(overlayRequestContextKey{}).(overlayRequestInfo); ok && (overlay.kind == overlayRequestTor || overlay.kind == overlayRequestI2P) {
		for _, role := range []config.ContactRoleConfig{s.config.Server.Contact.Security, s.config.Server.Contact.Admin} {
			for _, endpoint := range role.Webhooks {
				if strings.TrimSpace(endpoint) != "" {
					log.Printf("WARN: contact webhook notification skipped for security.report_received over Tor or I2P")
					return false
				}
			}
		}
		return false
	}
	summary := fmt.Sprintf("A security report was received.\nSeverity: %s\nTracking ID: %s\nComponent: %s\nReview it in Security → Reports or export it with: %s --maintenance security export %s --output FILE", report.Severity, report.TrackingID, report.Component, paths.ProjectName, report.TrackingID)
	eventTime := report.CreatedAt.UTC().Truncate(time.Second)
	if eventTime.IsZero() {
		eventTime = time.Now().UTC().Truncate(time.Second)
	}
	delivered := false
	for _, transport := range []string{"telegram", "discord", "slack", "generic"} {
		role := "security"
		endpoint := strings.TrimSpace(s.config.Server.Contact.Security.Webhooks[transport])
		if endpoint == "" {
			role = "admin"
			endpoint = strings.TrimSpace(s.config.Server.Contact.Admin.Webhooks[transport])
		}
		if endpoint == "" {
			continue
		}
		secret, err := config.LoadOrCreateContactWebhookSecret(role, transport, s.config.EncryptionKey)
		if err != nil {
			s.logContactWebhookFailure(role, transport)
			continue
		}
		deliveryID, err := notification.NewContactWebhookID(time.Now().UTC())
		if err != nil {
			s.logContactWebhookFailure(role, transport)
			continue
		}
		event := notification.ContactWebhookEvent{
			Role: role, Event: "security.report_received", Subject: "Security report received",
			Body: summary, Severity: report.Severity, Timestamp: eventTime.Format("2006-01-02T15:04:05Z"),
			ProjectName: paths.ProjectName, ProjectVersion: config.Version(), TrackingID: report.TrackingID, DeliveryID: deliveryID,
		}
		if err := notification.SendContactWebhook(ctx, transport, endpoint, secret, event, s.contactWebhookHTTPClient); err != nil {
			var deliveryErr *notification.ContactWebhookDeliveryError
			if errors.As(err, &deliveryErr) && deliveryErr.Retryable && s.enqueueContactWebhookRetry(notification.ContactWebhookRetry{
				Transport: transport, Endpoint: endpoint, Secret: secret, Event: event,
				Client: s.contactWebhookHTTPClient, InitialRetryAfter: deliveryErr.RetryAfter,
			}) {
				continue
			}
			s.logContactWebhookFailure(role, transport)
			continue
		}
		delivered = true
	}
	return delivered
}

func (s *Server) enqueueContactWebhookRetry(job notification.ContactWebhookRetry) bool {
	if s == nil {
		return false
	}
	s.contactWebhookRetryQueueMu.Lock()
	defer s.contactWebhookRetryQueueMu.Unlock()
	if s.contactWebhookRetryQueue == nil {
		ctx := s.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		s.contactWebhookRetryQueue = notification.NewContactWebhookRetryQueue(ctx, 1000, 10, func(failed notification.ContactWebhookRetry) {
			s.logContactWebhookFailure(failed.Event.Role, failed.Transport)
		})
	}
	return s.contactWebhookRetryQueue.Enqueue(job)
}

func (s *Server) logContactWebhookFailure(role, transport string) {
	if s == nil || s.requestLogger == nil {
		return
	}
	key := role + "." + transport
	now := time.Now()
	s.contactWebhookFailureMu.Lock()
	if s.contactWebhookFailureTimes != nil && now.Sub(s.contactWebhookFailureTimes[key]) < time.Minute {
		s.contactWebhookFailureMu.Unlock()
		return
	}
	if s.contactWebhookFailureTimes == nil {
		s.contactWebhookFailureTimes = make(map[string]time.Time)
	}
	s.contactWebhookFailureTimes[key] = now
	s.contactWebhookFailureMu.Unlock()
	_ = s.requestLogger.writeSecurity(fmt.Sprintf("notify.webhook_failed role=%s transport=%s event=security.report_received reason=delivery", role, transport))
}
