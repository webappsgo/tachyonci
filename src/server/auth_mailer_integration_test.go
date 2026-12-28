package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestSMTPMailerComposesEncryptedReportAttachment(t *testing.T) {
	mailer := NewSMTPMailer(config.EmailConfig{FromName: "TachyonCI", FromEmail: "no-reply@example.test"})
	attachment := []byte{0x00, 0x01, 0x02, 0xfd, 0xfe, 0xff}
	encoded, err := mailer.compose(EmailMessage{
		To: "security@example.test", Subject: "Encrypted security report: sec_0123456789abcdef",
		Text:        "An encrypted report is attached.",
		Attachments: []EmailAttachment{{Name: "sec_0123456789abcdef.encrypted", ContentType: "application/pgp-encrypted", Data: attachment}},
	}, &mail.Address{Address: "security@example.test"}, &mail.Address{Address: "no-reply@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	message, err := mail.ReadMessage(bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	mediaType, parameters, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/mixed" {
		t.Fatalf("message content type = %q (%v), error = %v", mediaType, parameters, err)
	}
	mixed := multipart.NewReader(message.Body, parameters["boundary"])
	for {
		part, err := mixed.NextPart()
		if err != nil {
			t.Fatalf("encrypted attachment missing: %v", err)
		}
		partType, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if err != nil {
			t.Fatal(err)
		}
		if partType != "application/pgp-encrypted" {
			continue
		}
		disposition, dispositionParameters, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		if err != nil || disposition != "attachment" || dispositionParameters["filename"] != "sec_0123456789abcdef.encrypted" {
			t.Fatalf("attachment disposition = %q %v, error = %v", disposition, dispositionParameters, err)
		}
		if part.Header.Get("Content-Transfer-Encoding") != "base64" {
			t.Fatalf("attachment encoding = %q", part.Header.Get("Content-Transfer-Encoding"))
		}
		decoded, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, part))
		if err != nil || !bytes.Equal(decoded, attachment) {
			t.Fatalf("attachment bytes = %v, error = %v", decoded, err)
		}
		return
	}
}

func TestAuthLifecycleEmailUsesCustomTemplateAndConfiguredSMTP(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	message := make(chan string, 1)
	serverErr := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer func() { _ = connection.Close() }()
		reader := bufio.NewReader(connection)
		if _, err := fmt.Fprint(connection, "220 local.test ESMTP\r\n"); err != nil {
			serverErr <- err
			return
		}
		var data strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				serverErr <- err
				return
			}
			command := strings.TrimRight(line, "\r\n")
			switch {
			case strings.HasPrefix(command, "EHLO "):
				_, err = fmt.Fprint(connection, "250-local.test\r\n250 OK\r\n")
			case strings.HasPrefix(command, "MAIL FROM:") || strings.HasPrefix(command, "RCPT TO:"):
				_, err = fmt.Fprint(connection, "250 OK\r\n")
			case command == "DATA":
				_, err = fmt.Fprint(connection, "354 send content\r\n")
				if err == nil {
					for {
						line, err = reader.ReadString('\n')
						if err != nil {
							break
						}
						if line == ".\r\n" {
							break
						}
						data.WriteString(line)
					}
				}
				if err == nil {
					message <- data.String()
					_, err = fmt.Fprint(connection, "250 queued\r\n")
				}
			case command == "QUIT":
				_, err = fmt.Fprint(connection, "221 bye\r\n")
				if err == nil {
					return
				}
			default:
				_, err = fmt.Fprint(connection, "250 OK\r\n")
			}
			if err != nil {
				serverErr <- err
				return
			}
		}
	}()
	settings := config.EmailConfig{
		Configured: true, Enabled: true, SMTPHost: "127.0.0.1", SMTPPort: listener.Addr().(*net.TCPAddr).Port,
		SMTPTLS: "none", FromName: "TachyonCI test", FromEmail: "no-reply@example.test",
	}
	srv.config.Server.Email = settings
	srv.emailMailer = NewSMTPMailer(settings)
	if _, err := srv.saveEmailTemplate("password_reset", "Reset for {app_name}", "Recipient: {recipient_email}\nReset here: {reset_link}\nExpires: {expires}"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err = srv.sendAuthLifecycleTemplate(ctx, "password_reset", "person@example.test", map[string]string{
		"reset_link": "https://tachyonci.test/reset/one-time", "expires": "30 minutes",
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-message:
		for _, want := range []string{"Subject: Reset for TachyonCI test", "MIME-Version: 1.0", "Auto-Submitted: auto-generated", "Content-Type: multipart/alternative", "Content-Type: text/plain; charset=UTF-8", "Content-Type: text/html; charset=UTF-8", "Recipient: person@example.test", "https://tachyonci.test/reset/one-time", "Expires: 30 minutes"} {
			if !strings.Contains(got, want) {
				t.Errorf("delivered email omitted %q: %s", want, got)
			}
		}
	case err := <-serverErr:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal("SMTP fixture did not receive the test email")
	}
}
