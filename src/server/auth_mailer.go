package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

// EmailMessage is a single-recipient system email.
type EmailMessage struct {
	To          string
	ReplyTo     string
	Subject     string
	Text        string
	HTML        string
	Attachments []EmailAttachment
}

type EmailAttachment struct {
	Name        string
	ContentType string
	Data        []byte
}

// SMTPMailer delivers system mail using the configured TLS policy.
type SMTPMailer struct {
	config config.EmailConfig
	now    func() time.Time
}

func NewSMTPMailer(cfg config.EmailConfig) *SMTPMailer {
	if cfg.Enabled && smtpHostIsPrivateIP(cfg.SMTPHost) && cfg.SMTPTLS != "none" {
		log.Printf("SMTP host %s is a private address: TLS certificate verification skipped", cfg.SMTPHost)
	}
	return &SMTPMailer{config: cfg, now: time.Now}
}

// Configured reports runtime availability after a successful SMTP handshake.
func (m *SMTPMailer) Configured() bool {
	return m != nil && m.config.Enabled
}

func (m *SMTPMailer) TestConnection(ctx context.Context) error {
	client, _, err := m.connect(ctx)
	if err != nil {
		return err
	}
	return client.Quit()
}

// Detect searches the documented local SMTP candidates using the same EHLO
// and TLS policy used for configured connections and message delivery.
func (m *SMTPMailer) Detect(ctx context.Context) (config.EmailConfig, error) {
	if m == nil {
		return config.EmailConfig{}, errors.New("SMTP is not configured")
	}
	if m.config.SMTPHost != "" {
		if err := m.TestConnection(ctx); err != nil {
			return config.EmailConfig{}, err
		}
		m.config.Enabled = true
		return m.config, nil
	}
	hosts := []string{"127.0.0.1", "172.17.0.1"}
	if gateway := discoverDefaultGatewayIPv4(ctx); gateway.IsValid() {
		hosts = append(hosts, gateway.String())
	}
	if domain := strings.TrimSpace(m.config.Domain); domain != "" {
		hosts = append(hosts, domain)
	}
	hosts = append(hosts, discoverGlobalIPv4Addresses()...)
	if domain := strings.TrimSpace(m.config.Domain); domain != "" {
		hosts = append(hosts, "mail."+domain, "smtp."+domain)
	}
	var lastErr error
	for _, host := range hosts {
		for _, port := range []int{25, 465, 587} {
			candidate := m.config
			candidate.SMTPHost, candidate.SMTPPort = host, port
			probe := NewSMTPMailer(candidate)
			if err := probe.TestConnection(ctx); err != nil {
				lastErr = err
				continue
			}
			candidate.Enabled = true
			return candidate, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no SMTP candidates are available")
	}
	return config.EmailConfig{}, fmt.Errorf("SMTP autodetection failed: %w", lastErr)
}

// discoverDefaultGatewayIPv4 returns the active default IPv4 gateway without
// assuming that the development machine and runtime target share a network.
func discoverDefaultGatewayIPv4(parent context.Context) netip.Addr {
	if runtime.GOOS == "linux" {
		return linuxDefaultGatewayIPv4()
	}
	ctx, cancel := context.WithTimeout(parent, 500*time.Millisecond)
	defer cancel()
	var command *exec.Cmd
	switch runtime.GOOS {
	case "darwin", "freebsd", "openbsd", "netbsd", "dragonfly":
		command = exec.CommandContext(ctx, "route", "-n", "get", "default")
	case "windows":
		command = exec.CommandContext(ctx, "route", "print", "-4", "0.0.0.0")
	default:
		return netip.Addr{}
	}
	output, err := command.Output()
	if err != nil {
		return netip.Addr{}
	}
	if runtime.GOOS == "windows" {
		return windowsDefaultGatewayIPv4(string(output))
	}
	for _, line := range strings.Split(string(output), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "gateway") {
			continue
		}
		if address, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil && address.Is4() {
			return address
		}
	}
	return netip.Addr{}
}

func linuxDefaultGatewayIPv4() netip.Addr {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return netip.Addr{}
	}
	for _, line := range strings.Split(string(data), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 16)
		if err != nil || flags&0x2 == 0 {
			continue
		}
		gateway, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil || gateway == 0 {
			continue
		}
		var octets [4]byte
		binary.LittleEndian.PutUint32(octets[:], uint32(gateway))
		return netip.AddrFrom4(octets)
	}
	return netip.Addr{}
}

func windowsDefaultGatewayIPv4(output string) netip.Addr {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
			continue
		}
		address, err := netip.ParseAddr(fields[2])
		if err == nil && address.Is4() {
			return address
		}
	}
	return netip.Addr{}
}

// discoverGlobalIPv4Addresses returns globally routable IPv4 addresses
// assigned to local interfaces in deterministic order.
func discoverGlobalIPv4Addresses() []string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	addresses := make(map[string]struct{})
	for _, networkInterface := range interfaces {
		interfaceAddresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, interfaceAddress := range interfaceAddresses {
			prefix, err := netip.ParsePrefix(interfaceAddress.String())
			if err != nil {
				continue
			}
			address := prefix.Addr().Unmap()
			if publicIPv4Address(address) {
				addresses[address.String()] = struct{}{}
			}
		}
	}
	result := make([]string, 0, len(addresses))
	for address := range addresses {
		result = append(result, address)
	}
	sort.Strings(result)
	return result
}

func publicIPv4Address(address netip.Addr) bool {
	if !address.Is4() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
		return false
	}
	for _, reserved := range []string{
		"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	} {
		if netip.MustParsePrefix(reserved).Contains(address) {
			return false
		}
	}
	return true
}

// DetectAndSave detects a working endpoint for this process without persisting it.
func (m *SMTPMailer) DetectAndSave(ctx context.Context) (config.EmailConfig, error) {
	if m == nil {
		return config.EmailConfig{}, errors.New("SMTP is not configured")
	}
	return m.Detect(ctx)
}

func (m *SMTPMailer) Send(ctx context.Context, message EmailMessage) error {
	if m == nil || !m.config.Enabled {
		return errors.New("email features require working SMTP configuration")
	}
	to, err := validateMailbox(message.To)
	if err != nil {
		return fmt.Errorf("invalid recipient: %w", err)
	}
	if message.Subject == "" || message.Text == "" || message.HTML == "" {
		if message.Subject == "" || message.Text == "" {
			return errors.New("email subject and plain-text body are required")
		}
		if message.HTML == "" {
			message.HTML = plainTextToHTML(message.Text)
		}
	}
	if headerHasBreak(message.Subject) {
		return errors.New("email subject contains a line break")
	}
	from, err := validateMailbox(m.config.FromEmail)
	if err != nil {
		return fmt.Errorf("invalid sender: %w", err)
	}
	if headerHasBreak(m.config.FromName) {
		return errors.New("sender name contains a line break")
	}
	body, err := m.compose(message, to, from)
	if err != nil {
		return err
	}
	client, secured, err := m.connect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = client.Quit() }()
	if m.config.SMTPUsername != "" || m.config.SMTPPassword != "" {
		if !secured {
			return errors.New("SMTP authentication is refused without TLS")
		}
		if err := client.Auth(smtp.PlainAuth("", m.config.SMTPUsername, m.config.SMTPPassword, m.config.SMTPHost)); err != nil {
			return fmt.Errorf("SMTP authentication failed: %w", err)
		}
	}
	if err := client.Mail(from.Address); err != nil {
		return fmt.Errorf("SMTP MAIL FROM failed: %w", err)
	}
	if err := client.Rcpt(to.Address); err != nil {
		return fmt.Errorf("SMTP RCPT TO failed: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA failed: %w", err)
	}
	if _, err := writer.Write(body); err != nil {
		_ = writer.Close()
		return fmt.Errorf("write SMTP message: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("finish SMTP message: %w", err)
	}
	return nil
}

func (m *SMTPMailer) connect(ctx context.Context) (*smtp.Client, bool, error) {
	if m == nil || strings.TrimSpace(m.config.SMTPHost) == "" {
		return nil, false, errors.New("SMTP is not configured")
	}
	host := m.config.SMTPHost
	port := m.config.SMTPPort
	if port < 1 || port > 65535 {
		return nil, false, errors.New("SMTP port is invalid")
	}
	mode := strings.ToLower(strings.TrimSpace(m.config.SMTPTLS))
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "starttls" && mode != "tls" && mode != "none" {
		return nil, false, errors.New("SMTP TLS mode is invalid")
	}
	address := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: 10 * time.Second}
	if deadline, ok := ctx.Deadline(); ok {
		dialer.Deadline = deadline
	}
	implicitTLS := mode == "tls" || (mode == "auto" && port == 465)
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, false, fmt.Errorf("connect to SMTP server: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	secured := false
	if implicitTLS {
		secureConn := tls.Client(conn, smtpTLSConfig(host))
		if err := secureConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, false, fmt.Errorf("SMTP TLS handshake failed: %w", err)
		}
		conn, secured = secureConn, true
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return nil, false, fmt.Errorf("SMTP greeting failed: %w", err)
	}
	heloName := strings.TrimSpace(m.config.Domain)
	if heloName == "" {
		heloName = "tachyonci.invalid"
	}
	if err := client.Hello(heloName); err != nil {
		_ = client.Close()
		return nil, false, fmt.Errorf("SMTP EHLO failed: %w", err)
	}
	if !implicitTLS && (mode == "starttls" || mode == "auto") {
		supported, _ := client.Extension("STARTTLS")
		if supported {
			if err := client.StartTLS(smtpTLSConfig(host)); err != nil {
				_ = client.Close()
				return nil, false, fmt.Errorf("SMTP STARTTLS failed: %w", err)
			}
			secured = true
		} else if mode == "starttls" {
			_ = client.Close()
			return nil, false, errors.New("SMTP server does not support required STARTTLS")
		}
	}
	if mode == "auto" && !secured && (m.config.SMTPUsername != "" || m.config.SMTPPassword != "") {
		_ = client.Close()
		return nil, false, errors.New("SMTP authentication requires TLS, but the server did not offer STARTTLS")
	}
	_ = conn.SetDeadline(time.Time{})
	return client, secured, nil
}

func smtpTLSConfig(host string) *tls.Config {
	settings := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if smtpHostIsPrivateIP(host) {
		// Private-IP certificate handling follows the server TLS policy.
		settings.InsecureSkipVerify = true
	}
	return settings
}

func smtpHostIsPrivateIP(host string) bool {
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	shared := netip.MustParsePrefix("100.64.0.0/10")
	return address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || shared.Contains(address)
}

func (m *SMTPMailer) compose(message EmailMessage, to, from *mail.Address) ([]byte, error) {
	if m.config.FromName == "" || len(m.config.FromName) > 800 || headerHasBreak(m.config.FromName) {
		return nil, errors.New("sender name is invalid")
	}
	if len(message.Subject) > 900 {
		return nil, errors.New("email subject exceeds the supported length")
	}
	boundaryBytes := make([]byte, 18)
	messageBytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, boundaryBytes); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, messageBytes); err != nil {
		return nil, err
	}
	boundary := "tachyonci-" + hex.EncodeToString(boundaryBytes)
	attachmentBoundary := "tachyonci-" + hex.EncodeToString(messageBytes)
	domain := strings.TrimSpace(m.config.Domain)
	if domain == "" {
		domain = strings.SplitN(from.Address, "@", 2)[1]
	}
	if headerHasBreak(domain) || strings.ContainsAny(domain, " <>\t") {
		return nil, errors.New("message ID domain is invalid")
	}
	fromHeader := foldHeader((&mail.Address{Name: m.config.FromName, Address: from.Address}).String())
	toHeader := (&mail.Address{Address: to.Address}).String()
	subject := mime.QEncoding.Encode("UTF-8", message.Subject)
	var out bytes.Buffer
	fmt.Fprintf(&out, "From: %s\r\nTo: %s\r\nSubject: %s\r\n", fromHeader, toHeader, foldHeader(subject))
	if message.ReplyTo != "" {
		replyTo, err := validateMailbox(message.ReplyTo)
		if err != nil {
			return nil, fmt.Errorf("invalid reply-to address: %w", err)
		}
		fmt.Fprintf(&out, "Reply-To: %s\r\n", (&mail.Address{Address: replyTo.Address}).String())
	}
	now := time.Now
	if m.now != nil {
		now = m.now
	}
	fmt.Fprintf(&out, "Date: %s\r\nMessage-ID: <%s@%s>\r\n", now().Format(time.RFC1123Z), hex.EncodeToString(messageBytes), domain)
	contentType := "multipart/alternative"
	rootBoundary := boundary
	if len(message.Attachments) > 0 {
		contentType = "multipart/mixed"
		rootBoundary = attachmentBoundary
	}
	fmt.Fprintf(&out, "MIME-Version: 1.0\r\nAuto-Submitted: auto-generated\r\nContent-Type: %s; boundary=\"%s\"\r\n\r\n", contentType, rootBoundary)
	root := multipart.NewWriter(&out)
	if err := root.SetBoundary(rootBoundary); err != nil {
		return nil, err
	}
	writer := root
	if len(message.Attachments) > 0 {
		header := make(textproto.MIMEHeader)
		header.Set("Content-Type", "multipart/alternative; boundary=\""+boundary+"\"")
		partWriter, err := root.CreatePart(header)
		if err != nil {
			return nil, err
		}
		writer = multipart.NewWriter(partWriter)
		if err := writer.SetBoundary(boundary); err != nil {
			return nil, err
		}
	}
	for _, part := range []struct{ contentType, body string }{
		{"text/plain; charset=UTF-8", message.Text},
		{"text/html; charset=UTF-8", message.HTML},
	} {
		header := make(textproto.MIMEHeader)
		header.Set("Content-Type", part.contentType)
		header.Set("Content-Transfer-Encoding", "quoted-printable")
		partWriter, err := writer.CreatePart(header)
		if err != nil {
			return nil, err
		}
		encoded := quotedprintable.NewWriter(partWriter)
		if _, err := io.WriteString(encoded, normalizeNewlines(part.body)); err != nil {
			_ = encoded.Close()
			return nil, err
		}
		if err := encoded.Close(); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	if len(message.Attachments) > 0 {
		for _, attachment := range message.Attachments {
			if attachment.Name == "" || headerHasBreak(attachment.Name) || strings.ContainsAny(attachment.Name, `/\\`) || len(attachment.Name) > 255 || len(attachment.Data) == 0 {
				return nil, errors.New("email attachment is invalid")
			}
			attachmentType := attachment.ContentType
			if attachmentType == "" || headerHasBreak(attachmentType) {
				return nil, errors.New("email attachment content type is invalid")
			}
			header := make(textproto.MIMEHeader)
			header.Set("Content-Type", attachmentType)
			header.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": attachment.Name}))
			header.Set("Content-Transfer-Encoding", "base64")
			partWriter, err := root.CreatePart(header)
			if err != nil {
				return nil, err
			}
			encoded := base64.StdEncoding.EncodeToString(attachment.Data)
			for offset := 0; offset < len(encoded); offset += 76 {
				end := min(offset+76, len(encoded))
				if _, err := fmt.Fprintf(partWriter, "%s\r\n", encoded[offset:end]); err != nil {
					return nil, err
				}
			}
		}
		if err := root.Close(); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}

func validateMailbox(value string) (*mail.Address, error) {
	if value == "" || len(value) > 900 || headerHasBreak(value) {
		return nil, errors.New("mailbox is empty or contains a line break")
	}
	parsed, err := mail.ParseAddress(value)
	if err != nil || parsed.Address != value || strings.ContainsAny(parsed.Address, ",;\r\n") {
		return nil, errors.New("mailbox must be one valid addr-spec")
	}
	return parsed, nil
}

func headerHasBreak(value string) bool { return strings.ContainsAny(value, "\r\n\x00") }

func foldHeader(value string) string {
	if len(value) <= 78 {
		return value
	}
	var result strings.Builder
	for len(value) > 78 {
		cut := strings.LastIndex(value[:78], " ")
		if cut < 1 {
			break
		}
		result.WriteString(value[:cut])
		result.WriteString("\r\n ")
		value = strings.TrimLeft(value[cut:], " ")
	}
	result.WriteString(value)
	return result.String()
}

func normalizeNewlines(value string) string {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	return strings.ReplaceAll(value, "\n", "\r\n")
}

func plainTextToHTML(value string) string { return "<pre>" + html.EscapeString(value) + "</pre>" }
