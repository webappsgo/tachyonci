package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

func (s *Server) forwardAuditEvent(event *audit.AuditEvent) {
	if s == nil || s.requestLogger == nil || event == nil {
		return
	}
	entry, err := json.Marshal(map[string]any{
		"time": event.Timestamp.UTC().Format(time.RFC3339Nano), "action": event.Action,
		"category": event.Category, "severity": event.Severity, "resource": event.Resource,
		"success": event.Success,
	})
	if err != nil {
		return
	}
	s.requestLogger.forwardSyslog("audit", string(entry), s.requestLogger.syslogConfig())
}

func (s *Server) refreshSyslogSecrets(ctx context.Context, generated map[string][]byte) {
	if s == nil || s.requestLogger == nil {
		return
	}
	secrets := collectConfiguredSecretStrings(reflect.ValueOf(s.config), "", false, make(map[uintptr]bool))
	for _, value := range generated {
		if len(value) != 0 {
			secrets = append(secrets, string(value), base64.StdEncoding.EncodeToString(value))
		}
	}
	if values, err := config.ClusterJoinSecretValues(); err == nil {
		for _, value := range values {
			secrets = append(secrets, value)
		}
	}
	if s.db != nil {
		values, err := s.db.GetAppSecretValues(ctx,
			"installation_secret_previous", "cookie_signing_key_previous", "csrf_token_secret_previous",
			"encryption_key_previous", "encryption_key_rotation_audit", "installation_secret_rotation_audit",
		)
		if err == nil {
			for _, value := range values {
				secrets = append(secrets, value)
			}
		}
	}
	current, previous := s.installationSecretRing(time.Now().UTC())
	for _, value := range [][]byte{current, previous} {
		if len(value) != 0 {
			secrets = append(secrets, string(value), base64.StdEncoding.EncodeToString(value))
		}
	}
	sort.Strings(secrets)
	unique := secrets[:0]
	for _, value := range secrets {
		if value != "" && (len(unique) == 0 || unique[len(unique)-1] != value) {
			unique = append(unique, value)
		}
	}
	s.requestLogger.SetSyslogSecrets(unique...)
}

func collectConfiguredSecretStrings(value reflect.Value, fieldName string, inherited bool, seen map[uintptr]bool) []string {
	if !value.IsValid() {
		return nil
	}
	sensitive := inherited || sensitiveSyslogField(fieldName)
	for value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return nil
		}
		if value.Kind() == reflect.Pointer {
			pointer := value.Pointer()
			if seen[pointer] {
				return nil
			}
			seen[pointer] = true
		}
		value = value.Elem()
	}
	switch value.Kind() {
	case reflect.String:
		if sensitive && value.String() != "" {
			return []string{value.String()}
		}
	case reflect.Struct:
		var result []string
		for index := 0; index < value.NumField(); index++ {
			field := value.Type().Field(index)
			if field.PkgPath == "" {
				result = append(result, collectConfiguredSecretStrings(value.Field(index), field.Name, false, seen)...)
			}
		}
		return result
	case reflect.Map:
		if value.IsNil() {
			return nil
		}
		var result []string
		iterator := value.MapRange()
		for iterator.Next() {
			name := fieldName
			if iterator.Key().Kind() == reflect.String {
				name = iterator.Key().String()
			}
			result = append(result, collectConfiguredSecretStrings(iterator.Value(), name, sensitive, seen)...)
		}
		return result
	case reflect.Slice, reflect.Array:
		var result []string
		for index := 0; index < value.Len(); index++ {
			result = append(result, collectConfiguredSecretStrings(value.Index(index), fieldName, sensitive, seen)...)
		}
		return result
	}
	return nil
}

func sensitiveSyslogField(name string) bool {
	name = strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(name, "_", ""), "-", ""))
	return strings.Contains(name, "password") || strings.Contains(name, "token") ||
		strings.Contains(name, "secret") || strings.Contains(name, "credential") ||
		strings.Contains(name, "privatekey") || name == "key" || strings.HasSuffix(name, "apikey")
}

func writeSyslogMessage(ctx context.Context, settings config.SyslogConfig, kind, message string) error {
	address := settings.Address
	transport := strings.ToLower(settings.Transport)
	if transport == "" {
		transport = "udp"
	}
	network, address, err := normalizeSyslogTarget(address, transport)
	if err != nil {
		return err
	}
	dialer := net.Dialer{Timeout: 2 * time.Second}
	connection, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return err
	}
	defer func() { _ = connection.Close() }()
	if transport == "tls" {
		serverName, _, splitErr := net.SplitHostPort(address)
		if splitErr != nil {
			return fmt.Errorf("TLS syslog address must include a host and port")
		}
		tlsConfig, err := syslogTLSConfig(settings, serverName)
		if err != nil {
			return err
		}
		secure := tls.Client(connection, tlsConfig)
		if err := secure.HandshakeContext(ctx); err != nil {
			return err
		}
		connection = secure
	}
	hostname, _ := os.Hostname()
	hostname = strings.Join(strings.Fields(logASCII(hostname)), "_")
	if hostname == "" {
		hostname = "-"
	}
	appName := settings.AppName
	if appName == "" {
		appName = "tachyonci"
	}
	facility := syslogFacilityNumber(settings.Facility)
	severity, severityName := syslogSeverity(kind, message)
	priority := facility*8 + severity
	cleanMessage := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(message, "\r", " "), "\n", " "))
	cleanMessage = strings.Map(func(character rune) rune {
		if character < 0x20 || character == 0x7f {
			return '?'
		}
		return character
	}, cleanMessage)
	structuredData := fmt.Sprintf("[tachyonci kind=\"%s\" severity=\"%s\"]", escapeSyslogSD(kind), severityName)
	record := fmt.Sprintf("<%d>1 %s %s %s %d %s %s %s", priority, time.Now().UTC().Format(time.RFC3339Nano), hostname, appName, os.Getpid(), kind, structuredData, cleanMessage)
	if network == "tcp" || network == "unix" || transport == "tls" {
		record = strconv.Itoa(len([]byte(record))) + " " + record
	}
	_, err = connection.Write([]byte(record))
	return err
}

func syslogSeverity(kind, message string) (int, string) {
	upper := strings.ToUpper(message)
	switch {
	case strings.Contains(upper, "CRITICAL"), strings.Contains(upper, "FATAL"):
		return 2, "critical"
	case kind == "error" || strings.Contains(upper, "ERROR"):
		return 3, "err"
	case kind == "security" || strings.Contains(upper, "WARN"):
		return 4, "warning"
	case kind == "debug" || strings.Contains(upper, "DEBUG") || strings.Contains(upper, "TRACE"):
		return 7, "debug"
	default:
		return 6, "informational"
	}
}

func escapeSyslogSD(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return strings.ReplaceAll(value, "]", `\]`)
}

func normalizeSyslogTarget(address, transport string) (string, string, error) {
	if filepath.IsAbs(address) {
		switch transport {
		case "udp":
			return "unixgram", address, nil
		case "tcp":
			return "unix", address, nil
		default:
			return "", "", fmt.Errorf("TLS syslog requires a host and port")
		}
	}
	network := transport
	if transport == "tls" {
		network = "tcp"
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		if ip := net.ParseIP(strings.Trim(address, "[]")); ip == nil {
			host = address
		} else {
			host = ip.String()
		}
		if transport == "tls" {
			port = "6514"
		} else {
			port = "514"
		}
	}
	if host == "" {
		return "", "", fmt.Errorf("syslog host is required")
	}
	return network, net.JoinHostPort(host, port), nil
}

func syslogTLSConfig(settings config.SyslogConfig, serverName string) (*tls.Config, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName, InsecureSkipVerify: !settings.TLSVerifyPeer}
	if settings.TLSCAFile != "" {
		caPath, err := resolveSyslogTLSFile(settings.TLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("resolve syslog CA file")
		}
		data, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read syslog CA file")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("syslog CA file contains no certificates")
		}
		tlsConfig.RootCAs = pool
	}
	if settings.TLSClientCert != "" && settings.TLSClientKey != "" {
		certPath, err := resolveSyslogTLSFile(settings.TLSClientCert)
		if err != nil {
			return nil, fmt.Errorf("resolve syslog client certificate")
		}
		keyPath, err := resolveSyslogTLSFile(settings.TLSClientKey)
		if err != nil {
			return nil, fmt.Errorf("resolve syslog client key")
		}
		keyInfo, err := os.Stat(keyPath)
		if err != nil || keyInfo.Mode().Perm() != 0o600 {
			return nil, fmt.Errorf("syslog client key must have mode 0600")
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load syslog client certificate")
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	return tlsConfig, nil
}

func resolveSyslogTLSFile(name string) (string, error) {
	if name == "" || filepath.Base(name) != name || name == "." || name == ".." {
		return "", fmt.Errorf("invalid TLS filename")
	}
	root := filepath.Join(paths.ConfigDir(), "ssl")
	path := filepath.Join(root, name)
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(root, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("TLS file resolves outside config ssl directory")
	}
	info, err := os.Stat(target)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("TLS file is not a regular file")
	}
	return target, nil
}

func syslogFacilityNumber(facility string) int {
	for value, name := range []string{"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"} {
		if name == facility {
			return value
		}
	}
	return 1
}
