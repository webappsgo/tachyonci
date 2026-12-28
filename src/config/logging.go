package config

import (
	"fmt"
	"log"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

var logSizePolicyPattern = regexp.MustCompile(`^[1-9][0-9]*(MB|GB)$`)
var emptyCustomAccessWarning sync.Once

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func buildLoggingConfig(input fileLogs, mode string) (LoggingConfig, error) {
	level := strings.ToLower(strings.TrimSpace(input.Level))
	if level == "" {
		if mode == "development" || mode == "debug" {
			level = "debug"
		} else {
			level = "info"
		}
	}
	if level != "debug" && level != "info" && level != "warn" && level != "error" {
		return LoggingConfig{}, fmt.Errorf("log.level: unsupported value %q", input.Level)
	}
	defaults := LogDefaultsConfig{
		Custom: firstNonEmpty(input.Custom, input.Defaults.Custom),
		Rotate: firstNonEmpty(input.Rotate, input.Defaults.Rotate),
		Keep:   firstNonEmpty(input.Keep, input.Defaults.Keep),
	}
	if defaults.Rotate == "" {
		defaults.Rotate = "weekly,50MB"
	}
	if defaults.Keep == "" {
		defaults.Keep = "none"
	}
	if !validLogRotation(defaults.Rotate) {
		return LoggingConfig{}, fmt.Errorf("log.rotate: invalid policy %q", defaults.Rotate)
	}
	if !validLogRetention(defaults.Keep) {
		return LoggingConfig{}, fmt.Errorf("log.keep: invalid policy %q", defaults.Keep)
	}

	buildKind := func(name string, kind fileLogKind, format, rotate string, enabledDefault bool, allowed ...string) (LogKindConfig, error) {
		if kind.Type != "" {
			kind.Format = kind.Type
		}
		if kind.Format == "" {
			kind.Format = format
		}
		kind.Format = strings.ToLower(strings.TrimSpace(kind.Format))
		valid := false
		for _, candidate := range allowed {
			if kind.Format == candidate {
				valid = true
				break
			}
		}
		if !valid {
			return LogKindConfig{}, fmt.Errorf("log.%s.type: unsupported value %q", name, kind.Format)
		}
		custom := strings.TrimSpace(kind.Custom)
		if custom == "" {
			custom = defaults.Custom
		}
		if kind.Format == "custom" && custom == "" {
			emptyCustomAccessWarning.Do(func() {
				log.Printf("WARN: log.access.custom and log.custom are empty; using apache access format")
			})
			kind.Format = "apache"
		}
		if kind.Rotate == "" {
			kind.Rotate = rotate
		}
		if kind.Rotate == "" {
			kind.Rotate = defaults.Rotate
		}
		if kind.Keep == "" {
			kind.Keep = defaults.Keep
		}
		if !validLogRotation(kind.Rotate) {
			return LogKindConfig{}, fmt.Errorf("log.%s.rotate: invalid policy %q", name, kind.Rotate)
		}
		if !validLogRetention(kind.Keep) {
			return LogKindConfig{}, fmt.Errorf("log.%s.keep: invalid policy %q", name, kind.Keep)
		}
		enabled := enabledDefault
		if kind.Enabled != nil {
			enabled = *kind.Enabled
		}
		return LogKindConfig{Format: kind.Format, Custom: custom, Rotate: strings.TrimSpace(kind.Rotate), Keep: strings.TrimSpace(kind.Keep), Enabled: enabled, Compress: kind.Compress}, nil
	}
	access, err := buildKind("access", input.Access, "apache", "monthly", true, "apache", "nginx", "json", "custom")
	if err != nil {
		return LoggingConfig{}, err
	}
	serverLog, err := buildKind("server", input.Server, "text", "", true, "text", "json")
	if err != nil {
		return LoggingConfig{}, err
	}
	errorLog, err := buildKind("error", input.Error, "text", "", true, "text", "json")
	if err != nil {
		return LoggingConfig{}, err
	}
	auditLog, err := buildKind("audit", input.Audit, "json", "daily", true, "json")
	if err != nil {
		return LoggingConfig{}, err
	}
	security, err := buildKind("security", input.Security, "fail2ban", "", true, "fail2ban", "syslog", "cef", "json", "text")
	if err != nil {
		return LoggingConfig{}, err
	}
	debug, err := buildKind("debug", input.Debug, "text", "", false, "text", "json")
	if err != nil {
		return LoggingConfig{}, err
	}
	syslog, err := buildSyslogConfig(input.Syslog)
	if err != nil {
		return LoggingConfig{}, err
	}
	return LoggingConfig{Level: level, Defaults: defaults, Access: access, Server: serverLog, Error: errorLog, Audit: auditLog, Security: security, Debug: debug, Compress: input.Compress != nil && *input.Compress, Syslog: syslog}, nil
}

func mergeLogInputs(legacy, canonical fileLogs) fileLogs {
	result := legacy
	if canonical.Level != "" {
		result.Level = canonical.Level
	}
	if canonical.Custom != "" {
		result.Custom = canonical.Custom
	}
	if canonical.Rotate != "" {
		result.Rotate = canonical.Rotate
	}
	if canonical.Keep != "" {
		result.Keep = canonical.Keep
	}
	if canonical.Compress != nil {
		result.Compress = canonical.Compress
	}
	mergeKind := func(target *fileLogKind, source fileLogKind) {
		if source.Type != "" {
			target.Type = source.Type
		}
		if source.Custom != "" {
			target.Custom = source.Custom
		}
		if source.Rotate != "" {
			target.Rotate = source.Rotate
		}
		if source.Keep != "" {
			target.Keep = source.Keep
		}
		if source.Enabled != nil {
			target.Enabled = source.Enabled
		}
		if source.Format != "" {
			target.Format = source.Format
		}
	}
	mergeKind(&result.Access, canonical.Access)
	mergeKind(&result.Server, canonical.Server)
	mergeKind(&result.Error, canonical.Error)
	mergeKind(&result.Audit, canonical.Audit)
	mergeKind(&result.Security, canonical.Security)
	mergeKind(&result.Debug, canonical.Debug)
	if canonical.Syslog.Enabled != nil || canonical.Syslog.Address != "" || canonical.Syslog.Transport != "" || canonical.Syslog.AppName != "" || canonical.Syslog.Facility != "" || canonical.Syslog.TLSCAFile != "" || canonical.Syslog.TLSClientCert != "" || canonical.Syslog.TLSClientKey != "" || canonical.Syslog.ForwardDebug {
		result.Syslog = canonical.Syslog
	}
	return result
}

func buildSyslogConfig(input fileSyslog) (SyslogConfig, error) {
	enabled := input.Enabled != nil && *input.Enabled
	verifyPeer := input.TLSVerifyPeer == nil || *input.TLSVerifyPeer
	transport := strings.ToLower(strings.TrimSpace(input.Transport))
	if transport == "" {
		transport = "udp"
	}
	if transport != "udp" && transport != "tcp" && transport != "tls" {
		return SyslogConfig{}, fmt.Errorf("log.syslog.transport: must be udp, tcp or tls")
	}
	address := strings.TrimSpace(input.Address)
	if enabled && !validSyslogAddress(address) {
		return SyslogConfig{}, fmt.Errorf("log.syslog.address: must be host:port or an absolute Unix socket path")
	}
	if enabled && transport == "tls" && filepath.IsAbs(address) {
		return SyslogConfig{}, fmt.Errorf("log.syslog.address: TLS requires a host and port")
	}
	if (input.TLSClientCert == "") != (input.TLSClientKey == "") {
		return SyslogConfig{}, fmt.Errorf("log.syslog.tls_client_cert_file and log.syslog.tls_client_key_file must be set together")
	}
	for key, value := range map[string]string{"tls_ca_file": input.TLSCAFile, "tls_client_cert_file": input.TLSClientCert, "tls_client_key_file": input.TLSClientKey} {
		if value != "" && (filepath.IsAbs(value) || filepath.Base(value) != value || value == "." || value == "..") {
			return SyslogConfig{}, fmt.Errorf("log.syslog.%s must be a file name inside config/ssl", key)
		}
	}
	appName := strings.TrimSpace(input.AppName)
	if appName == "" {
		appName = "tachyonci"
	}
	if len(appName) > 48 || strings.ContainsAny(appName, " \t\r\n[]\"=") {
		return SyslogConfig{}, fmt.Errorf("log.syslog.app_name: invalid RFC 5424 APP-NAME")
	}
	facility := strings.ToLower(strings.TrimSpace(input.Facility))
	if facility == "" {
		facility = "user"
	}
	if !validSyslogFacility(facility) {
		return SyslogConfig{}, fmt.Errorf("log.syslog.facility: unsupported facility")
	}
	return SyslogConfig{
		Enabled: enabled, ForwardDebug: input.ForwardDebug, Address: address, Transport: transport,
		AppName: appName, Facility: facility, TLSVerifyPeer: verifyPeer,
		TLSCAFile: strings.TrimSpace(input.TLSCAFile), TLSClientCert: strings.TrimSpace(input.TLSClientCert), TLSClientKey: strings.TrimSpace(input.TLSClientKey),
	}, nil
}

func validSyslogAddress(address string) bool {
	if address == "" || strings.ContainsAny(address, "\r\n\x00") {
		return false
	}
	if filepath.IsAbs(address) {
		return filepath.Clean(address) == address && !strings.Contains(address, "/../")
	}
	if net.ParseIP(address) != nil {
		return true
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		if strings.Contains(address, ":") || strings.ContainsAny(address, " /\\@") {
			return false
		}
		return strings.TrimSpace(address) != ""
	}
	if strings.TrimSpace(host) == "" || strings.TrimSpace(port) == "" {
		return false
	}
	for _, digit := range port {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	parsed, err := strconv.Atoi(port)
	return err == nil && parsed > 0 && parsed <= 65535
}

func validSyslogFacility(facility string) bool {
	switch facility {
	case "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7":
		return true
	default:
		return false
	}
}

func SaveLogSettings(settings LoggingConfig, changedKeys []string) error {
	values := make(map[string]*yaml.Node, len(changedKeys))
	for _, key := range changedKeys {
		var value any
		switch key {
		case "log.access.type":
			value = settings.Access.Format
			if !validLogFormatValue("access", settings.Access.Format) {
				return fmt.Errorf("log.access.type: unsupported value")
			}
		case "log.access.custom":
			value = settings.Access.Custom
		case "log.custom":
			value = settings.Defaults.Custom
		case "log.server.type":
			value = settings.Server.Format
			if !validLogFormatValue("server", settings.Server.Format) {
				return fmt.Errorf("log.server.type: unsupported value")
			}
		case "log.error.type":
			value = settings.Error.Format
			if !validLogFormatValue("error", settings.Error.Format) {
				return fmt.Errorf("log.error.type: unsupported value")
			}
		case "log.audit.type":
			value = settings.Audit.Format
			if !validLogFormatValue("audit", settings.Audit.Format) {
				return fmt.Errorf("log.audit.type: unsupported value")
			}
		case "log.security.type":
			value = settings.Security.Format
			if !validLogFormatValue("security", settings.Security.Format) {
				return fmt.Errorf("log.security.type: unsupported value")
			}
		case "log.debug.type":
			value = settings.Debug.Format
			if !validLogFormatValue("debug", settings.Debug.Format) {
				return fmt.Errorf("log.debug.type: unsupported value")
			}
		case "log.compress":
			value = settings.Compress
		case "log.syslog.enabled":
			value = settings.Syslog.Enabled
		case "log.syslog.forward_debug":
			value = settings.Syslog.ForwardDebug
		case "log.syslog.address":
			value = settings.Syslog.Address
		case "log.syslog.transport":
			value = settings.Syslog.Transport
		case "log.syslog.app_name":
			value = settings.Syslog.AppName
		case "log.syslog.facility":
			value = settings.Syslog.Facility
		case "log.syslog.tls_verify_peer":
			value = settings.Syslog.TLSVerifyPeer
		case "log.syslog.tls_ca_file":
			value = settings.Syslog.TLSCAFile
		case "log.syslog.tls_client_cert_file":
			value = settings.Syslog.TLSClientCert
		case "log.syslog.tls_client_key_file":
			value = settings.Syslog.TLSClientKey
		default:
			return fmt.Errorf("%s: unsupported setting", key)
		}
		node, err := yamlNodeForValue(value)
		if err != nil {
			return fmt.Errorf("encode %s: %w", key, err)
		}
		values[key] = node
	}
	_, err := buildSyslogConfig(fileSyslog{
		Enabled: &settings.Syslog.Enabled, ForwardDebug: settings.Syslog.ForwardDebug,
		Address: settings.Syslog.Address, Transport: settings.Syslog.Transport,
		AppName: settings.Syslog.AppName, Facility: settings.Syslog.Facility,
		TLSVerifyPeer: &settings.Syslog.TLSVerifyPeer, TLSCAFile: settings.Syslog.TLSCAFile,
		TLSClientCert: settings.Syslog.TLSClientCert, TLSClientKey: settings.Syslog.TLSClientKey,
	})
	if err != nil {
		return err
	}
	return persistEffectiveConfigKeys(values)
}

func validLogFormatValue(kind, value string) bool {
	for _, allowed := range map[string][]string{
		"access": {"apache", "nginx", "json", "custom"},
		"server": {"text", "json"}, "error": {"text", "json"}, "audit": {"json"},
		"security": {"fail2ban", "syslog", "cef", "json", "text"}, "debug": {"text", "json"},
	}[kind] {
		if value == allowed {
			return true
		}
	}
	return false
}

func validLogRotation(policy string) bool {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(policy)), ",")
	if len(parts) == 0 || len(parts) > 2 {
		return false
	}
	timePolicy, sizePolicy := false, false
	for _, part := range parts {
		part = strings.TrimSpace(part)
		switch part {
		case "never", "daily", "weekly", "monthly", "yearly":
			if timePolicy {
				return false
			}
			timePolicy = true
		default:
			if !logSizePolicyPattern.MatchString(strings.ToUpper(part)) {
				return false
			}
			if sizePolicy {
				return false
			}
			sizePolicy = true
		}
	}
	return len(parts) == 1 || (len(parts) == 2 && timePolicy && sizePolicy && !strings.Contains(strings.ToLower(policy), "never"))
}

func validLogRetention(policy string) bool {
	policy = strings.ToLower(strings.TrimSpace(policy))
	if policy == "none" || policy == "forever" {
		return true
	}
	if n, err := strconv.Atoi(policy); err == nil {
		return n >= 0
	}
	for _, suffix := range []string{"d", "w", "m"} {
		if strings.HasSuffix(policy, suffix) {
			n, err := strconv.Atoi(strings.TrimSuffix(policy, suffix))
			return err == nil && n > 0
		}
	}
	for _, prefix := range []string{"weekly:", "monthly:"} {
		if strings.HasPrefix(policy, prefix) {
			n, err := strconv.Atoi(strings.TrimPrefix(policy, prefix))
			return err == nil && n > 0
		}
	}
	return false
}
