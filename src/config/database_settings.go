package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// SaveDatabaseSettings saves the submitted connection fields for the next
// process start. Secret pointers distinguish omitted fields from explicit
// clearing; secrets are encrypted in secrets.yml.
func SaveDatabaseSettings(settings DatabaseConfig, password, token *string, encryptionKey string) error {
	driver := strings.ToLower(strings.TrimSpace(settings.Driver))
	if driver == "" {
		driver = strings.ToLower(strings.TrimSpace(settings.Type))
	}
	if !validDatabaseSettingsDriver(driver) {
		return fmt.Errorf("driver: unsupported database driver")
	}
	if _, err := validateDatabaseSettingsURL(driver, settings.URL); err != nil {
		return err
	}
	urlHasCredentials := databaseURLHasCredential(settings.URL)
	storedURL := settings.URL
	if urlHasCredentials {
		storedURL = ""
	}
	if settings.Port != "" {
		port, err := strconv.Atoi(settings.Port)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("port: must be between 1 and 65535")
		}
	}
	if settings.SSLMode != "" && !validDatabaseSSLMode(settings.SSLMode) {
		return fmt.Errorf("sslmode: unsupported SSL mode")
	}
	if driver != "sqlite" && driver != "libsql" && settings.URL == "" && strings.TrimSpace(settings.Host) == "" {
		return fmt.Errorf("host: is required when URL is empty")
	}
	if driver == "libsql" && settings.URL == "" {
		return fmt.Errorf("url: is required for libSQL")
	}
	if settings.Host != "" {
		if err := ValidateDatabaseSettingsHostPort(settings.Host, settings.Port); err != nil {
			return err
		}
	}
	values := map[string]*yaml.Node{}
	for key, value := range map[string]string{
		"db.driver": driver, "db.url": storedURL, "db.host": settings.Host,
		"db.port": settings.Port, "db.name": settings.Name,
		"db.username": settings.Username, "db.sslmode": settings.SSLMode,
	} {
		node, err := yamlNodeForValue(value)
		if err != nil {
			return fmt.Errorf("encode %s: %w", key, err)
		}
		values[key] = node
	}
	if err := persistEffectiveConfigKeys(values); err != nil {
		return err
	}
	if urlHasCredentials {
		if err := replaceTopLevelSecretValue([]string{"db", "url"}, settings.URL, encryptionKey); err != nil {
			return fmt.Errorf("save URL: %w", err)
		}
	} else if err := removeTopLevelSecretValue("db", "url"); err != nil {
		return fmt.Errorf("clear URL secret: %w", err)
	}
	for _, secret := range []struct {
		name  string
		value *string
	}{{"password", password}, {"token", token}} {
		if secret.value == nil {
			continue
		}
		path := []string{"db", secret.name}
		if *secret.value == "" {
			if err := removeTopLevelSecretValue(path[0], path[1]); err != nil {
				return fmt.Errorf("clear %s: %w", secret.name, err)
			}
			continue
		}
		if err := replaceTopLevelSecretValue(path, *secret.value, encryptionKey); err != nil {
			return fmt.Errorf("save %s: %w", secret.name, err)
		}
	}
	return nil
}

func ValidateDatabaseSettings(settings DatabaseConfig) error {
	driver := strings.ToLower(strings.TrimSpace(settings.Driver))
	if driver == "" {
		driver = strings.ToLower(strings.TrimSpace(settings.Type))
	}
	if !validDatabaseSettingsDriver(driver) {
		return fmt.Errorf("driver: unsupported database driver")
	}
	if _, err := validateDatabaseSettingsURL(driver, settings.URL); err != nil {
		return err
	}
	if settings.Port != "" {
		port, err := strconv.Atoi(settings.Port)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("port: must be between 1 and 65535")
		}
	}
	if settings.SSLMode != "" && !validDatabaseSSLMode(settings.SSLMode) {
		return fmt.Errorf("sslmode: unsupported SSL mode")
	}
	if driver != "sqlite" && driver != "libsql" && settings.URL == "" && strings.TrimSpace(settings.Host) == "" {
		return fmt.Errorf("host: is required when URL is empty")
	}
	if driver == "libsql" && settings.URL == "" {
		return fmt.Errorf("url: is required for libSQL")
	}
	if settings.Host != "" {
		return ValidateDatabaseSettingsHostPort(settings.Host, settings.Port)
	}
	return nil
}

func validDatabaseSettingsDriver(driver string) bool {
	switch driver {
	case "sqlite", "libsql", "postgres", "mysql", "mariadb", "mssql":
		return true
	default:
		return false
	}
}

func validDatabaseSSLMode(mode string) bool {
	switch mode {
	case "disable", "prefer", "require", "verify-ca", "verify-full":
		return true
	default:
		return false
	}
}

func validateDatabaseSettingsURL(driver, raw string) (*url.URL, error) {
	if raw == "" {
		return nil, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" {
		return nil, fmt.Errorf("url: must be an absolute database URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	valid := map[string][]string{
		"sqlite": {"sqlite", "file"}, "libsql": {"libsql", "libsqls", "https", "http"},
		"postgres": {"postgres", "postgresql"}, "mysql": {"mysql", "mariadb"}, "mssql": {"sqlserver"},
	}[driver]
	for _, candidate := range valid {
		if scheme == candidate {
			if driver != "sqlite" && parsed.Hostname() == "" {
				return nil, fmt.Errorf("url: database host is required")
			}
			return parsed, nil
		}
	}
	if len(valid) == 0 {
		return nil, fmt.Errorf("driver: unsupported database driver")
	}
	return nil, fmt.Errorf("url: scheme does not match driver")
}

func ValidateDatabaseSettingsHostPort(host, port string) error {
	if strings.ContainsAny(host, "\r\n\x00") || strings.Contains(host, "/") {
		return fmt.Errorf("host: invalid host name")
	}
	if port != "" {
		if _, _, err := net.SplitHostPort(net.JoinHostPort(host, port)); err != nil {
			return fmt.Errorf("port: invalid port")
		}
	}
	return nil
}
