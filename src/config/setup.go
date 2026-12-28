package config

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
	"gopkg.in/yaml.v3"
	_ "time/tzdata"
)

// SetupSettings contains the server settings that can be selected during
// first-run setup. Secret values are stored separately in encrypted secrets.yml.
type SetupSettings struct {
	ApplicationName  string
	Domain           string
	Mode             string
	BackupEncryption bool
	BackupPassword   string
	TLSConfigured    bool
	TLSCertPath      string
	TLSKeyPath       string
	EncryptionKey    string
}

// LoadSetupProgress returns the last completed first-run wizard step.
// A missing progress value means the wizard has not created its administrator yet.
func LoadSetupProgress() (int, error) {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	data, err := os.ReadFile(paths.ConfigFile())
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read setup progress: %w", err)
	}
	var saved struct {
		Server struct {
			Setup struct {
				Progress int `yaml:"progress"`
			} `yaml:"setup"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &saved); err != nil {
		return 0, fmt.Errorf("parse setup progress: %w", err)
	}
	if saved.Server.Setup.Progress < 0 || saved.Server.Setup.Progress > 6 {
		return 0, fmt.Errorf("invalid persisted setup progress %d", saved.Server.Setup.Progress)
	}
	return saved.Server.Setup.Progress, nil
}

// SaveSetupProgress atomically stores only the completed-step number in
// server.yml. Setup secrets and one-time tokens are never written here.
func SaveSetupProgress(progress int) error {
	if progress < 1 || progress > 6 {
		return fmt.Errorf("setup progress must be between 1 and 6")
	}
	setup := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	setYAMLMappingValue(setup, "progress", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: fmt.Sprintf("%d", progress)})
	return persistNestedSetupSettings(map[string]*yaml.Node{"setup": setup})
}

// SaveSetupSettings validates and atomically persists first-run settings while
// retaining unrelated configuration fields.
func SaveSetupSettings(settings SetupSettings) error {
	settings.ApplicationName = strings.TrimSpace(settings.ApplicationName)
	settings.Domain = strings.TrimSpace(settings.Domain)
	settings.Mode = strings.ToLower(strings.TrimSpace(settings.Mode))
	if settings.ApplicationName == "" || len(settings.ApplicationName) > 100 {
		return fmt.Errorf("application name must contain 1 to 100 characters")
	}
	if settings.Domain != "" && (strings.ContainsAny(settings.Domain, "/?#@ \t\r\n\\") || net.ParseIP(settings.Domain) == nil && !strings.Contains(settings.Domain, ".")) {
		return fmt.Errorf("domain must be a hostname or IP address")
	}
	switch settings.Mode {
	case "prod", "production":
		settings.Mode = "production"
	case "dev", "development":
		settings.Mode = "development"
	default:
		return fmt.Errorf("mode must be production or development")
	}
	if settings.BackupEncryption && strings.TrimSpace(settings.BackupPassword) == "" {
		return fmt.Errorf("backup encryption requires a password")
	}
	if settings.BackupEncryption && strings.TrimSpace(settings.BackupPassword) != settings.BackupPassword {
		return fmt.Errorf("backup encryption password must not start or end with whitespace")
	}
	if !settings.BackupEncryption {
		settings.BackupPassword = ""
	}
	if settings.TLSConfigured {
		if settings.TLSCertPath == "" || settings.TLSKeyPath == "" {
			return fmt.Errorf("HTTPS requires a configured certificate and private key")
		}
		certPath, keyPath := settings.TLSCertPath, settings.TLSKeyPath
		if !filepath.IsAbs(certPath) {
			certPath = filepath.Join(paths.ConfigDir(), certPath)
		}
		if !filepath.IsAbs(keyPath) {
			keyPath = filepath.Join(paths.ConfigDir(), keyPath)
		}
		if _, err := os.Stat(keyPath); err != nil {
			return fmt.Errorf("HTTPS private key is unavailable: %w", err)
		}
		if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
			return fmt.Errorf("HTTPS certificate is invalid: %w", err)
		}
	}
	if err := SaveBackupEncryptionPassword(settings.BackupPassword, settings.EncryptionKey); err != nil {
		return err
	}
	return persistSetupSettings(settings)
}

func persistSetupSettings(settings SetupSettings) error {
	sslSettings := map[string]string{"enabled": fmt.Sprintf("%t", settings.TLSConfigured)}
	if settings.TLSCertPath != "" {
		sslSettings["cert"] = settings.TLSCertPath
	}
	if settings.TLSKeyPath != "" {
		sslSettings["key"] = settings.TLSKeyPath
	}
	values := map[string]*yaml.Node{
		"mode": {Kind: yaml.ScalarNode, Tag: "!!str", Value: settings.Mode},
		"fqdn": {Kind: yaml.ScalarNode, Tag: "!!str", Value: settings.Domain},
		"branding": setupMapNode(map[string]string{
			"title": settings.ApplicationName,
		}),
		"backup": setupMapNode(map[string]string{
			"encryption.enabled": fmt.Sprintf("%t", settings.BackupEncryption),
		}),
		"ssl": setupMapNode(sslSettings),
	}
	if err := persistNestedSetupSettings(values); err != nil {
		return err
	}
	return removeLegacyBackupPassword()
}

func setupMapNode(values map[string]string) *yaml.Node {
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for path, value := range values {
		parts := strings.Split(path, ".")
		mapping := root
		for _, part := range parts[:len(parts)-1] {
			mapping = yamlMappingChild(mapping, part)
		}
		leaf := parts[len(parts)-1]
		tag := "!!str"
		if leaf == "enabled" {
			tag = "!!bool"
		}
		setYAMLMappingValue(mapping, leaf, &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value})
	}
	return root
}

func persistNestedSetupSettings(values map[string]*yaml.Node, topLevel ...map[string]*yaml.Node) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to read %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("failed to update %s: expected a YAML mapping", path)
	}
	serverNode := yamlMappingChild(root.Content[0], "server")
	for key, value := range values {
		if value.Kind == yaml.MappingNode {
			mergeSetupMapping(yamlMappingChild(serverNode, key), value)
		} else {
			setYAMLMappingValue(serverNode, key, value)
		}
	}
	for _, entries := range topLevel {
		for key, value := range entries {
			if value.Kind == yaml.MappingNode {
				mergeSetupMapping(yamlMappingChild(root.Content[0], key), value)
			} else {
				setYAMLMappingValue(root.Content[0], key, value)
			}
		}
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

func mergeSetupMapping(target, source *yaml.Node) {
	for i := 0; i+1 < len(source.Content); i += 2 {
		key := source.Content[i].Value
		value := source.Content[i+1]
		if value.Kind == yaml.MappingNode {
			mergeSetupMapping(yamlMappingChild(target, key), value)
			continue
		}
		setYAMLMappingValue(target, key, value)
	}
}
