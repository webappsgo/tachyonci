package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
	"gopkg.in/yaml.v3"
)

var inboundWebhookProviders = []string{"github", "gitlab", "bitbucket", "gitea", "forgejo"}

// InboundWebhookProviders returns the provider names supported by the receiver.
func InboundWebhookProviders() []string {
	return append([]string(nil), inboundWebhookProviders...)
}

// MigrateLegacyInboundWebhookSecret moves the old shared key into provider
// secret entries before removing it from every configuration source.
func MigrateLegacyInboundWebhookSecret(sharedSecret, encryptionKey string) ([]string, error) {
	configFiles, err := inboundWebhookConfigFiles()
	if err != nil {
		return nil, err
	}
	secretFile := filepath.Join(paths.ConfigDir(), "secrets.yml")
	configFiles = append(configFiles, secretFile)
	sharedSecret = strings.TrimSpace(sharedSecret)
	if sharedSecret != "" && strings.HasPrefix(sharedSecret, "enc:v1:") {
		sharedSecret, err = decryptSecretAt(sharedSecret, encryptionKey, "server.security.webhook_secret")
		if err != nil {
			return nil, fmt.Errorf("decrypt legacy server.security.webhook_secret: %w", err)
		}
	}

	providerValues := make(map[string]string, len(inboundWebhookProviders))
	providerPresent := make(map[string]bool, len(inboundWebhookProviders))
	for _, path := range configFiles {
		root, _, readErr := readInboundWebhookConfig(path)
		if os.IsNotExist(readErr) {
			continue
		}
		if readErr != nil {
			if path != secretFile {
				continue
			}
			return nil, readErr
		}
		for _, provider := range inboundWebhookProviders {
			node := yamlMappingLookup(root.Content[0], "webhooks", provider, "secret")
			if node != nil {
				providerPresent[provider] = true
				providerValues[provider] = node.Value
			}
		}
	}

	secretRoot, _, err := readInboundWebhookConfig(secretFile)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if os.IsNotExist(err) {
		secretRoot = &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	providerRoot := yamlMappingChild(secretRoot.Content[0], "webhooks")
	migrated := make([]string, 0, len(inboundWebhookProviders))
	changedSecrets := false
	for _, provider := range inboundWebhookProviders {
		if !providerPresent[provider] && sharedSecret != "" {
			providerValues[provider] = sharedSecret
			migrated = append(migrated, provider)
		}
		if !providerPresent[provider] && sharedSecret == "" {
			continue
		}
		value := providerValues[provider]
		if value == "" {
			continue
		}
		secretPath := "webhooks." + provider + ".secret"
		if !strings.HasPrefix(value, "enc:v1:") {
			value, err = encryptSecretAt(value, encryptionKey, secretPath)
			if err != nil {
				return nil, fmt.Errorf("encrypt %s: %w", secretPath, err)
			}
		}
		current := yamlMappingLookup(secretRoot.Content[0], "webhooks", provider, "secret")
		if current != nil && current.Value == value {
			continue
		}
		providerNode := yamlMappingChild(providerRoot, provider)
		setYAMLMappingValue(providerNode, "secret", yamlScalar("!!str", value))
		changedSecrets = true
	}
	if changedSecrets {
		encoded, err := yaml.Marshal(secretRoot)
		if err != nil {
			return nil, fmt.Errorf("encode %s: %w", secretFile, err)
		}
		if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
			return nil, fmt.Errorf("create config directory: %w", err)
		}
		if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
			return nil, fmt.Errorf("secure config directory: %w", err)
		}
		if _, err := os.Stat(secretFile); err == nil {
			original, readErr := os.ReadFile(secretFile)
			if readErr != nil {
				return nil, fmt.Errorf("read %s before migration: %w", secretFile, readErr)
			}
			if err := writeConfigFileAtomic(secretFile+".bak", original); err != nil {
				return nil, fmt.Errorf("back up %s before migration: %w", secretFile, err)
			}
		}
		if err := writeConfigFileAtomic(secretFile, encoded); err != nil {
			return nil, err
		}
	}
	for _, path := range configFiles {
		if err := removeInboundWebhookSourceSecrets(path, path == secretFile); err != nil {
			return nil, err
		}
	}
	return migrated, nil
}

func inboundWebhookConfigFiles() ([]string, error) {
	files := []string{paths.ConfigFile()}
	dropInDir := paths.ConfigDropInDir()
	entries, err := os.ReadDir(dropInDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read drop-in directory %s: %w", dropInDir, err)
	}
	sort.SliceStable(entries, func(i, j int) bool {
		cluster := func(name string) bool { return name == "cluster.yml" || name == "cluster.yaml" }
		if cluster(entries[i].Name()) != cluster(entries[j].Name()) {
			return !cluster(entries[i].Name())
		}
		return entries[i].Name() < entries[j].Name()
	})
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		candidate := filepath.Join(dropInDir, name)
		target, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			continue
		}
		relative, err := filepath.Rel(dropInDir, target)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			continue
		}
		info, err := os.Stat(target)
		if err == nil && info.Mode().IsRegular() {
			files = append(files, target)
		}
	}
	return files, nil
}

func readInboundWebhookConfig(path string) (*yaml.Node, []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	root := &yaml.Node{Kind: yaml.DocumentNode}
	if err := yaml.Unmarshal(data, root); err != nil {
		return nil, nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, nil, fmt.Errorf("parse %s: expected a YAML mapping", path)
	}
	return root, data, nil
}

func removeInboundWebhookSourceSecrets(path string, secretsFile bool) error {
	root, data, err := readInboundWebhookConfig(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		if !secretsFile {
			return nil
		}
		return err
	}
	server := yamlMappingExistingChild(root.Content[0], "server")
	security := yamlMappingExistingChild(server, "security")
	changed := false
	if yamlMappingValue(security, "webhook_secret") != nil {
		yamlMappingDelete(security, "webhook_secret")
		changed = true
	}
	if !secretsFile {
		webhooks := yamlMappingExistingChild(root.Content[0], "webhooks")
		for _, provider := range inboundWebhookProviders {
			providerNode := yamlMappingExistingChild(webhooks, provider)
			if yamlMappingValue(providerNode, "secret") != nil {
				yamlMappingDelete(providerNode, "secret")
				changed = true
			}
		}
	}
	if !changed {
		return nil
	}
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	if err := writeConfigFileAtomic(path+".bak", data); err != nil {
		return fmt.Errorf("back up %s before secret migration: %w", path, err)
	}
	return writeConfigFileAtomic(path, encoded)
}
