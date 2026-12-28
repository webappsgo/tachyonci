package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/paths"
	"gopkg.in/yaml.v3"
)

const stagedSecretsFile = "secrets.yml.new"

// EncryptionKeyRotationStage describes the staged key without exposing it.
type EncryptionKeyRotationStage struct {
	Key       string
	Version   int
	RotatedAt time.Time
}

// ClusterEncryptionKeyRotation is the encrypted control value replicas consume.
type ClusterEncryptionKeyRotation struct {
	Key     string `json:"key"`
	Version int    `json:"version"`
}

// EncryptionKeyRotationMetadata returns the active key version and its last rotation time.
func EncryptionKeyRotationMetadata() (int, time.Time, error) {
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root, err := rotationSecretsDocument(path)
	if err != nil {
		return 0, time.Time{}, err
	}
	security := yamlMappingLookup(root.Content[0], "server", "security")
	if security == nil {
		return 0, time.Time{}, fmt.Errorf("secrets file has no security section")
	}
	version := 1
	if node := yamlMappingValue(security, "encryption_key_version"); node != nil {
		version, err = strconv.Atoi(strings.TrimSpace(node.Value))
		if err != nil || version < 1 {
			return 0, time.Time{}, fmt.Errorf("encryption-key version is invalid")
		}
	}
	rotated := yamlMappingValue(security, "encryption_key_rotated_at")
	if rotated == nil || strings.TrimSpace(rotated.Value) == "" {
		return version, time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(rotated.Value))
	if err != nil || parsed.IsZero() {
		return 0, time.Time{}, fmt.Errorf("encryption-key rotation timestamp is invalid")
	}
	return version, parsed.UTC(), nil
}

// StageEncryptionKeyRotation writes a new at-rest key to secrets.yml.new.
// The caller must durably store the wrapped previous key before promotion.
func StageEncryptionKeyRotation(expectedCurrent, next string, version int, rotatedAt time.Time) error {
	if err := validateEncryptionKey(expectedCurrent); err != nil {
		return fmt.Errorf("validate current encryption key: %w", err)
	}
	if err := validateEncryptionKey(next); err != nil {
		return fmt.Errorf("validate new encryption key: %w", err)
	}
	if version < 2 || rotatedAt.IsZero() {
		return fmt.Errorf("invalid encryption-key rotation metadata")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configDir := paths.ConfigDir()
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(configDir, 0o700); err != nil {
		return fmt.Errorf("secure config directory: %w", err)
	}
	livePath := filepath.Join(configDir, "secrets.yml")
	stagePath := filepath.Join(configDir, stagedSecretsFile)
	if _, err := os.Lstat(stagePath); err == nil {
		return fmt.Errorf("an encryption-key rotation stage already exists")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect staged encryption key: %w", err)
	}
	root, err := rotationSecretsDocument(livePath)
	if err != nil {
		return err
	}
	if err := reencryptRotationSecrets(root.Content[0], "", expectedCurrent, next); err != nil {
		return fmt.Errorf("re-encrypt secrets.yml values: %w", err)
	}
	security := yamlMappingChild(yamlMappingChild(root.Content[0], "server"), "security")
	key := yamlMappingValue(security, "encryption_key")
	if key == nil || key.Value != expectedCurrent {
		return fmt.Errorf("current encryption key changed before staging")
	}
	currentVersion := 1
	if node := yamlMappingValue(security, "encryption_key_version"); node != nil {
		currentVersion, err = strconv.Atoi(strings.TrimSpace(node.Value))
		if err != nil || currentVersion < 1 {
			return fmt.Errorf("current encryption-key version is invalid")
		}
	}
	if version != currentVersion+1 {
		return fmt.Errorf("new encryption-key version must follow the current version")
	}
	setYAMLMappingValue(security, "encryption_key", yamlScalar("!!str", next))
	setYAMLMappingValue(security, "encryption_key_version", yamlScalar("!!int", strconv.Itoa(version)))
	setYAMLMappingValue(security, "encryption_key_rotated_at", yamlScalar("!!str", rotatedAt.UTC().Format(time.RFC3339Nano)))
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode staged encryption key: %w", err)
	}
	if err := writeConfigFileAtomic(stagePath, data); err != nil {
		return fmt.Errorf("write staged encryption key: %w", err)
	}
	return nil
}

// ValidateEncryptionKeyRotationStage inspects the staged file without changing it.
func ValidateEncryptionKeyRotationStage() (EncryptionKeyRotationStage, bool, error) {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(paths.ConfigDir(), stagedSecretsFile)
	root, err := rotationSecretsDocument(path)
	if errors.Is(err, os.ErrNotExist) {
		return EncryptionKeyRotationStage{}, false, nil
	}
	if err != nil {
		return EncryptionKeyRotationStage{}, false, err
	}
	security := yamlMappingLookup(root.Content[0], "server", "security")
	if security == nil {
		return EncryptionKeyRotationStage{}, false, fmt.Errorf("staged secrets file has no security section")
	}
	key := yamlMappingValue(security, "encryption_key")
	version := yamlMappingValue(security, "encryption_key_version")
	rotatedAt := yamlMappingValue(security, "encryption_key_rotated_at")
	if key == nil || validateEncryptionKey(key.Value) != nil || version == nil || rotatedAt == nil {
		return EncryptionKeyRotationStage{}, false, fmt.Errorf("staged encryption key metadata is invalid")
	}
	number, err := strconv.Atoi(strings.TrimSpace(version.Value))
	if err != nil || number < 2 {
		return EncryptionKeyRotationStage{}, false, fmt.Errorf("staged encryption-key version is invalid")
	}
	parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(rotatedAt.Value))
	if err != nil || parsed.IsZero() {
		return EncryptionKeyRotationStage{}, false, fmt.Errorf("staged encryption-key rotation time is invalid")
	}
	return EncryptionKeyRotationStage{Key: key.Value, Version: number, RotatedAt: parsed.UTC()}, true, nil
}

// GenerateEncryptionKey returns a new standard-base64 encoded 256-bit key.
func GenerateEncryptionKey() (string, error) {
	return generateEncryptionKey()
}

// WrapPreviousEncryptionKey encrypts the old key under the newly staged key.
func WrapPreviousEncryptionKey(previous, next string) (string, error) {
	if err := validateEncryptionKey(previous); err != nil {
		return "", fmt.Errorf("validate previous encryption key: %w", err)
	}
	if err := validateEncryptionKey(next); err != nil {
		return "", fmt.Errorf("validate new encryption key: %w", err)
	}
	return encryptSecretAt(previous, next, "security.encryption_key_previous")
}

// UnwrapPreviousEncryptionKey decrypts the grace-period key using the current key.
func UnwrapPreviousEncryptionKey(wrapped, current string) (string, error) {
	if !strings.HasPrefix(wrapped, "enc:v1:") {
		return "", fmt.Errorf("previous encryption key is not wrapped")
	}
	previous, err := decryptSecretAt(wrapped, current, "security.encryption_key_previous")
	if err != nil {
		return "", fmt.Errorf("unwrap previous encryption key: %w", err)
	}
	return previous, nil
}

// EncodeClusterEncryptionKeyRotation encrypts the next key for nodes that
// still hold the previous key during the cluster grace period.
func EncodeClusterEncryptionKeyRotation(next, previous string, version int) (string, error) {
	if err := validateEncryptionKey(next); err != nil {
		return "", fmt.Errorf("validate new encryption key: %w", err)
	}
	if err := validateEncryptionKey(previous); err != nil {
		return "", fmt.Errorf("validate previous encryption key: %w", err)
	}
	if version < 2 {
		return "", fmt.Errorf("invalid encryption-key version")
	}
	payload, err := json.Marshal(ClusterEncryptionKeyRotation{Key: next, Version: version})
	if err != nil {
		return "", err
	}
	return encryptSecretAt(string(payload), previous, "security.encryption_key_rotation")
}

// DecodeClusterEncryptionKeyRotation authenticates and validates a replica's
// pending cluster key update.
func DecodeClusterEncryptionKeyRotation(value, previous string) (ClusterEncryptionKeyRotation, error) {
	if !strings.HasPrefix(value, "enc:v1:") {
		return ClusterEncryptionKeyRotation{}, fmt.Errorf("cluster encryption-key update is not encrypted")
	}
	plaintext, err := decryptSecretAt(value, previous, "security.encryption_key_rotation")
	if err != nil {
		return ClusterEncryptionKeyRotation{}, fmt.Errorf("decrypt cluster encryption-key update: %w", err)
	}
	var update ClusterEncryptionKeyRotation
	if err := json.Unmarshal([]byte(plaintext), &update); err != nil || update.Version < 2 || validateEncryptionKey(update.Key) != nil {
		return ClusterEncryptionKeyRotation{}, fmt.Errorf("cluster encryption-key update is invalid")
	}
	return update, nil
}

// PromoteEncryptionKeyRotation atomically makes the staged secrets file active.
func PromoteEncryptionKeyRotation() error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configDir := paths.ConfigDir()
	stagePath := filepath.Join(configDir, stagedSecretsFile)
	if _, err := os.Lstat(stagePath); err != nil {
		return fmt.Errorf("staged encryption key is unavailable: %w", err)
	}
	if _, err := rotationSecretsDocument(stagePath); err != nil {
		return err
	}
	if err := os.Rename(stagePath, filepath.Join(configDir, "secrets.yml")); err != nil {
		return fmt.Errorf("activate staged encryption key: %w", err)
	}
	dir, err := os.Open(configDir)
	if err != nil {
		return fmt.Errorf("open config directory after key promotion: %w", err)
	}
	defer func() { _ = dir.Close() }()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync config directory after key promotion: %w", err)
	}
	return nil
}

// DiscardEncryptionKeyRotationStage removes a stage only before any database
// previous-key row has been committed.
func DiscardEncryptionKeyRotationStage() error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(paths.ConfigDir(), stagedSecretsFile)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("discard staged encryption key: %w", err)
	}
	return nil
}

func rotationSecretsDocument(path string) (*yaml.Node, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	root, err := parseSecretYAML(data, filepath.Base(path))
	if err != nil {
		return nil, err
	}
	return root, nil
}

func reencryptRotationSecrets(node *yaml.Node, path, previousKey, nextKey string) error {
	if node == nil {
		return nil
	}
	switch node.Kind {
	case yaml.DocumentNode:
		for _, child := range node.Content {
			if err := reencryptRotationSecrets(child, path, previousKey, nextKey); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		if len(node.Content)%2 != 0 {
			return fmt.Errorf("invalid secrets mapping at %q", path)
		}
		for index := 0; index < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			if key.Kind != yaml.ScalarNode {
				return fmt.Errorf("invalid secrets key at %q", path)
			}
			childPath := key.Value
			if path != "" {
				childPath = path + "." + childPath
			}
			if err := reencryptRotationSecrets(value, childPath, previousKey, nextKey); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for index, child := range node.Content {
			if err := reencryptRotationSecrets(child, path+"."+strconv.Itoa(index), previousKey, nextKey); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		if node.Tag != "!!str" || !strings.HasPrefix(node.Value, "enc:v1:") {
			return nil
		}
		plaintext, err := decryptSecretAt(node.Value, previousKey, path)
		if err != nil {
			return fmt.Errorf("decrypt encrypted secret at %q: %w", path, err)
		}
		reencrypted, err := encryptSecretAt(plaintext, nextKey, path)
		if err != nil {
			return fmt.Errorf("encrypt secret at %q: %w", path, err)
		}
		node.Value = reencrypted
	}
	return nil
}
