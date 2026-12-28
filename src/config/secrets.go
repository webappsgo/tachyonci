package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
	"gopkg.in/yaml.v3"
)

const backupPasswordSecretPath = "backup.encryption.password"
const legacyBackupPasswordSecretPath = "server.backup.encryption_password"
const metricsSecretPath = "server.metrics.auth.tokens"
const smtpPasswordSecretPath = "notify.email.smtp_password"
const legacySMTPPasswordSecretPath = "server.notifications.email.smtp.password"
const buildEgressProxyTokenSecretPath = "server.builds.egress_proxy_token"
const contactCaptchaSecretPath = "server.pages.contact.captcha_secret_key"
const contactWebhookSecretPath = "contact.%s.webhooks_%s_secret"
const tlsDNSCredentialsSecretPath = "ssl.letsencrypt.dns_credentials"
const legacyTLSDNSCredentialsSecretPath = "server.ssl.letsencrypt.dns_credentials"

const operatorTokenAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func generateOperatorToken() (string, error) {
	return generateBase62Token("adm_")
}

func generateBase62Token(prefix string) (string, error) {
	result := make([]byte, 32)
	for i := range result {
		index, err := rand.Int(rand.Reader, big.NewInt(int64(len(operatorTokenAlphabet))))
		if err != nil {
			return "", err
		}
		result[i] = operatorTokenAlphabet[index.Int64()]
	}
	return prefix + string(result), nil
}

func validOperatorToken(token string) bool {
	if len(token) != 36 || !strings.HasPrefix(token, "adm_") {
		return false
	}
	for _, character := range token[4:] {
		if !strings.ContainsRune(operatorTokenAlphabet, character) {
			return false
		}
	}
	return true
}

func validMetricsToken(token string) bool {
	if len(token) != 36 || !strings.HasPrefix(token, "mtr_") {
		return false
	}
	for _, character := range token[4:] {
		if !strings.ContainsRune(operatorTokenAlphabet, character) {
			return false
		}
	}
	return true
}

func saveOperatorToken(token string) error {
	if !validOperatorToken(token) {
		return fmt.Errorf("operator token must use the adm_ prefix followed by 32 base62 characters")
	}
	return saveOperatorTokenValue(token)
}

func saveInvalidOperatorToken(token string) error {
	return saveOperatorTokenValue(token)
}

func saveOperatorTokenValue(token string) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	secretPath := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root, err := readYAMLDocument(secretPath)
	if err != nil {
		return err
	}
	server := yamlMappingChild(root.Content[0], "server")
	setYAMLMappingValue(server, "token", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: token})
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", secretPath, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("secure config directory: %w", err)
	}
	if err := writeConfigFileAtomic(secretPath, data); err != nil {
		return err
	}
	if err := removeOperatorTokenFromConfigFile(paths.ConfigFile()); err != nil {
		return err
	}
	entries, err := os.ReadDir(paths.ConfigDropInDir())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read configuration drop-ins: %w", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") || (!strings.HasSuffix(entry.Name(), ".yml") && !strings.HasSuffix(entry.Name(), ".yaml")) {
			continue
		}
		path := filepath.Join(paths.ConfigDropInDir(), entry.Name())
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			continue
		}
		relative, err := filepath.Rel(paths.ConfigDropInDir(), target)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			continue
		}
		info, err := os.Stat(target)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if err := removeOperatorTokenFromConfigFile(target); err != nil {
			return err
		}
	}
	return nil
}

// ClusterJoinSecretValues returns scalar secrets from secrets.yml keyed by
// their dotted configuration paths. Callers must encrypt the result before
// sending it to another node.
func ClusterJoinSecretValues() (map[string]string, error) {
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root, err := readYAMLDocument(path)
	if err != nil {
		return nil, err
	}
	values := make(map[string]string)
	var collect func(*yaml.Node, string) error
	collect = func(node *yaml.Node, prefix string) error {
		if node == nil {
			return nil
		}
		if node.Kind == yaml.DocumentNode {
			for _, child := range node.Content {
				if err := collect(child, prefix); err != nil {
					return err
				}
			}
			return nil
		}
		if node.Kind == yaml.MappingNode {
			if len(node.Content)%2 != 0 {
				return fmt.Errorf("%s contains an invalid secrets mapping", path)
			}
			for index := 0; index < len(node.Content); index += 2 {
				key := node.Content[index].Value
				if key == "" || strings.Contains(key, ".") || strings.HasPrefix(key, "#") {
					return fmt.Errorf("%s contains an invalid secrets key", path)
				}
				next := key
				if prefix != "" {
					next = prefix + "." + key
				}
				if err := collect(node.Content[index+1], next); err != nil {
					return err
				}
			}
			return nil
		}
		if node.Kind == yaml.SequenceNode {
			for index, child := range node.Content {
				next := "#" + strconv.Itoa(index)
				if prefix != "" {
					next = prefix + "." + next
				}
				if err := collect(child, next); err != nil {
					return err
				}
			}
			return nil
		}
		if node.Kind == yaml.AliasNode {
			return fmt.Errorf("%s contains an aliased secret at %s", path, prefix)
		}
		if prefix != "" && node.Tag != "!!null" {
			values[prefix] = node.Value
		}
		return nil
	}
	if err := collect(root, ""); err != nil {
		return nil, err
	}
	return values, nil
}

// SaveDatabaseURL stores credential-bearing database URLs in secrets.yml and
// removes their plaintext copies from server.yml and in-directory drop-ins.
func SaveDatabaseURL(value string) error {
	if !databaseURLHasCredential(value) {
		return nil
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()

	secretPath := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root, err := readYAMLDocument(secretPath)
	if err != nil {
		return err
	}
	database := yamlMappingChild(yamlMappingChild(root.Content[0], "server"), "database")
	current := yamlMappingValue(database, "url")
	if current == nil || current.Value != value {
		setYAMLMappingValue(database, "url", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
		data, err := yaml.Marshal(root)
		if err != nil {
			return fmt.Errorf("encode %s: %w", secretPath, err)
		}
		if err := writeConfigFileAtomic(secretPath, data); err != nil {
			return err
		}
	}
	if err := removeDatabaseURLFromConfigFile(paths.ConfigFile()); err != nil {
		return err
	}
	dropInDir := paths.ConfigDropInDir()
	entries, err := os.ReadDir(dropInDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read drop-in directory %s: %w", dropInDir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(dropInDir, name)
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			continue
		}
		relative, err := filepath.Rel(dropInDir, target)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			continue
		}
		info, err := os.Stat(target)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if err := removeDatabaseURLFromConfigFile(target); err != nil {
			return err
		}
	}
	return nil
}

// SaveDatabaseToken stores the libSQL credential in secrets.yml and removes
// plaintext copies from server.yml and in-directory drop-ins.
func SaveDatabaseToken(value string) error {
	if value == "" {
		return nil
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()

	secretPath := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root, err := readYAMLDocument(secretPath)
	if err != nil {
		return err
	}
	database := yamlMappingChild(yamlMappingChild(root.Content[0], "server"), "database")
	current := yamlMappingValue(database, "token")
	if current == nil || current.Value != value {
		setYAMLMappingValue(database, "token", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
		data, err := yaml.Marshal(root)
		if err != nil {
			return fmt.Errorf("encode %s: %w", secretPath, err)
		}
		if err := writeConfigFileAtomic(secretPath, data); err != nil {
			return err
		}
	}
	if err := removeDatabaseTokenFromConfigFile(paths.ConfigFile()); err != nil {
		return err
	}
	dropInDir := paths.ConfigDropInDir()
	entries, err := os.ReadDir(dropInDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read drop-in directory %s: %w", dropInDir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(dropInDir, name)
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			continue
		}
		relative, err := filepath.Rel(dropInDir, target)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			continue
		}
		info, err := os.Stat(target)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if err := removeDatabaseTokenFromConfigFile(target); err != nil {
			return err
		}
	}
	return nil
}

// MigrateDatabaseCacheSecrets encrypts canonical database and cache
// credentials before removing their source-file copies.
func MigrateDatabaseCacheSecrets(stored *fileConfig, encryptionKey string) (bool, error) {
	if stored == nil {
		return false, fmt.Errorf("configuration is required")
	}
	changed := false
	originalDatabaseURL := stored.Database.URL
	if strings.HasPrefix(originalDatabaseURL, "enc:v1:") {
		plaintext, didMigrate, err := migrateConfigSecret([]string{"db", "url"}, originalDatabaseURL, encryptionKey)
		if err != nil {
			return false, err
		}
		stored.Database.URL = plaintext
		changed = changed || didMigrate
	}
	normalizedDatabaseURL := normalizeLibSQLDatabaseURL(&stored.Database)
	values := []struct {
		path   []string
		value  *string
		isURL  bool
		legacy [][]string
	}{
		{[]string{"db", "password"}, &stored.Database.Password, false, [][]string{{"server", "database", "password"}}},
		{[]string{"db", "token"}, &stored.Database.Token, false, [][]string{{"server", "database", "token"}}},
		{[]string{"db", "url"}, &stored.Database.URL, true, [][]string{{"server", "database", "url"}}},
		{[]string{"cache", "password"}, &stored.Cache.Password, false, nil},
		{[]string{"cache", "url"}, &stored.Cache.URL, true, nil},
	}
	for _, item := range values {
		resolved := expandSecretEnvironmentReferences(*item.value)
		if *item.value == "" || (item.isURL && !connectionURLHasCredential(item.path, resolved)) {
			continue
		}
		plaintext, didMigrate, err := migrateConfigSecret(item.path, *item.value, encryptionKey)
		if err != nil {
			return changed, err
		}
		*item.value = expandSecretEnvironmentReferences(plaintext)
		changed = changed || didMigrate
		if err := removeConfigSecretSources(item.path, item.legacy); err != nil {
			return changed, err
		}
	}
	if normalizedDatabaseURL {
		if databaseURLHasCredential(stored.Database.URL) {
			if err := replaceTopLevelSecretValue([]string{"db", "url"}, stored.Database.URL, encryptionKey); err != nil {
				return changed, err
			}
			if err := removeConfigSecretSources([]string{"db", "url"}, [][]string{{"server", "database", "url"}}); err != nil {
				return changed, err
			}
		} else {
			if err := removeTopLevelSecretValue("db", "url"); err != nil {
				return changed, err
			}
			if err := persistNormalizedDatabaseURL(originalDatabaseURL, stored.Database.URL); err != nil {
				return changed, err
			}
		}
		changed = true
	}
	if err := removeLegacyDatabaseSecretAliases(); err != nil {
		return changed, err
	}
	stored.Server.Database = stored.Database
	return changed, nil
}

func replaceTopLevelSecretValue(path []string, plaintext, encryptionKey string) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	secretPath := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root, err := readYAMLDocument(secretPath)
	if err != nil {
		return err
	}
	encrypted, err := encryptSecretAt(plaintext, encryptionKey, strings.Join(path, "."))
	if err != nil {
		return fmt.Errorf("encrypt %s: %w", strings.Join(path, "."), err)
	}
	setYAMLMappingValue(yamlMappingChild(root.Content[0], path[0]), path[1], yamlScalar("!!str", encrypted))
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", secretPath, err)
	}
	return writeConfigFileAtomic(secretPath, data)
}

func removeTopLevelSecretValue(section, key string) error {
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	root, err := parseSecretYAML(data, path)
	if err != nil {
		return err
	}
	parent := yamlMappingLookup(root.Content[0], section)
	if yamlMappingValue(parent, key) == nil {
		return nil
	}
	yamlMappingDelete(parent, key)
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeConfigFileAtomic(path, encoded)
}

func persistNormalizedDatabaseURL(original, normalized string) error {
	configPaths := []string{paths.ConfigFile()}
	dropInDir := paths.ConfigDropInDir()
	entries, err := os.ReadDir(dropInDir)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read drop-in directory %s: %w", dropInDir, err)
	}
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
		configPaths = append(configPaths, target)
	}
	replaced := false
	for _, path := range configPaths {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		root, err := parseSecretYAML(data, path)
		if err != nil {
			return err
		}
		fileReplaced := false
		for _, field := range [][]string{{"db", "url"}, {"server", "database", "url"}} {
			node := yamlMappingLookup(root.Content[0], field...)
			if node != nil && node.Value == original {
				node.Value = normalized
				node.Tag = "!!str"
				fileReplaced = true
			}
		}
		if fileReplaced {
			replaced = true
			encoded, err := yaml.Marshal(root)
			if err != nil {
				return fmt.Errorf("encode %s: %w", path, err)
			}
			if err := writeConfigFileAtomic(path+".bak", data); err != nil {
				return fmt.Errorf("back up %s before URL normalization: %w", path, err)
			}
			if err := writeConfigFileAtomic(path, encoded); err != nil {
				return err
			}
		}
	}
	if replaced {
		return nil
	}
	path := paths.ConfigFile()
	root, err := readYAMLDocument(path)
	if err != nil {
		return err
	}
	originalData, readErr := os.ReadFile(path)
	if readErr != nil && !os.IsNotExist(readErr) {
		return fmt.Errorf("read %s: %w", path, readErr)
	}
	if _, err := os.Stat(path); err == nil {
		if err := writeConfigFileAtomic(path+".bak", originalData); err != nil {
			return fmt.Errorf("back up %s before URL normalization: %w", path, err)
		}
	}
	setYAMLMappingValue(yamlMappingChild(root.Content[0], "db"), "url", yamlScalar("!!str", normalized))
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeConfigFileAtomic(path, encoded)
}

func expandSecretEnvironmentReferences(value string) string {
	for start := strings.Index(value, "${"); start >= 0; start = strings.Index(value, "${") {
		endOffset := strings.IndexByte(value[start+2:], '}')
		if endOffset < 0 {
			return value
		}
		end := start + 2 + endOffset
		name, fallback, hasFallback := strings.Cut(value[start+2:end], ":-")
		replacement, exists := os.LookupEnv(name)
		if !exists || (hasFallback && replacement == "") {
			replacement = ""
			if hasFallback {
				replacement = fallback
			}
		}
		value = value[:start] + replacement + value[end+1:]
	}
	return value
}

func connectionURLHasCredential(path []string, value string) bool {
	if len(path) > 0 && path[0] == "cache" {
		return cacheURLHasCredential(value)
	}
	return databaseURLHasCredential(value)
}

func removeLegacyDatabaseSecretAliases() error {
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	root, err := parseSecretYAML(data, path)
	if err != nil {
		return err
	}
	database := yamlMappingLookup(root.Content[0], "server", "database")
	canonical := yamlMappingLookup(root.Content[0], "db")
	if database == nil || canonical == nil {
		return nil
	}
	changed := false
	for _, key := range []string{"url", "token", "password"} {
		canonicalValueExists := yamlMappingValue(canonical, key) != nil
		if key == "url" && !canonicalValueExists {
			canonicalValueExists = yamlMappingValue(canonical, "token") != nil
		}
		if yamlMappingValue(database, key) != nil && canonicalValueExists {
			yamlMappingDelete(database, key)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeConfigFileAtomic(path, encoded)
}

func migrateConfigSecret(path []string, configured, encryptionKey string) (string, bool, error) {
	secretPath := filepath.Join(paths.ConfigDir(), "secrets.yml")
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	root, err := readYAMLDocument(secretPath)
	if err != nil {
		return "", false, err
	}
	mapPath := yamlMappingChild(root.Content[0], path[0])
	current := yamlMappingLookup(root.Content[0], path...)
	value := configured
	changed := false
	if current != nil && strings.TrimSpace(current.Value) != "" {
		value = current.Value
	}
	encrypted := value
	if !strings.HasPrefix(encrypted, "enc:v1:") {
		encrypted, err = encryptSecretAt(value, encryptionKey, strings.Join(path, "."))
		if err != nil {
			return "", false, fmt.Errorf("encrypt %s: %w", strings.Join(path, "."), err)
		}
	}
	if current == nil || current.Value != encrypted {
		setYAMLMappingValue(mapPath, path[1], yamlScalar("!!str", encrypted))
		encoded, encodeErr := yaml.Marshal(root)
		if encodeErr != nil {
			return "", false, fmt.Errorf("encode %s: %w", secretPath, encodeErr)
		}
		if err := writeConfigFileAtomic(secretPath, encoded); err != nil {
			return "", false, err
		}
		changed = true
	}
	plaintext, err := decryptSecretAt(encrypted, encryptionKey, strings.Join(path, "."))
	if err != nil {
		return "", changed, fmt.Errorf("decrypt %s: %w", strings.Join(path, "."), err)
	}
	return plaintext, changed, nil
}

func removeConfigSecretSources(canonical []string, legacy [][]string) error {
	pathsToRemove := [][]string{canonical}
	pathsToRemove = append(pathsToRemove, legacy...)
	configFiles := []string{paths.ConfigFile()}
	dropInDir := paths.ConfigDropInDir()
	entries, err := os.ReadDir(dropInDir)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read drop-in directory %s: %w", dropInDir, err)
	}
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
			configFiles = append(configFiles, target)
		}
	}
	for _, path := range configFiles {
		if err := removeConfigSecretFields(path, pathsToRemove); err != nil {
			return err
		}
	}
	return nil
}

func removeConfigSecretFields(path string, fields [][]string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	root, err := parseSecretYAML(data, path)
	if err != nil {
		return err
	}
	changed := false
	for _, field := range fields {
		if len(field) < 2 {
			continue
		}
		parent := yamlMappingLookup(root.Content[0], field[:len(field)-1]...)
		if yamlMappingValue(parent, field[len(field)-1]) != nil {
			yamlMappingDelete(parent, field[len(field)-1])
			changed = true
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

func removeDatabaseURLFromConfigFile(path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	root, err := parseSecretYAML(data, path)
	if err != nil {
		return err
	}
	database := yamlMappingLookup(root.Content[0], "server", "database")
	if database == nil || yamlMappingValue(database, "url") == nil {
		return nil
	}
	yamlMappingDelete(database, "url")
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeConfigFileAtomic(path, encoded)
}

func removeDatabaseTokenFromConfigFile(path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	root, err := parseSecretYAML(data, path)
	if err != nil {
		return err
	}
	database := yamlMappingLookup(root.Content[0], "server", "database")
	if database == nil || yamlMappingValue(database, "token") == nil {
		return nil
	}
	yamlMappingDelete(database, "token")
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeConfigFileAtomic(path, encoded)
}

func RotateOperatorToken() (string, [32]byte, error) {
	token, err := generateOperatorToken()
	if err != nil {
		return "", [32]byte{}, err
	}
	if err := saveOperatorToken(token); err != nil {
		return "", [32]byte{}, err
	}
	return token, sha256.Sum256([]byte(token)), nil
}

func removeOperatorTokenFromConfigFile(path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	root := &yaml.Node{Kind: yaml.DocumentNode}
	if err := yaml.Unmarshal(data, root); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("update %s: expected a YAML mapping", path)
	}
	server := yamlMappingLookup(root.Content[0], "server")
	if server == nil || yamlMappingValue(server, "token") == nil {
		return nil
	}
	yamlMappingDelete(server, "token")
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeConfigFileAtomic(path, encoded)
}

// saveEncryptionKey writes the installation encryption key to secrets.yml
// before removing any legacy copy from server.yml or a drop-in.
func saveEncryptionKey(key string, version int) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()

	secretPath := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(secretPath); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("parse %s: %w", secretPath, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", secretPath, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("update %s: expected a YAML mapping", secretPath)
	}
	security := yamlMappingChild(yamlMappingChild(root.Content[0], "server"), "security")
	keyNode := yamlMappingValue(security, "encryption_key")
	versionNode := yamlMappingValue(security, "encryption_key_version")
	if keyNode == nil || keyNode.Value != key || versionNode == nil || versionNode.Value != strconv.Itoa(version) {
		setYAMLMappingValue(security, "encryption_key", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key})
		setYAMLMappingValue(security, "encryption_key_version", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(version)})
		data, err := yaml.Marshal(root)
		if err != nil {
			return fmt.Errorf("encode %s: %w", secretPath, err)
		}
		if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
			return fmt.Errorf("create config directory: %w", err)
		}
		if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
			return fmt.Errorf("secure config directory: %w", err)
		}
		if err := writeConfigFileAtomic(secretPath, data); err != nil {
			return err
		}
	}

	if err := removeEncryptionKeyFromConfigFile(paths.ConfigFile(), false); err != nil {
		return err
	}
	dropInDir := paths.ConfigDropInDir()
	entries, err := os.ReadDir(dropInDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read drop-in directory %s: %w", dropInDir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(dropInDir, name)
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			if !os.IsNotExist(err) {
				return fmt.Errorf("resolve drop-in %s: %w", path, err)
			}
			continue
		}
		relative, err := filepath.Rel(dropInDir, target)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			continue
		}
		info, err := os.Stat(target)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if err := removeEncryptionKeyFromConfigFile(target, true); err != nil {
			return err
		}
	}
	return nil
}

func removeEncryptionKeyFromConfigFile(path string, ignoreInvalid bool) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	root := &yaml.Node{Kind: yaml.DocumentNode}
	if err := yaml.Unmarshal(data, root); err != nil {
		if ignoreInvalid {
			return nil
		}
		return fmt.Errorf("parse %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("update %s: expected a YAML mapping", path)
	}
	security := yamlMappingLookup(root.Content[0], "server", "security")
	if security == nil || security.Kind != yaml.MappingNode {
		return nil
	}
	if yamlMappingValue(security, "encryption_key") == nil && yamlMappingValue(security, "encryption_key_version") == nil {
		return nil
	}
	yamlMappingDelete(security, "encryption_key")
	yamlMappingDelete(security, "encryption_key_version")
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeConfigFileAtomic(path, encoded)
}

// LoadContactCaptchaSecret reads and decrypts the contact CAPTCHA provider secret.
func LoadContactCaptchaSecret(encryptionKey string) (string, bool, error) {
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	root, err := readYAMLDocument(path)
	if err != nil {
		return "", false, err
	}
	node := yamlMappingLookup(root.Content[0], "server", "pages", "contact", "captcha_secret_key")
	if node == nil || node.Tag == "!!null" || node.Value == "" {
		return "", node != nil, nil
	}
	if strings.HasPrefix(node.Value, "enc:v1:") {
		value, err := decryptSecretAt(node.Value, encryptionKey, contactCaptchaSecretPath)
		if err != nil {
			return "", true, fmt.Errorf("decrypt %s: %w", contactCaptchaSecretPath, err)
		}
		return value, true, nil
	}
	value := node.Value
	configWriteMu.Unlock()
	err = SaveContactCaptchaSecret(value, encryptionKey)
	configWriteMu.Lock()
	if err != nil {
		return "", true, fmt.Errorf("migrate plaintext %s: %w", contactCaptchaSecretPath, err)
	}
	return value, true, nil
}

// SaveContactCaptchaSecret stores the provider secret only in encrypted secrets.yml.
func SaveContactCaptchaSecret(value, encryptionKey string) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("update %s: expected a YAML mapping", path)
	}
	contact := yamlMappingChild(yamlMappingChild(yamlMappingChild(root.Content[0], "server"), "pages"), "contact")
	if value == "" {
		yamlMappingDelete(contact, "captcha_secret_key")
	} else {
		if err := validateEncryptionKey(encryptionKey); err != nil {
			return fmt.Errorf("encrypt %s: %w", contactCaptchaSecretPath, err)
		}
		encoded, err := encryptSecretAt(value, encryptionKey, contactCaptchaSecretPath)
		if err != nil {
			return fmt.Errorf("encrypt %s: %w", contactCaptchaSecretPath, err)
		}
		setYAMLMappingValue(contact, "captcha_secret_key", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: encoded})
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("secure config directory: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

func LoadOrCreateContactWebhookSecret(role, transport, encryptionKey string) (string, error) {
	if role != "admin" && role != "security" && role != "abuse" && role != "general" {
		return "", fmt.Errorf("unknown contact webhook role %q", role)
	}
	if transport != "telegram" && transport != "discord" && transport != "slack" && transport != "generic" {
		return "", fmt.Errorf("unknown contact webhook transport %q", transport)
	}
	if err := validateEncryptionKey(encryptionKey); err != nil {
		return "", fmt.Errorf("contact webhook secret requires the configured encryption key: %w", err)
	}
	secretPath := fmt.Sprintf(contactWebhookSecretPath, role, transport)
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root, err := readYAMLDocument(path)
	if err != nil {
		return "", err
	}
	contact := yamlMappingChild(root.Content[0], "contact")
	roleNode := yamlMappingChild(contact, role)
	node := yamlMappingValue(roleNode, "webhooks_"+transport+"_secret")
	value := ""
	changed := false
	if node != nil && node.Tag != "!!null" {
		value = strings.TrimSpace(node.Value)
		if strings.HasPrefix(value, "enc:v1:") {
			value, err = decryptSecretAt(value, encryptionKey, secretPath)
			if err != nil {
				return "", fmt.Errorf("decrypt %s: %w", secretPath, err)
			}
		} else if value != "" {
			changed = true
		}
	}
	if value == "" {
		raw := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, raw); err != nil {
			return "", fmt.Errorf("generate %s: %w", secretPath, err)
		}
		value = base64.RawURLEncoding.EncodeToString(raw)
		changed = true
	}
	if changed {
		encrypted, err := encryptSecretAt(value, encryptionKey, secretPath)
		if err != nil {
			return "", fmt.Errorf("encrypt %s: %w", secretPath, err)
		}
		setYAMLMappingValue(roleNode, "webhooks_"+transport+"_secret", yamlScalar("!!str", encrypted))
		encoded, err := yaml.Marshal(root)
		if err != nil {
			return "", fmt.Errorf("encode %s: %w", path, err)
		}
		if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
			return "", fmt.Errorf("create config directory: %w", err)
		}
		if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
			return "", fmt.Errorf("secure config directory: %w", err)
		}
		if err := writeConfigFileAtomic(path, encoded); err != nil {
			return "", err
		}
	}
	return value, nil
}

// LoadOrCreateInboundWebhookSecret loads an installation-owned provider secret
// from secrets.yml or generates and encrypts a new 32-byte secret.
func LoadOrCreateInboundWebhookSecret(provider, encryptionKey string) (string, error) {
	if provider != "github" && provider != "gitlab" && provider != "bitbucket" && provider != "gitea" && provider != "forgejo" {
		return "", fmt.Errorf("unknown inbound webhook provider %q", provider)
	}
	if err := validateEncryptionKey(encryptionKey); err != nil {
		return "", fmt.Errorf("inbound webhook secret requires the configured encryption key: %w", err)
	}
	secretPath := "webhooks." + provider + ".secret"
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root, err := readYAMLDocument(path)
	if err != nil {
		return "", err
	}
	webhooks := yamlMappingChild(root.Content[0], "webhooks")
	providerNode := yamlMappingChild(webhooks, provider)
	node := yamlMappingValue(providerNode, "secret")
	value := ""
	changed := false
	if node != nil && node.Tag != "!!null" {
		value = strings.TrimSpace(node.Value)
		if strings.HasPrefix(value, "enc:v1:") {
			value, err = decryptSecretAt(value, encryptionKey, secretPath)
			if err != nil {
				return "", fmt.Errorf("decrypt %s: %w", secretPath, err)
			}
		} else if value != "" {
			changed = true
		}
	}
	if value == "" {
		raw := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, raw); err != nil {
			return "", fmt.Errorf("generate %s: %w", secretPath, err)
		}
		value = base64.RawURLEncoding.EncodeToString(raw)
		changed = true
	}
	if changed {
		encrypted, err := encryptSecretAt(value, encryptionKey, secretPath)
		if err != nil {
			return "", fmt.Errorf("encrypt %s: %w", secretPath, err)
		}
		setYAMLMappingValue(providerNode, "secret", yamlScalar("!!str", encrypted))
		encoded, err := yaml.Marshal(root)
		if err != nil {
			return "", fmt.Errorf("encode %s: %w", path, err)
		}
		if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
			return "", fmt.Errorf("create config directory: %w", err)
		}
		if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
			return "", fmt.Errorf("secure config directory: %w", err)
		}
		if err := writeConfigFileAtomic(path, encoded); err != nil {
			return "", err
		}
	}
	return value, nil
}

// LoadSMTPPassword reads and decrypts the server SMTP password from
// secrets.yml. A plaintext legacy value is migrated in place.
func LoadSMTPPassword(encryptionKey string) (string, bool, error) {
	configWriteMu.Lock()
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		configWriteMu.Unlock()
		return "", false, nil
	}
	if err != nil {
		configWriteMu.Unlock()
		return "", false, fmt.Errorf("read %s: %w", path, err)
	}
	root, err := parseSecretYAML(data, path)
	if err != nil {
		configWriteMu.Unlock()
		return "", false, err
	}
	node := yamlMappingLookup(root.Content[0], "notify", "email", "smtp_password")
	secretPath := smtpPasswordSecretPath
	legacyNode := yamlMappingLookup(root.Content[0], "server", "notifications", "email", "smtp", "password")
	if node == nil {
		node = legacyNode
		secretPath = legacySMTPPasswordSecretPath
	}
	configWriteMu.Unlock()
	if node == nil || node.Tag == "!!null" || node.Value == "" {
		return "", node != nil, nil
	}
	if strings.HasPrefix(node.Value, "enc:v1:") {
		plaintext, err := decryptSecretAt(node.Value, encryptionKey, secretPath)
		if err != nil {
			return "", true, fmt.Errorf("decrypt %s: %w", smtpPasswordSecretPath, err)
		}
		if secretPath != smtpPasswordSecretPath {
			if err := SaveSMTPPassword(plaintext, encryptionKey); err != nil {
				return "", true, fmt.Errorf("migrate %s: %w", legacySMTPPasswordSecretPath, err)
			}
		} else if legacyNode != nil && legacyNode.Value != "" {
			if err := SaveSMTPPassword(plaintext, encryptionKey); err != nil {
				return "", true, fmt.Errorf("remove legacy %s: %w", legacySMTPPasswordSecretPath, err)
			}
		}
		return plaintext, true, nil
	}
	if err := SaveSMTPPassword(node.Value, encryptionKey); err != nil {
		return "", true, fmt.Errorf("migrate plaintext %s: %w", smtpPasswordSecretPath, err)
	}
	return node.Value, true, nil
}

// SaveSMTPPassword writes the SMTP password only to secrets.yml, encrypted
// with the configured installation key.
func SaveSMTPPassword(password, encryptionKey string) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	if password == "" {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return nil
		} else if err != nil {
			return fmt.Errorf("stat %s: %w", path, err)
		}
	}
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("update %s: expected a YAML mapping", path)
	}
	notifyEmail := yamlMappingChild(yamlMappingChild(root.Content[0], "notify"), "email")
	legacySMTP := yamlMappingChild(yamlMappingChild(yamlMappingChild(yamlMappingChild(root.Content[0], "server"), "notifications"), "email"), "smtp")
	if password == "" {
		yamlMappingDelete(notifyEmail, "smtp_password")
		yamlMappingDelete(legacySMTP, "password")
	} else {
		if err := validateEncryptionKey(encryptionKey); err != nil {
			return fmt.Errorf("encrypt %s: %w", smtpPasswordSecretPath, err)
		}
		encrypted, err := encryptSecretAt(password, encryptionKey, smtpPasswordSecretPath)
		if err != nil {
			return fmt.Errorf("encrypt %s: %w", smtpPasswordSecretPath, err)
		}
		setYAMLMappingValue(notifyEmail, "smtp_password", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: encrypted})
		yamlMappingDelete(legacySMTP, "password")
	}
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("secure config directory: %w", err)
	}
	return writeConfigFileAtomic(path, encoded)
}

// LoadBuildEgressProxyToken reads and decrypts the build egress token. Legacy
// plaintext values in secrets.yml are immediately encrypted in place.
func LoadBuildEgressProxyToken(encryptionKey string) (string, bool, error) {
	configWriteMu.Lock()
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		configWriteMu.Unlock()
		return "", false, nil
	}
	if err != nil {
		configWriteMu.Unlock()
		return "", false, fmt.Errorf("read %s: %w", path, err)
	}
	root, err := parseSecretYAML(data, path)
	if err != nil {
		configWriteMu.Unlock()
		return "", false, err
	}
	node := yamlMappingLookup(root.Content[0], "server", "builds", "egress_proxy_token")
	configWriteMu.Unlock()
	if node == nil || node.Tag == "!!null" || node.Value == "" {
		return "", node != nil, nil
	}
	if strings.HasPrefix(node.Value, "enc:v1:") {
		plaintext, err := decryptSecretAt(node.Value, encryptionKey, buildEgressProxyTokenSecretPath)
		if err != nil {
			return "", true, fmt.Errorf("decrypt %s: %w", buildEgressProxyTokenSecretPath, err)
		}
		return plaintext, true, nil
	}
	if err := SaveBuildEgressProxyToken(node.Value, encryptionKey); err != nil {
		return "", true, fmt.Errorf("migrate plaintext %s: %w", buildEgressProxyTokenSecretPath, err)
	}
	return node.Value, true, nil
}

// SaveBuildEgressProxyToken writes only an encrypted token value to secrets.yml.
func SaveBuildEgressProxyToken(token, encryptionKey string) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	if token == "" {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return nil
		} else if err != nil {
			return fmt.Errorf("stat %s: %w", path, err)
		}
	}
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("update %s: expected a YAML mapping", path)
	}
	builds := yamlMappingChild(yamlMappingChild(root.Content[0], "server"), "builds")
	if token == "" {
		yamlMappingDelete(builds, "egress_proxy_token")
	} else {
		if err := validateEncryptionKey(encryptionKey); err != nil {
			return fmt.Errorf("encrypt %s: %w", buildEgressProxyTokenSecretPath, err)
		}
		encrypted, err := encryptSecretAt(token, encryptionKey, buildEgressProxyTokenSecretPath)
		if err != nil {
			return fmt.Errorf("encrypt %s: %w", buildEgressProxyTokenSecretPath, err)
		}
		setYAMLMappingValue(builds, "egress_proxy_token", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: encrypted})
	}
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("secure config directory: %w", err)
	}
	return writeConfigFileAtomic(path, encoded)
}

// LoadIdentityProviderSecrets loads the credential fields joined by provider
// name from secrets.yml. Only credential fields are returned to runtime config.
func LoadIdentityProviderSecrets(encryptionKey string) (map[string][]map[string]any, bool, error) {
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root, err := readYAMLDocument(path)
	if err != nil {
		return nil, false, err
	}
	result := make(map[string][]map[string]any)
	found := false
	plaintext := false
	for kind, fields := range map[string][]string{"oidc": {"client_secret"}, "ldap": {"bind_password"}, "saml": {"sp_private_key_pem", "sp_private_key_pem_next"}} {
		providers := yamlMappingLookup(root.Content[0], "server", "auth", kind, "providers")
		if providers == nil || providers.Kind != yaml.SequenceNode {
			continue
		}
		for _, entry := range providers.Content {
			nameNode := yamlMappingLookup(entry, "name")
			if nameNode == nil {
				continue
			}
			name := nameNode.Value
			values := map[string]any{"name": name}
			for _, field := range fields {
				secretNode := yamlMappingLookup(entry, field)
				if secretNode == nil || secretNode.Value == "" {
					continue
				}
				value := secretNode.Value
				if strings.HasPrefix(value, "enc:v1:") {
					value, err = decryptSecretAt(value, encryptionKey, fmt.Sprintf("server.auth.%s.providers.%s.%s", kind, name, field))
					if err != nil {
						return nil, true, fmt.Errorf("decrypt identity provider secret: %w", err)
					}
				} else {
					plaintext = true
				}
				values[field] = value
				found = true
			}
			if len(values) > 1 {
				result[kind] = append(result[kind], values)
			}
		}
	}
	if plaintext {
		configWriteMu.Lock()
		for kind, fields := range map[string][]string{"oidc": {"client_secret"}, "ldap": {"bind_password"}, "saml": {"sp_private_key_pem", "sp_private_key_pem_next"}} {
			providers := yamlMappingLookup(root.Content[0], "server", "auth", kind, "providers")
			if providers == nil || providers.Kind != yaml.SequenceNode {
				continue
			}
			for _, entry := range providers.Content {
				nameNode := yamlMappingLookup(entry, "name")
				if nameNode == nil {
					continue
				}
				for _, field := range fields {
					secretNode := yamlMappingLookup(entry, field)
					if secretNode == nil || secretNode.Value == "" || strings.HasPrefix(secretNode.Value, "enc:v1:") {
						continue
					}
					encrypted, encryptErr := encryptSecretAt(secretNode.Value, encryptionKey, fmt.Sprintf("server.auth.%s.providers.%s.%s", kind, nameNode.Value, field))
					if encryptErr != nil {
						configWriteMu.Unlock()
						return nil, true, encryptErr
					}
					secretNode.Tag = "!!str"
					secretNode.Value = encrypted
				}
			}
		}
		encoded, encodeErr := yaml.Marshal(root)
		if encodeErr == nil {
			encodeErr = writeConfigFileAtomic(path, encoded)
		}
		configWriteMu.Unlock()
		if encodeErr != nil {
			return nil, true, encodeErr
		}
	}
	return result, found, nil
}

// LoadBackupEncryptionPassword reads and decrypts the backup password from
// secrets.yml. Plaintext legacy secret values are migrated in place.
func LoadBackupEncryptionPassword(encryptionKey string) (string, bool, error) {
	configWriteMu.Lock()
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		configWriteMu.Unlock()
		return "", false, nil
	}
	if err != nil {
		configWriteMu.Unlock()
		return "", false, fmt.Errorf("read %s: %w", path, err)
	}
	root, err := parseSecretYAML(data, path)
	if err != nil {
		configWriteMu.Unlock()
		return "", false, err
	}
	node := yamlMappingLookup(root.Content[0], "backup", "encryption", "password")
	legacy := node == nil
	if legacy {
		node = yamlMappingLookup(root.Content[0], "server", "backup", "encryption_password")
	}
	configWriteMu.Unlock()
	if node == nil || node.Tag == "!!null" || strings.TrimSpace(node.Value) == "" {
		return "", node != nil, nil
	}
	value := node.Value
	if strings.HasPrefix(value, "enc:v1:") {
		context := backupPasswordSecretPath
		if legacy {
			context = legacyBackupPasswordSecretPath
		}
		plaintext, err := decryptSecretAt(value, encryptionKey, context)
		if err != nil {
			return "", true, fmt.Errorf("decrypt %s: %w", context, err)
		}
		if legacy {
			if err := SaveBackupEncryptionPassword(plaintext, encryptionKey); err != nil {
				return "", true, fmt.Errorf("migrate %s: %w", legacyBackupPasswordSecretPath, err)
			}
		}
		return plaintext, true, nil
	}
	if err := SaveBackupEncryptionPassword(value, encryptionKey); err != nil {
		return "", true, fmt.Errorf("migrate plaintext %s: %w", backupPasswordSecretPath, err)
	}
	return value, true, nil
}

// SaveBackupEncryptionPassword writes the backup encryption password only to
// secrets.yml, protected by the configured AES-256-GCM encryption key.
func SaveBackupEncryptionPassword(password, encryptionKey string) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	if password == "" {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return nil
		} else if err != nil {
			return fmt.Errorf("stat %s: %w", path, err)
		}
	}
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("update %s: expected a YAML mapping", path)
	}
	server := yamlMappingLookup(root.Content[0], "server")
	legacyBackup := yamlMappingLookup(server, "backup")
	if password == "" {
		yamlMappingDelete(legacyBackup, "encryption_password")
		yamlMappingDelete(yamlMappingLookup(root.Content[0], "backup", "encryption"), "password")
	} else {
		if err := validateEncryptionKey(encryptionKey); err != nil {
			return fmt.Errorf("encrypt %s: %w", backupPasswordSecretPath, err)
		}
		encrypted, err := encryptSecret(password, encryptionKey)
		if err != nil {
			return fmt.Errorf("encrypt %s: %w", backupPasswordSecretPath, err)
		}
		yamlMappingDelete(legacyBackup, "encryption_password")
		backup := yamlMappingChild(root.Content[0], "backup")
		encryption := yamlMappingChild(backup, "encryption")
		setYAMLMappingValue(encryption, "password", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: encrypted})
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("secure config directory: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

// LoadTLSLetsEncryptCredentials decrypts canonical secrets and migrates any
// plaintext values found in the legacy server.yml field into secrets.yml.
func LoadTLSLetsEncryptCredentials(legacy map[string]string, encryptionKey string) (map[string]string, bool, bool, error) {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	secretPath := filepath.Join(paths.ConfigDir(), "secrets.yml")
	secretRoot, err := readYAMLDocument(secretPath)
	if err != nil {
		return nil, false, false, err
	}
	needsWrite := false
	secretNode := yamlMappingLookup(secretRoot.Content[0], "ssl", "letsencrypt", "dns_credentials")
	legacySecretNode := yamlMappingLookup(secretRoot.Content[0], "server", "ssl", "letsencrypt", "dns_credentials")
	if secretNode == nil && legacySecretNode != nil {
		secretNode = cloneYAMLNode(legacySecretNode)
		letsencrypt := yamlMappingChild(yamlMappingChild(secretRoot.Content[0], "ssl"), "letsencrypt")
		setYAMLMappingValue(letsencrypt, "dns_credentials", secretNode)
		yamlMappingDelete(yamlMappingLookup(secretRoot.Content[0], "server", "ssl", "letsencrypt"), "dns_credentials")
		needsWrite = true
	} else if legacySecretNode != nil {
		yamlMappingDelete(yamlMappingLookup(secretRoot.Content[0], "server", "ssl", "letsencrypt"), "dns_credentials")
		needsWrite = true
	}
	credentials := make(map[string]string)
	if secretNode != nil {
		if secretNode.Kind != yaml.MappingNode {
			return nil, false, false, fmt.Errorf("%s must be a map", tlsDNSCredentialsSecretPath)
		}
		for i := 0; i+1 < len(secretNode.Content); i += 2 {
			name, valueNode := secretNode.Content[i].Value, secretNode.Content[i+1]
			if name == "" || valueNode.Kind != yaml.ScalarNode {
				return nil, false, false, fmt.Errorf("%s contains an invalid credential entry", tlsDNSCredentialsSecretPath)
			}
			value := valueNode.Value
			secretPathName := tlsDNSCredentialsSecretPath + "." + name
			if strings.HasPrefix(value, "enc:v1:") {
				value, err = decryptSecretAt(value, encryptionKey, secretPathName)
				if err != nil {
					value, err = decryptSecretAt(value, encryptionKey, legacyTLSDNSCredentialsSecretPath+"."+name)
					if err != nil {
						return nil, true, false, fmt.Errorf("decrypt %s: %w", secretPathName, err)
					}
					encrypted, encryptErr := encryptSecretAt(value, encryptionKey, secretPathName)
					if encryptErr != nil {
						return nil, false, false, fmt.Errorf("encrypt %s: %w", secretPathName, encryptErr)
					}
					valueNode.Value = encrypted
					valueNode.Tag = "!!str"
					needsWrite = true
				}
			} else {
				value, err = encryptSecretAt(value, encryptionKey, secretPathName)
				if err != nil {
					return nil, false, false, fmt.Errorf("encrypt %s: %w", secretPathName, err)
				}
				valueNode.Value = value
				valueNode.Tag = "!!str"
				needsWrite = true
				value, err = decryptSecretAt(value, encryptionKey, secretPathName)
				if err != nil {
					return nil, false, false, fmt.Errorf("verify %s encryption: %w", secretPathName, err)
				}
			}
			credentials[name] = value
		}
	}
	legacyMigrated := false
	if len(legacy) > 0 {
		legacyMigrated = true
		legacyValues := make(map[string]string, len(legacy))
		for name, value := range legacy {
			if strings.TrimSpace(name) == "" || value == "" {
				continue
			}
			if strings.HasPrefix(value, "enc:v1:") {
				value, err = decryptSecretAt(value, encryptionKey, tlsDNSCredentialsSecretPath+"."+name)
				if err != nil {
					value, err = decryptSecretAt(value, encryptionKey, legacyTLSDNSCredentialsSecretPath+"."+name)
					if err != nil {
						return nil, false, false, fmt.Errorf("decrypt legacy %s.%s: %w", tlsDNSCredentialsSecretPath, name, err)
					}
				}
			}
			legacyValues[name] = value
		}
		for name, value := range legacyValues {
			if _, exists := credentials[name]; exists {
				log.Printf("WARN: config: legacy DNS credential %s ignored because the canonical map contains it", name)
				continue
			}
			credentials[name] = value
		}
		if len(credentials) > 0 {
			secretNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			for name, value := range credentials {
				secretPathName := tlsDNSCredentialsSecretPath + "." + name
				encrypted, encryptErr := encryptSecretAt(value, encryptionKey, secretPathName)
				if encryptErr != nil {
					return nil, false, false, fmt.Errorf("encrypt %s: %w", secretPathName, encryptErr)
				}
				secretNode.Content = append(secretNode.Content, yamlScalar("!!str", name), yamlScalar("!!str", encrypted))
			}
			letsencrypt := yamlMappingChild(yamlMappingChild(secretRoot.Content[0], "ssl"), "letsencrypt")
			setYAMLMappingValue(letsencrypt, "dns_credentials", secretNode)
			needsWrite = true
		}
	}
	if needsWrite {
		encoded, encodeErr := yaml.Marshal(secretRoot)
		if encodeErr != nil {
			return nil, false, false, fmt.Errorf("encode %s: %w", secretPath, encodeErr)
		}
		if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
			return nil, false, false, fmt.Errorf("create config directory: %w", err)
		}
		if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
			return nil, false, false, fmt.Errorf("secure config directory: %w", err)
		}
		if err := writeConfigFileAtomic(secretPath, encoded); err != nil {
			return nil, false, false, err
		}
	}
	if legacyMigrated {
		if err := clearLegacyTLSDNSCredentials(); err != nil {
			return nil, false, false, err
		}
	}
	return credentials, len(credentials) > 0, legacyMigrated, nil
}

// SaveTLSLetsEncryptCredentials replaces the encrypted provider credential map.
func SaveTLSLetsEncryptCredentials(credentials map[string]string, encryptionKey string) error {
	if len(credentials) > 0 {
		if err := validateEncryptionKey(encryptionKey); err != nil {
			return fmt.Errorf("encrypt %s: %w", tlsDNSCredentialsSecretPath, err)
		}
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root, err := readYAMLDocument(path)
	if err != nil {
		return err
	}
	ssl := yamlMappingChild(root.Content[0], "ssl")
	letsencrypt := yamlMappingChild(ssl, "letsencrypt")
	entries := make(map[string]*yaml.Node, len(credentials))
	for name, value := range credentials {
		if strings.TrimSpace(name) == "" || value == "" {
			continue
		}
		encrypted, err := encryptSecretAt(value, encryptionKey, tlsDNSCredentialsSecretPath+"."+name)
		if err != nil {
			return fmt.Errorf("encrypt %s.%s: %w", tlsDNSCredentialsSecretPath, name, err)
		}
		entries[name] = yamlScalar("!!str", encrypted)
	}
	if len(entries) == 0 {
		yamlMappingDelete(letsencrypt, "dns_credentials")
	} else {
		setYAMLMappingValue(letsencrypt, "dns_credentials", yamlMapping(entries))
	}
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("secure config directory: %w", err)
	}
	return writeConfigFileAtomic(path, encoded)
}

// SaveTLSLetsEncryptSettings persists non-secret ACME settings to server.yml
// and DNS credentials to the encrypted canonical secrets.yml location.
func SaveTLSLetsEncryptSettings(settings TLSLetsEncryptConfig, encryptionKey string) error {
	settings.Challenge = strings.ToLower(strings.TrimSpace(settings.Challenge))
	if settings.Challenge == "" {
		settings.Challenge = "http-01"
	}
	if settings.Challenge != "http-01" && settings.Challenge != "tls-alpn-01" && settings.Challenge != "dns-01" {
		return fmt.Errorf("unsupported TLS challenge type")
	}
	settings.Email = strings.TrimSpace(settings.Email)
	settings.DNSProvider = strings.ToLower(strings.TrimSpace(settings.DNSProvider))
	if settings.Challenge == "dns-01" && settings.Enabled && settings.DNSProvider == "" {
		return fmt.Errorf("DNS provider is required for DNS-01")
	}
	if err := SaveTLSLetsEncryptCredentials(settings.DNSCredentials, encryptionKey); err != nil {
		return err
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	root, err := readYAMLDocument(path)
	if err != nil {
		return err
	}
	ssl := yamlMappingChild(root.Content[0], "ssl")
	letsencrypt := yamlMappingChild(ssl, "letsencrypt")
	setYAMLMappingValue(letsencrypt, "enabled", yamlScalar("!!bool", strconv.FormatBool(settings.Enabled)))
	setYAMLMappingValue(letsencrypt, "challenge", yamlScalar("!!str", settings.Challenge))
	setYAMLMappingValue(letsencrypt, "email", yamlScalar("!!str", settings.Email))
	setYAMLMappingValue(letsencrypt, "dns_provider", yamlScalar("!!str", settings.DNSProvider))
	yamlMappingDelete(letsencrypt, "dns_credentials")
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeConfigFileAtomic(path, encoded)
}

func clearLegacyTLSDNSCredentials() error {
	pathsToUpdate := []string{paths.ConfigFile()}
	dropInDir := paths.ConfigDropInDir()
	entries, err := os.ReadDir(dropInDir)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read config drop-in directory: %w", err)
	}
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
		pathsToUpdate = append(pathsToUpdate, target)
	}
	for _, path := range pathsToUpdate {
		original, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %s before removing TLS credentials: %w", path, err)
		}
		root, err := readYAMLDocument(path)
		if err != nil {
			return err
		}
		letsencrypt := yamlMappingLookup(root.Content[0], "ssl", "letsencrypt")
		if yamlMappingLookup(root.Content[0], "ssl", "letsencrypt", "dns_credentials") == nil {
			continue
		}
		yamlMappingDelete(letsencrypt, "dns_credentials")
		encoded, err := yaml.Marshal(root)
		if err != nil {
			return fmt.Errorf("encode %s: %w", path, err)
		}
		if err := writeConfigFileAtomic(path+".bak", original); err != nil {
			return fmt.Errorf("back up %s before removing TLS credentials: %w", path, err)
		}
		if err := os.Chmod(path+".bak", 0o600); err != nil {
			return fmt.Errorf("secure %s.bak: %w", path, err)
		}
		if err := writeConfigFileAtomic(path, encoded); err != nil {
			return err
		}
	}
	return nil
}

// PrepareBackupRestoreSecrets encodes the scheduled-backup password into the
// restored secrets document without writing to the live configuration.
func PrepareBackupRestoreSecrets(data []byte, password string) ([]byte, error) {
	if strings.TrimSpace(password) == "" || password != strings.TrimSpace(password) {
		return nil, fmt.Errorf("scheduled backup password is invalid")
	}
	root, err := parseSecretYAML(data, "restored secrets.yml")
	if err != nil {
		return nil, err
	}
	server := yamlMappingLookup(root.Content[0], "server")
	security := yamlMappingLookup(server, "security")
	key := yamlMappingValue(security, "encryption_key")
	if key == nil || validateEncryptionKey(key.Value) != nil {
		return nil, fmt.Errorf("restored encryption key is unavailable")
	}
	encrypted, err := encryptSecret(password, key.Value)
	if err != nil {
		return nil, fmt.Errorf("encrypt scheduled backup password: %w", err)
	}
	legacyBackup := yamlMappingLookup(yamlMappingLookup(root.Content[0], "server"), "backup")
	yamlMappingDelete(legacyBackup, "encryption_password")
	backup := yamlMappingChild(root.Content[0], "backup")
	encryption := yamlMappingChild(backup, "encryption")
	setYAMLMappingValue(encryption, "password", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: encrypted})
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return nil, fmt.Errorf("encode restored secrets.yml: %w", err)
	}
	return encoded, nil
}

// LoadOrCreateMetricsTokens returns the independent scraper credentials,
// creating any missing service token and persisting it encrypted in secrets.yml.
func LoadOrCreateMetricsTokens(encryptionKey string) (map[string]string, error) {
	if err := validateEncryptionKey(encryptionKey); err != nil {
		return nil, fmt.Errorf("metrics service tokens require the configured encryption key: %w", err)
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("parse %s: expected a YAML mapping", path)
	}
	tokensNode := yamlMappingLookup(root.Content[0], "server", "metrics", "auth", "tokens")
	if tokensNode != nil && tokensNode.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("parse %s: %s must be a mapping", path, metricsSecretPath)
	}
	tokens := make(map[string]string, 3)
	changed := false
	for _, service := range []string{"prometheus", "grafana", "loki"} {
		node := yamlMappingValue(tokensNode, service)
		value := ""
		if node != nil && node.Tag != "!!null" {
			value = strings.TrimSpace(node.Value)
		}
		secretPath := metricsSecretPath + "." + service
		if strings.HasPrefix(value, "enc:v1:") {
			plaintext, err := decryptSecretAt(value, encryptionKey, secretPath)
			if err != nil {
				return nil, fmt.Errorf("decrypt %s: %w", secretPath, err)
			}
			value = plaintext
		} else if value != "" {
			changed = true
		}
		if value == "" {
			generated, err := generateBase62Token("mtr_")
			if err != nil {
				return nil, fmt.Errorf("generate %s: %w", secretPath, err)
			}
			value = generated
			changed = true
		}
		tokens[service] = value
		if node == nil || !strings.HasPrefix(node.Value, "enc:v1:") {
			encrypted, err := encryptSecretAt(value, encryptionKey, secretPath)
			if err != nil {
				return nil, fmt.Errorf("encrypt %s: %w", secretPath, err)
			}
			setYAMLMappingValue(yamlMappingChild(yamlMappingChild(yamlMappingChild(yamlMappingChild(root.Content[0], "server"), "metrics"), "auth"), "tokens"), service, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: encrypted})
			changed = true
		}
	}
	if changed {
		data, err := yaml.Marshal(root)
		if err != nil {
			return nil, fmt.Errorf("encode %s: %w", path, err)
		}
		if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
			return nil, fmt.Errorf("create config directory: %w", err)
		}
		if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
			return nil, fmt.Errorf("secure config directory: %w", err)
		}
		if err := writeConfigFileAtomic(path, data); err != nil {
			return nil, err
		}
	}
	return tokens, nil
}

func SaveMetricsTokens(tokens map[string]string, encryptionKey string) (map[string]string, error) {
	if err := validateEncryptionKey(encryptionKey); err != nil {
		return nil, fmt.Errorf("metrics service tokens require the configured encryption key: %w", err)
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	root, err := readYAMLDocument(path)
	if err != nil {
		return nil, err
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("parse %s: expected a YAML mapping", path)
	}
	services := []string{"prometheus", "grafana", "loki"}
	plain := make(map[string]string, len(services))
	tokenNodes := yamlMappingChild(yamlMappingChild(yamlMappingChild(root.Content[0], "server"), "metrics"), "auth")
	tokenNodes = yamlMappingChild(tokenNodes, "tokens")
	for _, service := range services {
		value := strings.TrimSpace(tokens[service])
		if value == "" {
			value, err = generateBase62Token("mtr_")
			if err != nil {
				return nil, fmt.Errorf("generate %s.%s: %w", metricsSecretPath, service, err)
			}
		}
		if !validMetricsToken(value) {
			return nil, fmt.Errorf("%s.%s must use the mtr_ prefix followed by 32 base62 characters", metricsSecretPath, service)
		}
		encrypted, err := encryptSecretAt(value, encryptionKey, metricsSecretPath+"."+service)
		if err != nil {
			return nil, fmt.Errorf("encrypt %s.%s: %w", metricsSecretPath, service, err)
		}
		setYAMLMappingValue(tokenNodes, service, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: encrypted})
		plain[service] = value
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return nil, fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
		return nil, fmt.Errorf("secure config directory: %w", err)
	}
	if err := writeConfigFileAtomic(path, data); err != nil {
		return nil, err
	}
	return plain, nil
}

func removeLegacyBackupPassword() error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	root, err := parseSecretYAML(data, path)
	if err != nil {
		return err
	}
	server := yamlMappingLookup(root.Content[0], "server")
	backup := yamlMappingLookup(server, "backup")
	encryption := yamlMappingLookup(backup, "encryption")
	if encryption == nil || yamlMappingValue(encryption, "password") == nil {
		return nil
	}
	yamlMappingDelete(encryption, "password")
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeConfigFileAtomic(path, encoded)
}

func encryptSecret(plaintext, encryptionKey string) (string, error) {
	return encryptSecretAt(plaintext, encryptionKey, backupPasswordSecretPath)
}

func encryptSecretAt(plaintext, encryptionKey, context string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encryptionKey))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), []byte(context))
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptSecret(value, encryptionKey string) (string, error) {
	return decryptSecretAt(value, encryptionKey, backupPasswordSecretPath)
}

func decryptSecretAt(value, encryptionKey, context string) (string, error) {
	if err := validateEncryptionKey(encryptionKey); err != nil {
		return "", err
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return "", err
	}
	key, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(encryptionKey))
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(sealed) < gcm.NonceSize() {
		return "", fmt.Errorf("ciphertext is too short")
	}
	nonce, ciphertext := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte(context))
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

// EncryptSensitiveValue encrypts one database value with the configured AES key
// and binds its ciphertext to the supplied stable field name.
func EncryptSensitiveValue(plaintext, encryptionKey, context string) (string, error) {
	if context == "" {
		return "", fmt.Errorf("encryption context is required")
	}
	if err := validateEncryptionKey(encryptionKey); err != nil {
		return "", err
	}
	return encryptSecretAt(plaintext, encryptionKey, context)
}

// DecryptSensitiveValue decrypts a database value encrypted for the same field.
func DecryptSensitiveValue(value, encryptionKey, context string) (string, error) {
	if context == "" {
		return "", fmt.Errorf("encryption context is required")
	}
	if err := validateEncryptionKey(encryptionKey); err != nil {
		return "", err
	}
	if !strings.HasPrefix(value, "enc:v1:") {
		return "", fmt.Errorf("encrypted value has an unsupported format")
	}
	return decryptSecretAt(value, encryptionKey, context)
}

func parseSecretYAML(data []byte, path string) (*yaml.Node, error) {
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if err := yaml.Unmarshal(data, root); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("parse %s: expected a YAML mapping", path)
	}
	return root, nil
}

func yamlMappingLookup(mapping *yaml.Node, keys ...string) *yaml.Node {
	current := mapping
	for _, key := range keys {
		if current == nil || current.Kind != yaml.MappingNode {
			return nil
		}
		current = yamlMappingValue(current, key)
	}
	return current
}

func yamlMappingValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1]
		}
	}
	return nil
}

func yamlMappingDelete(mapping *yaml.Node, key string) {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
			return
		}
	}
}
