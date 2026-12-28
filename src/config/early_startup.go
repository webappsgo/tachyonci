package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
	"gopkg.in/yaml.v3"
)

// EarlyStartupConfig contains the small, non-secret subset needed before the
// service drops privileges and loads the complete runtime configuration.
type EarlyStartupConfig struct {
	Port           int
	HTTPSPort      int
	PortValue      string
	HasPort        bool
	Address        string
	Daemonize      bool
	PIDFileEnabled bool
}

// PeekEarlyStartup reads listener and process settings from server.yml and
// ordered drop-ins. It deliberately never opens secrets.yml and skips files
// that cannot be parsed; the full configuration load reports those errors.
func PeekEarlyStartup() EarlyStartupConfig {
	merged := make(map[string]any)
	configDir := paths.ConfigDir()
	mainPath := filepath.Join(configDir, "server.yml")
	if values, ok := readEarlyYAML(mainPath); ok {
		merged = mergeConfigValues(merged, values)
	}

	dropInDir := paths.ConfigDropInDir()
	entries, _ := os.ReadDir(dropInDir)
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
		if values, ok := readEarlyYAML(path); ok {
			merged = mergeConfigValues(merged, values)
		}
	}

	result := EarlyStartupConfig{PIDFileEnabled: true}
	serverValues, ok := merged["server"].(map[string]any)
	if !ok {
		return result
	}
	if ports, ok := earlyPort(serverValues["port"]); ok {
		result.Port = ports.HTTP
		result.HTTPSPort = ports.HTTPS
		result.PortValue = portSettingString(ports)
		result.HasPort = true
	}
	if address, ok := serverValues["address"].(string); ok {
		result.Address = strings.TrimSpace(address)
	}
	if daemonize, ok := serverValues["daemonize"].(bool); ok {
		result.Daemonize = daemonize
	}
	if pidFile, ok := serverValues["pid"].(bool); ok {
		result.PIDFileEnabled = pidFile
	} else if pidFile, ok := serverValues["pidfile"].(bool); ok {
		result.PIDFileEnabled = pidFile
	}
	return result
}

// ReadStatusListener reads only the listener settings needed by --status. It
// never creates directories, changes permissions, or persists runtime defaults.
func ReadStatusListener() (string, int, bool, error) {
	merged := make(map[string]any)
	mainPath := paths.ConfigFile()
	values, exists, err := readEarlyYAMLStrict(mainPath)
	if err != nil {
		return "", 0, false, err
	}
	if exists {
		merged = mergeConfigValues(merged, values)
	}
	dropInDir := paths.ConfigDropInDir()
	entries, err := os.ReadDir(dropInDir)
	if err != nil && !os.IsNotExist(err) {
		return "", 0, false, fmt.Errorf("read configuration drop-ins: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		candidate := filepath.Join(dropInDir, name)
		target, err := filepath.EvalSymlinks(candidate)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", 0, false, fmt.Errorf("resolve configuration drop-in %s: %w", name, err)
		}
		relative, err := filepath.Rel(dropInDir, target)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			continue
		}
		info, err := os.Stat(target)
		if err != nil {
			return "", 0, false, fmt.Errorf("inspect configuration drop-in %s: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		values, exists, err := readEarlyYAMLStrict(target)
		if err != nil {
			return "", 0, false, fmt.Errorf("parse configuration drop-in %s: %w", name, err)
		}
		if exists {
			merged = mergeConfigValues(merged, values)
		}
	}
	serverValues, _ := merged["server"].(map[string]any)
	address, _ := serverValues["address"].(string)
	ports, _ := earlyPort(serverValues["port"])
	sslValues, _ := serverValues["ssl"].(map[string]any)
	tlsEnabled, _ := sslValues["enabled"].(bool)
	if address == "" {
		address = strings.TrimSpace(os.Getenv("LISTEN"))
	}
	if address == "" {
		address = defaultListenAddress
	}
	if configured := strings.TrimSpace(os.Getenv("PORT")); configured != "" {
		if configuredPorts, ok := earlyPort(configured); ok {
			ports = configuredPorts
		}
	}
	if ports.HTTP == 0 {
		return "", 0, false, fmt.Errorf("server listener port is not configured")
	}
	useTLS := ports.HTTPS == 0 && (tlsEnabled || ports.HTTP == 443)
	return address, ports.HTTP, useTLS, nil
}

func readEarlyYAMLStrict(path string) (map[string]any, bool, error) {
	target, err := filepath.EvalSymlinks(path)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	configDir, err := filepath.Abs(paths.ConfigDir())
	if err != nil {
		return nil, false, err
	}
	target, err = filepath.Abs(target)
	if err != nil {
		return nil, false, err
	}
	relative, err := filepath.Rel(configDir, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, false, fmt.Errorf("configuration file resolves outside the configuration directory")
	}
	info, err := os.Stat(target)
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("configuration file is not regular")
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return nil, false, err
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		return nil, false, fmt.Errorf("parse configuration file: %w", err)
	}
	return values, true, nil
}

func readEarlyYAML(path string) (map[string]any, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		return nil, false
	}
	return values, true
}

func earlyPort(value any) (listenerPorts, bool) {
	ports, err := parsePortSetting(value)
	return ports, err == nil && ports.HTTP > 0
}

func portSettingString(ports listenerPorts) string {
	if ports.HTTPS > 0 {
		return strconv.Itoa(ports.HTTP) + "," + strconv.Itoa(ports.HTTPS)
	}
	return strconv.Itoa(ports.HTTP)
}
