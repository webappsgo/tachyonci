package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/tachyonci/src/paths"
)

type configSourceSnapshot struct {
	path    string
	oldData []byte
	existed bool
	root    *yaml.Node
}

// AdminServerSettings contains the six general settings on the Server Settings page.
type AdminServerSettings struct {
	Port      string
	Mode      string
	FQDN      string
	Address   string
	Daemonize bool
	PID       bool
}

// ReadAdminServerSettings returns the merged file values, falling back to the
// effective runtime values for keys absent from every editable source.
func ReadAdminServerSettings(fallback ServerSettings) (AdminServerSettings, error) {
	port := fmt.Sprint(fallback.Port)
	if fallback.HTTPSPort > 0 {
		port += "," + fmt.Sprint(fallback.HTTPSPort)
	}
	settings := AdminServerSettings{Port: port, Mode: fallback.Mode, FQDN: fallback.Domain, Address: fallback.Host, PID: fallback.PIDFileEnabled}
	sources, err := editableConfigSources()
	if err != nil {
		return settings, err
	}
	for _, path := range sources {
		root, err := readYAMLDocument(path)
		if err != nil {
			return settings, fmt.Errorf("read configuration source %s: %w", filepath.Base(path), err)
		}
		server := yamlMappingExistingChild(root.Content[0], "server")
		if server == nil {
			continue
		}
		readString := func(key string, target *string) error {
			if key == "fqdn" && strings.TrimSpace(os.Getenv("DOMAIN")) != "" {
				return nil
			}
			node := yamlMappingExistingChild(server, key)
			if node == nil || node.Tag == "!!null" {
				return nil
			}
			var value any
			if err := node.Decode(&value); err != nil {
				return err
			}
			*target = fmt.Sprint(value)
			return nil
		}
		for _, setting := range []struct {
			key    string
			target *string
		}{{"port", &settings.Port}, {"mode", &settings.Mode}, {"fqdn", &settings.FQDN}, {"address", &settings.Address}} {
			if err := readString(setting.key, setting.target); err != nil {
				return settings, fmt.Errorf("read server.%s: %w", setting.key, err)
			}
		}
		for key, target := range map[string]*bool{"daemonize": &settings.Daemonize} {
			node := yamlMappingExistingChild(server, key)
			if node != nil && node.Tag != "!!null" {
				if err := node.Decode(target); err != nil {
					return settings, fmt.Errorf("read server.%s: %w", key, err)
				}
			}
		}
		pid := yamlMappingExistingChild(server, "pid")
		if pid == nil {
			pid = yamlMappingExistingChild(server, "pidfile")
		}
		if pid != nil && pid.Tag != "!!null" {
			if err := pid.Decode(&settings.PID); err != nil {
				return settings, fmt.Errorf("read server.pid: %w", err)
			}
		}
	}
	if strings.TrimSpace(os.Getenv("PORT")) != "" {
		settings.Port = port
	}
	if strings.TrimSpace(os.Getenv("MODE")) != "" {
		settings.Mode = fallback.Mode
	}
	switch strings.ToLower(strings.TrimSpace(settings.Mode)) {
	case "prod", "production":
		settings.Mode = "production"
	case "dev", "devel", "development":
		settings.Mode = "development"
	case "debug":
		settings.Mode = "debug"
	default:
		settings.Mode = fallback.Mode
	}
	return settings, nil
}

// SaveAdminServerSettings persists the editable general server settings in the
// configuration source that currently supplies each key.
func SaveAdminServerSettings(values map[string]any) error {
	allowed := map[string]bool{
		"server.port": true, "server.mode": true, "server.fqdn": true,
		"server.address": true, "server.daemonize": true, "server.pid": true, "server.pidfile": true,
	}
	if len(values) == 0 {
		return fmt.Errorf("at least one server setting is required")
	}
	if pid, exists := values["server.pid"]; exists {
		sources, err := editableConfigSources()
		if err != nil {
			return err
		}
		storageKey := "server.pid"
		for _, path := range sources {
			root, err := readYAMLDocument(path)
			if err != nil {
				return fmt.Errorf("inspect configuration source %s: %w", filepath.Base(path), err)
			}
			server := yamlMappingExistingChild(root.Content[0], "server")
			if server == nil {
				continue
			}
			if yamlMappingExistingChild(server, "pid") != nil {
				storageKey = "server.pid"
			} else if yamlMappingExistingChild(server, "pidfile") != nil {
				storageKey = "server.pidfile"
			}
		}
		if storageKey != "server.pid" {
			delete(values, "server.pid")
			values[storageKey] = pid
		}
	}
	nodes := make(map[string]*yaml.Node, len(values))
	for key, value := range values {
		if !allowed[key] {
			return fmt.Errorf("unknown server setting %q", key)
		}
		switch key {
		case "server.port":
			port, ok := value.(string)
			if !ok {
				return fmt.Errorf("server.port must be a string")
			}
			if _, err := parsePortSetting(port); err != nil {
				return fmt.Errorf("server.port: %w", err)
			}
			value = strings.TrimSpace(port)
		case "server.mode":
			mode, ok := value.(string)
			if !ok || (mode != "production" && mode != "development" && mode != "debug") {
				return fmt.Errorf("server.mode must be production, development or debug")
			}
		case "server.address":
			address, ok := value.(string)
			address = strings.TrimSpace(address)
			if !ok || address == "" || strings.ContainsAny(address, "\\/\r\n\t") {
				return fmt.Errorf("server.address must be a valid listen address")
			}
			if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
				if net.ParseIP(strings.Trim(address, "[]")) == nil {
					return fmt.Errorf("server.address must be a valid listen address")
				}
			} else if net.ParseIP(address) == nil && !validTrustedProxyHostname(address) {
				return fmt.Errorf("server.address must be a valid listen address")
			}
			value = address
		case "server.fqdn":
			fqdn, ok := value.(string)
			fqdn = strings.TrimSpace(fqdn)
			if !ok || strings.ContainsAny(fqdn, "\\/\r\n\t ") {
				return fmt.Errorf("server.fqdn must be a host name or empty")
			}
			if fqdn != "" && !validTrustedProxyHostname(fqdn) {
				return fmt.Errorf("server.fqdn must be a host name or empty")
			}
			value = fqdn
		case "server.daemonize", "server.pid", "server.pidfile":
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("%s must be a boolean", key)
			}
		}
		node, err := yamlNodeForValue(value)
		if err != nil {
			return fmt.Errorf("encode %s: %w", key, err)
		}
		nodes[key] = node
	}
	return persistEffectiveConfigKeys(nodes)
}

func persistEffectiveConfigKeys(values map[string]*yaml.Node) error {
	if len(values) == 0 {
		return nil
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()

	sources, err := editableConfigSources()
	if err != nil {
		return err
	}
	mainPath := paths.ConfigFile()
	if len(sources) == 0 {
		sources = []string{mainPath}
	}
	selected := make(map[string]string, len(values))
	for key := range values {
		segments := strings.Split(key, ".")
		if len(segments) == 0 || key == "" {
			return fmt.Errorf("invalid configuration key")
		}
		source := mainPath
		for _, path := range sources {
			root, readErr := readYAMLDocument(path)
			if readErr != nil {
				return fmt.Errorf("inspect configuration source %s: %w", filepath.Base(path), readErr)
			}
			if yamlPathExists(root.Content[0], segments) {
				source = path
			}
		}
		selected[key] = source
	}

	updates := make(map[string]map[string]*yaml.Node)
	for key, value := range values {
		path := selected[key]
		if updates[path] == nil {
			updates[path] = make(map[string]*yaml.Node)
		}
		updates[path][key] = value
	}
	pathsToWrite := make([]string, 0, len(updates))
	for path := range updates {
		pathsToWrite = append(pathsToWrite, path)
	}
	sort.Strings(pathsToWrite)
	snapshots := make([]configSourceSnapshot, 0, len(pathsToWrite))
	for _, path := range pathsToWrite {
		root, readErr := readYAMLDocument(path)
		if readErr != nil {
			return fmt.Errorf("read configuration source %s: %w", filepath.Base(path), readErr)
		}
		oldData, readErr := os.ReadFile(path)
		existed := readErr == nil
		if readErr != nil && !os.IsNotExist(readErr) {
			return fmt.Errorf("read configuration source %s: %w", filepath.Base(path), readErr)
		}
		snapshots = append(snapshots, configSourceSnapshot{path: path, oldData: oldData, existed: existed, root: root})
		for key, value := range updates[path] {
			segments := strings.Split(key, ".")
			parent := root.Content[0]
			for _, segment := range segments[:len(segments)-1] {
				parent = yamlMappingChild(parent, segment)
			}
			setYAMLMappingValue(parent, segments[len(segments)-1], value)
		}
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("create configuration directory: %w", err)
	}
	for index, snapshot := range snapshots {
		data, marshalErr := yaml.Marshal(snapshot.root)
		if marshalErr == nil {
			marshalErr = writeConfigFileAtomic(snapshot.path, data)
		}
		if marshalErr == nil {
			continue
		}
		rollbackErr := rollbackConfigSources(snapshots[:index+1])
		if rollbackErr != nil {
			return fmt.Errorf("save configuration source %s: %w (rollback failed: %v)", filepath.Base(snapshot.path), marshalErr, rollbackErr)
		}
		return fmt.Errorf("save configuration source %s: %w", filepath.Base(snapshot.path), marshalErr)
	}
	return nil
}

func rollbackConfigSources(snapshots []configSourceSnapshot) error {
	var failures []string
	for index := len(snapshots) - 1; index >= 0; index-- {
		snapshot := snapshots[index]
		var err error
		if snapshot.existed {
			err = writeConfigFileAtomic(snapshot.path, snapshot.oldData)
		} else {
			err = os.Remove(snapshot.path)
		}
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", filepath.Base(snapshot.path), err))
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return nil
}

func editableConfigSources() ([]string, error) {
	mainPath := paths.ConfigFile()
	mainPath, exists, err := secureConfigFile(mainPath)
	if err != nil {
		return nil, fmt.Errorf("inspect server.yml: %w", err)
	}
	sources := make([]string, 0, 1)
	if exists {
		sources = append(sources, mainPath)
	}
	dropInDir := paths.ConfigDropInDir()
	entries, err := os.ReadDir(dropInDir)
	if os.IsNotExist(err) {
		return sources, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read configuration drop-in directory: %w", err)
	}
	sort.SliceStable(entries, func(i, j int) bool {
		isCluster := func(name string) bool { return name == "cluster.yml" || name == "cluster.yaml" }
		if isCluster(entries[i].Name()) != isCluster(entries[j].Name()) {
			return !isCluster(entries[i].Name())
		}
		return entries[i].Name() < entries[j].Name()
	})
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(dropInDir, name)
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("inspect configuration drop-in %s: %w", name, err)
		}
		relative, err := filepath.Rel(dropInDir, target)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			continue
		}
		info, err := os.Stat(target)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if err := os.Chmod(target, 0o600); err != nil {
			return nil, fmt.Errorf("secure configuration drop-in %s: %w", name, err)
		}
		sources = append(sources, target)
	}
	return sources, nil
}

func yamlPathExists(root *yaml.Node, segments []string) bool {
	node := root
	for index, segment := range segments {
		node = yamlMappingExistingChild(node, segment)
		if node == nil || node.Kind != yaml.MappingNode && index != len(segments)-1 {
			return false
		}
	}
	return node != nil
}
