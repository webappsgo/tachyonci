package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func resolveClientConfigPath(value string) (string, error) {
	defaultPath, err := cliConfigPath()
	if err != nil {
		return "", err
	}
	if value == "" {
		return defaultPath, nil
	}
	if value == "~" || strings.HasPrefix(value, "~/") {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			return "", fmt.Errorf("find home directory: %w", homeErr)
		}
		value = filepath.Join(home, strings.TrimPrefix(value, "~/"))
	}
	if !filepath.IsAbs(value) {
		value = filepath.Join(filepath.Dir(defaultPath), value)
	}
	resolved := resolveConfigExtension(value)
	if _, err := os.Stat(resolved); errors.Is(err, os.ErrNotExist) && !clientConfigPathWritable(resolved, defaultPath) {
		return "", fmt.Errorf("selected CLI config %q does not exist and is outside the default config directory", resolved)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("inspect selected CLI config: %w", err)
	}
	return resolved, nil
}

func resolveConfigExtension(path string) string {
	extension := filepath.Ext(path)
	if extension == ".yml" || extension == ".yaml" || extension != "" {
		return path
	}
	if _, err := os.Stat(path + ".yml"); err == nil {
		return path + ".yml"
	}
	if _, err := os.Stat(path + ".yaml"); err == nil {
		return path + ".yaml"
	}
	return path + ".yml"
}

func readCLIConfigAt(path string) (cliConfig, error) {
	var cfg cliConfig
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		cfg.Display.Mode = "auto"
		applyClientOutputEnvironment(&cfg)
		return cfg, nil
	}
	if err != nil {
		return cfg, fmt.Errorf("read CLI config: %w", err)
	}
	if err := verifyPrivateFile(path); err != nil {
		return cfg, fmt.Errorf("read CLI config: %w", err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("read CLI config: %w", err)
	}
	if cfg.Display.Mode == "" {
		cfg.Display.Mode = "auto"
	}
	cfg.Display.Mode = strings.ToLower(strings.TrimSpace(cfg.Display.Mode))
	if cfg.Display.Mode != "auto" && cfg.Display.Mode != "gui" && cfg.Display.Mode != "tui" {
		return cfg, errors.New("display.mode must be auto, gui, or tui")
	}
	applyClientOutputEnvironment(&cfg)
	return cfg, nil
}

func saveCLIConnection(path, serverURL, token string) error {
	defaultPath, err := cliConfigPath()
	if err != nil {
		return err
	}
	if !clientConfigPathWritable(path, defaultPath) {
		return errors.New("user-selected CLI config files outside the default config directory are read-only")
	}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read config for update: %w", err)
	}
	if errors.Is(err, os.ErrNotExist) {
		rootDir := filepath.Dir(defaultPath)
		relative, relErr := filepath.Rel(rootDir, path)
		if relErr != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
			return errors.New("a new CLI config can only be created inside the default config directory")
		}
		data = []byte("{}\n")
	}
	root := &yaml.Node{}
	if err := yaml.Unmarshal(data, root); err != nil {
		return fmt.Errorf("parse CLI config for update: %w", err)
	}
	if len(root.Content) == 0 {
		root.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	document := root.Content[0]
	if document.Kind != yaml.MappingNode {
		return errors.New("CLI config root must be a mapping")
	}
	server := configMappingChild(document, "server")
	if server == nil {
		server = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		configSetMappingChild(document, "server", server)
	}
	configSetMappingChild(server, "primary", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: serverURL})
	if token != "" {
		auth := configMappingChild(document, "auth")
		if auth == nil {
			auth = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			configSetMappingChild(document, "auth", auth)
		}
		configSetMappingChild(auth, "token", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: token})
	}
	updated, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode CLI config: %w", err)
	}
	return writePrivateConfig(path, updated)
}

func clientConfigPathWritable(path, defaultPath string) bool {
	root, err := filepath.Abs(filepath.Dir(defaultPath))
	if err != nil {
		return false
	}
	root = filepath.Clean(root)
	candidate, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	candidate = filepath.Clean(candidate)
	if !pathWithin(root, candidate) {
		return false
	}
	resolvedRoot, err := resolveWithMissingTail(root)
	if err != nil {
		return false
	}
	resolvedCandidate, err := resolveWithMissingTail(candidate)
	if err != nil {
		return false
	}
	return pathWithin(resolvedRoot, resolvedCandidate)
}

func resolveWithMissingTail(path string) (string, error) {
	path = filepath.Clean(path)
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(path)
		if err == nil {
			for index := len(tail) - 1; index >= 0; index-- {
				resolved = filepath.Join(resolved, tail[index])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(path)
		if parent == path {
			return "", err
		}
		tail = append(tail, filepath.Base(path))
		path = parent
	}
}

func pathWithin(root, candidate string) bool {
	relative, err := filepath.Rel(root, candidate)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative)
}

func configMappingChild(mapping *yaml.Node, key string) *yaml.Node {
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			if mapping.Content[index+1].Kind != yaml.MappingNode {
				return nil
			}
			return mapping.Content[index+1]
		}
	}
	return nil
}

func configSetMappingChild(mapping *yaml.Node, key string, value *yaml.Node) {
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			mapping.Content[index+1] = value
			return
		}
	}
	mapping.Content = append(mapping.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func writePrivateConfig(path string, data []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure config directory: %w", err)
	}
	file, err := os.CreateTemp(directory, ".cli-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary config: %w", err)
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("secure temporary config: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("write temporary config: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync temporary config: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close temporary config: %w", err)
	}
	if err := os.Rename(temporary, path); err != nil {
		return fmt.Errorf("replace CLI config: %w", err)
	}
	return nil
}
