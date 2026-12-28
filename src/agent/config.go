package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	outputcli "github.com/webappsgo/tachyonci/src/cli"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
	"gopkg.in/yaml.v3"
)

type AgentConfig struct {
	Language   string           `yaml:"lang"`
	Server     ServerConfig     `yaml:"server"`
	Auth       AuthConfig       `yaml:"auth"`
	Identity   IdentityConfig   `yaml:"identity"`
	Collection CollectionConfig `yaml:"collection"`
	Logging    LoggingConfig    `yaml:"logging"`
	Health     HealthConfig     `yaml:"health"`
	Update     UpdateConfig     `yaml:"update"`
	Output     OutputConfig     `yaml:"output"`
	Debug      bool             `yaml:"debug"`
	Mode       string           `yaml:"mode"`
}

type OutputConfig struct {
	Color config.ColorPreference `yaml:"color"`
	Emoji config.BoolPreference  `yaml:"emoji"`
}

type ServerConfig struct {
	Primary        string        `yaml:"primary"`
	Cluster        []string      `yaml:"cluster"`
	APIVersion     string        `yaml:"api_version"`
	AdminPath      string        `yaml:"admin_path"`
	OrgSlug        string        `yaml:"org_slug,omitempty"`
	Timeout        agentDuration `yaml:"timeout"`
	Retry          int           `yaml:"retry"`
	RetryDelay     agentDuration `yaml:"retry_delay"`
	ReconnectDelay agentDuration `yaml:"reconnect_delay"`
}

type AuthConfig struct {
	Token     string `yaml:"token,omitempty"`
	TokenFile string `yaml:"token_file,omitempty"`
}

type IdentityConfig struct {
	Hostname    string            `yaml:"hostname"`
	DisplayName string            `yaml:"display_name"`
	Tags        []string          `yaml:"tags"`
	Labels      map[string]string `yaml:"labels"`
}

type CollectionConfig struct {
	Enabled  bool          `yaml:"enabled"`
	Interval agentDuration `yaml:"interval"`
	Batch    int           `yaml:"batch_size"`
	Buffer   int           `yaml:"buffer_size"`
}

type LoggingConfig struct {
	Level    string `yaml:"level"`
	File     string `yaml:"file,omitempty"`
	MaxSize  string `yaml:"max_size"`
	MaxFiles int    `yaml:"max_files"`
}

type HealthConfig struct {
	Enabled  bool          `yaml:"enabled"`
	Interval agentDuration `yaml:"interval"`
}

type UpdateConfig struct {
	Auto          bool          `yaml:"auto"`
	CheckInterval agentDuration `yaml:"check_interval"`
}

type agentDuration time.Duration

func (d *agentDuration) UnmarshalYAML(node *yaml.Node) error {
	value, err := time.ParseDuration(node.Value)
	if err != nil {
		seconds, parseErr := strconv.Atoi(node.Value)
		if parseErr != nil || seconds <= 0 {
			return fmt.Errorf("invalid duration %q", node.Value)
		}
		value = time.Duration(seconds) * time.Second
	}
	*d = agentDuration(value)
	return nil
}

func (d agentDuration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

type ConfigOverrides struct {
	ConfigDir      string
	DataDir        string
	LogDir         string
	Server         string
	TokenFile      string
	Mode           string
	Language       string
	OutputColor    string
	OutputColorSet bool
	Debug          bool
	DebugSet       bool
}

func defaultAgentConfig() AgentConfig {
	return AgentConfig{
		Language: "auto",
		Server: ServerConfig{
			APIVersion: "v1", AdminPath: "administration", Timeout: agentDuration(30 * time.Second),
			Retry: 3, RetryDelay: agentDuration(5 * time.Second), ReconnectDelay: agentDuration(10 * time.Second),
		},
		Identity:   IdentityConfig{Hostname: hostname(), Tags: []string{}, Labels: map[string]string{}},
		Collection: CollectionConfig{Enabled: true, Interval: agentDuration(60 * time.Second), Batch: 100, Buffer: 1000},
		Logging:    LoggingConfig{Level: "info", MaxSize: "10MB", MaxFiles: 5},
		Health:     HealthConfig{Enabled: true, Interval: agentDuration(30 * time.Second)},
		Update:     UpdateConfig{Auto: false, CheckInterval: agentDuration(6 * time.Hour)},
		Output:     OutputConfig{Color: "auto"},
		Mode:       "",
	}
}

func loadAgentConfig(overrides ConfigOverrides) (AgentConfig, string, error) {
	cfg := defaultAgentConfig()
	configDir := overrides.ConfigDir
	if configDir == "" {
		configDir = paths.ConfigDir()
	}
	configPath := filepath.Join(configDir, "agent.yml")
	content, configErr := readPrivateAgentConfig(configPath)
	if configErr == nil {
		if err := yaml.Unmarshal(content, &cfg); err != nil {
			return AgentConfig{}, "", fmt.Errorf("read agent config %s: %w", configPath, err)
		}
	} else if !errors.Is(configErr, os.ErrNotExist) {
		return AgentConfig{}, "", fmt.Errorf("read agent config %s: %w", configPath, configErr)
	}
	if err := applyAgentEnvironment(&cfg); err != nil {
		return AgentConfig{}, "", err
	}
	if overrides.Server != "" {
		cfg.Server.Primary = overrides.Server
	}
	if overrides.Mode != "" {
		cfg.Mode = overrides.Mode
	}
	if overrides.Language != "" {
		cfg.Language = overrides.Language
	}
	if overrides.DebugSet {
		cfg.Debug = overrides.Debug
	}
	if overrides.OutputColorSet {
		cfg.Output.Color = config.ColorPreference(config.NormalizeColorOrDefault("--color", overrides.OutputColor))
	}
	if overrides.TokenFile != "" {
		cfg.Auth.TokenFile = overrides.TokenFile
		cfg.Auth.Token = ""
	}
	if cfg.Auth.Token == "" && cfg.Auth.TokenFile != "" {
		var token string
		var err error
		if cfg.Auth.TokenFile == "-" {
			token, err = readAgentTokenLine(os.Stdin)
		} else {
			tokenPath := cfg.Auth.TokenFile
			if !filepath.IsAbs(tokenPath) {
				tokenPath = filepath.Join(configDir, tokenPath)
			}
			token, err = readPrivateAgentToken(tokenPath)
		}
		if err != nil {
			return AgentConfig{}, "", fmt.Errorf("read agent token file: %w", err)
		}
		cfg.Auth.Token = token
	}
	if cfg.Identity.Hostname == "" {
		cfg.Identity.Hostname = hostname()
	}
	if cfg.Identity.DisplayName == "" {
		cfg.Identity.DisplayName = cfg.Identity.Hostname
	}
	if cfg.Identity.Labels == nil {
		cfg.Identity.Labels = map[string]string{}
	}
	if cfg.Server.Cluster == nil {
		cfg.Server.Cluster = []string{}
	}
	if err := cfg.validate(); err != nil {
		return AgentConfig{}, "", err
	}
	return cfg, configPath, nil
}

func (c *AgentConfig) validate() error {
	if c.Server.APIVersion == "" || !regexp.MustCompile(`^[A-Za-z0-9._-]+$`).MatchString(c.Server.APIVersion) {
		return errors.New("server.api_version must be a non-empty route segment")
	}
	if c.Server.AdminPath == "" || !regexp.MustCompile(`^[A-Za-z0-9_-]+$`).MatchString(c.Server.AdminPath) {
		return errors.New("server.admin_path must be a non-empty route segment")
	}
	if c.Server.Timeout <= 0 || c.Server.Retry < 0 || c.Server.RetryDelay < 0 || c.Server.ReconnectDelay <= 0 {
		return errors.New("server timeouts and retry settings are invalid")
	}
	if c.Collection.Interval <= 0 || c.Collection.Batch < 1 || c.Collection.Buffer < 1 {
		return errors.New("collection interval, batch_size, and buffer_size must be positive")
	}
	if c.Health.Interval <= 0 || c.Update.CheckInterval <= 0 {
		return errors.New("health.interval and update.check_interval must be positive")
	}
	if c.Mode != "" && c.Mode != "production" && c.Mode != "development" && c.Mode != "debug" {
		return errors.New("mode must be production, development, or debug")
	}
	if c.Language == "" {
		return errors.New("lang must be auto or a locale code")
	}
	if c.Server.OrgSlug != "" && !regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`).MatchString(c.Server.OrgSlug) {
		return errors.New("server.org_slug must be a lowercase organization slug")
	}
	if c.Server.Primary != "" {
		if _, err := normalizeServerURL(c.Server.Primary); err != nil {
			return err
		}
	}
	for _, address := range c.Server.Cluster {
		if _, err := normalizeServerURL(address); err != nil {
			return fmt.Errorf("invalid cluster server URL: %w", err)
		}
	}
	if c.Auth.Token != "" {
		if err := validateAgentToken(c.Auth.Token); err != nil {
			return err
		}
	}
	return nil
}

func applyAgentEnvironment(c *AgentConfig) error {
	if value := config.Environment("TACHYONCI_AGENT_SERVER_PRIMARY"); value != "" {
		c.Server.Primary = value
	} else if value := agentDomainServerURL(os.Getenv("DOMAIN"), os.Getenv("PORT")); value != "" {
		c.Server.Primary = value
	}
	if value := config.Environment("TACHYONCI_AGENT_TOKEN"); value != "" {
		c.Auth.Token = value
	} else if value := os.Getenv("TOKEN"); value != "" {
		c.Auth.Token = value
	}
	if value := config.Environment("TACHYONCI_AGENT_HOSTNAME"); value != "" {
		c.Identity.Hostname = value
	}
	if value := config.Environment("TACHYONCI_AGENT_COLLECTION_INTERVAL"); value != "" {
		interval, err := parseInterval(value)
		if err != nil {
			return fmt.Errorf("invalid TACHYONCI_AGENT_COLLECTION_INTERVAL: %w", err)
		}
		c.Collection.Interval = agentDuration(interval)
	}
	c.Output.Color = config.ColorPreference(config.NormalizeColorOrDefault("output.color", string(c.Output.Color)))
	if value := config.Environment("TACHYONCI_OUTPUT_COLOR"); value != "" {
		c.Output.Color = config.ColorPreference(config.NormalizeColorOrDefault("TACHYONCI_OUTPUT_COLOR", value))
	}
	if value := config.Environment("TACHYONCI_OUTPUT_EMOJI"); value != "" {
		emoji, err := config.ParseBool(value, false)
		if err != nil {
			slog.Warn("invalid TACHYONCI_OUTPUT_EMOJI; using auto", "event", "agent.config.invalid_output_emoji")
			c.Output.Emoji = config.BoolPreference{}
		} else {
			c.Output.Emoji = config.BoolPreference{Value: emoji, Set: true}
		}
	}
	return nil
}

func agentDomainServerURL(domain, port string) string {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return ""
	}
	if strings.Contains(domain, "://") {
		return domain
	}
	protocol := "https"
	if port == "80" {
		protocol = "http"
	}
	if port != "" {
		domain = net.JoinHostPort(strings.Trim(domain, "[]"), port)
	}
	return protocol + "://" + domain
}

func parseInterval(value string) (time.Duration, error) {
	if duration, err := time.ParseDuration(value); err == nil {
		if duration <= 0 {
			return 0, errors.New("expected a positive duration or number of seconds")
		}
		return duration, nil
	}
	seconds, err := strconv.Atoi(value)
	if err != nil || seconds <= 0 {
		return 0, errors.New("expected a positive duration or number of seconds")
	}
	return time.Duration(seconds) * time.Second, nil
}

func saveAgentConfig(configPath string, cfg AgentConfig) error {
	cfg.Auth.TokenFile = ""
	content, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("encode agent config: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		return fmt.Errorf("create agent config directory: %w", err)
	}
	return writePrivate(configPath, content)
}

func readAgentTokenLine(input io.Reader) (string, error) {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 256), 4097)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			if errors.Is(err, bufio.ErrTooLong) {
				return "", outputcli.NewExitCodeError(77, errors.New("token input is too long"))
			}
			return "", outputcli.NewExitCodeError(74, fmt.Errorf("read token input: %w", err))
		}
		return "", outputcli.NewExitCodeError(77, errors.New("token input is empty"))
	}
	token := strings.TrimSpace(scanner.Text())
	if token == "" {
		return "", outputcli.NewExitCodeError(77, errors.New("token input is empty"))
	}
	if len(token) > 4096 {
		return "", outputcli.NewExitCodeError(77, errors.New("token input is too long"))
	}
	return token, nil
}

func readPrivateAgentConfig(path string) ([]byte, error) {
	entryInfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !entryInfo.Mode().IsRegular() || entryInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("agent config %s must be a regular file", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(entryInfo, info) {
		return nil, fmt.Errorf("agent config %s changed while it was being opened", path)
	}
	if err := verifyPrivateAgentTokenFile(path, file, info); err != nil {
		return nil, fmt.Errorf("agent config must be private: %w", err)
	}
	content, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if err != nil {
		return nil, err
	}
	if len(content) > 1<<20 {
		return nil, errors.New("agent config exceeds the 1 MiB limit")
	}
	return content, nil
}

func readPrivateAgentToken(path string) (string, error) {
	entryInfo, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !entryInfo.Mode().IsRegular() || entryInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("token file %s must be a regular file", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(entryInfo, info) {
		return "", fmt.Errorf("token file %s changed while it was being opened", path)
	}
	if err := verifyPrivateAgentTokenFile(path, file, info); err != nil {
		return "", err
	}
	return readAgentTokenLine(file)
}

func writePrivate(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".agent-*.tmp")
	if err != nil {
		return err
	}
	name := file.Name()
	defer func() { _ = os.Remove(name) }()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := securePrivateAgentFile(name, file); err != nil {
		return fmt.Errorf("secure agent file: %w", err)
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
