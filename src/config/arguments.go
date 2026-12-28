package config

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

// CommandLine contains the process arguments that affect runtime setup.
type CommandLine struct {
	Mode           string
	ConfigDir      string
	DataDir        string
	CacheDir       string
	LogDir         string
	BackupDir      string
	PIDFile        string
	Address        string
	Port           int
	HTTPSPort      int
	PortValue      string
	PortSet        bool
	BaseURL        string
	BaseURLSet     bool
	Daemon         bool
	Debug          bool
	DebugSet       bool
	I2P            *bool
	Color          string
	ColorSet       bool
	Lang           string
	ShowHelp       bool
	ShowVersion    bool
	ShowStatus     bool
	Service        string
	Maintenance    string
	MaintenanceArg string
	Update         string
	UpdateBranch   string
	Shell          string
	ShellArg       string
}

// ArgumentError marks invalid process arguments for the shared usage exit code.
type ArgumentError struct {
	Err error
}

func (e ArgumentError) Error() string { return e.Err.Error() }

func (e ArgumentError) Unwrap() error { return e.Err }

// IsArgumentError reports whether parsing rejected a command-line argument.
func IsArgumentError(err error) bool {
	var argumentError ArgumentError
	return errors.As(err, &argumentError)
}

// ParseArgs parses process arguments before configuration files are loaded.
func ParseArgs(args []string, version string) (*CommandLine, error) {
	cfg := &CommandLine{}
	args = normalizeServiceArgs(args)
	if command := commandHelp(args, "shell", "service", "maintenance", "update"); command != "" {
		switch command {
		case "shell":
			cfg.Shell = "help"
		case "service":
			cfg.Service = "help"
		case "maintenance":
			cfg.Maintenance = "help"
		case "update":
			cfg.Update = "help"
		}
		return cfg, nil
	}
	fs := flag.NewFlagSet(filepath.Base(os.Args[0]), flag.ContinueOnError)
	fs.BoolVar(&cfg.ShowHelp, "help", false, "Show help")
	fs.BoolVar(&cfg.ShowHelp, "h", false, "Show help")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "Show version")
	fs.BoolVar(&cfg.ShowVersion, "v", false, "Show version")
	fs.BoolVar(&cfg.ShowStatus, "status", false, "Show server status and health")
	fs.StringVar(&cfg.Mode, "mode", "", "Application mode (production|development|debug)")
	fs.StringVar(&cfg.ConfigDir, "config", "", "Config directory")
	fs.StringVar(&cfg.DataDir, "data", "", "Data directory")
	fs.StringVar(&cfg.CacheDir, "cache", "", "Cache directory")
	fs.StringVar(&cfg.LogDir, "log", "", "Log directory")
	fs.StringVar(&cfg.BackupDir, "backup", "", "Backup directory")
	fs.StringVar(&cfg.PIDFile, "pid", "", "PID file path")
	fs.StringVar(&cfg.Address, "address", "", "Listen address")
	fs.StringVar(&cfg.PortValue, "port", "", "Listen port (PORT or HTTP,HTTPS)")
	fs.StringVar(&cfg.BaseURL, "baseurl", "", "URL path prefix")
	fs.BoolVar(&cfg.Daemon, "daemon", false, "Run as daemon")
	fs.BoolVar(&cfg.Debug, "debug", false, "Enable debug mode")
	fs.Var(optionalBoolFlag{target: &cfg.I2P}, "i2p", "Enable or disable the I2P eepsite")
	fs.StringVar(&cfg.Color, "color", "auto", "Color output: auto, on, off (any truthy/falsey value)")
	fs.StringVar(&cfg.Lang, "lang", "", "Language for output")
	fs.StringVar(&cfg.Service, "service", "", "Service management command")
	fs.StringVar(&cfg.Maintenance, "maintenance", "", "Maintenance operation")
	fs.StringVar(&cfg.Update, "update", "", "Check or perform updates")
	fs.StringVar(&cfg.Shell, "shell", "", "Shell integration")
	fs.Usage = func() { _, _ = fmt.Fprintf(fs.Output(), "%s %s\n", filepath.Base(os.Args[0]), version) }
	if err := fs.Parse(args); err != nil {
		return nil, ArgumentError{Err: err}
	}
	fs.Visit(func(argument *flag.Flag) {
		switch argument.Name {
		case "color":
			cfg.ColorSet = true
		case "baseurl":
			cfg.BaseURLSet = true
		case "port":
			cfg.PortSet = true
		case "debug":
			cfg.DebugSet = true
		}
	})
	if cfg.PortSet {
		ports, err := parsePortSetting(cfg.PortValue)
		if err != nil {
			return nil, ArgumentError{Err: fmt.Errorf("invalid --port: %w", err)}
		}
		cfg.Port, cfg.HTTPSPort = ports.HTTP, ports.HTTPS
	}
	if cfg.Service != "" {
		cfg.Service = normalizeServiceCommand(cfg.Service)
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case "dev", "devel", "development":
		cfg.Mode = "development"
	case "prod", "production":
		cfg.Mode = "production"
	case "debug":
		cfg.Mode = "debug"
	}
	if fs.NArg() > 0 {
		arg := fs.Arg(0)
		switch {
		case cfg.Shell != "":
			cfg.ShellArg = arg
		case cfg.Update == "branch":
			cfg.UpdateBranch = arg
		case cfg.Maintenance != "":
			cfg.MaintenanceArg = arg
		case cfg.Service != "" && cfg.Service != "help":
			return nil, ArgumentError{Err: fmt.Errorf("unexpected service argument %q", arg)}
		}
	}
	if err := cfg.validate(); err != nil {
		return nil, ArgumentError{Err: err}
	}
	return cfg, nil
}

type optionalBoolFlag struct {
	target **bool
}

func (f optionalBoolFlag) String() string {
	if f.target == nil || *f.target == nil {
		return ""
	}
	return fmt.Sprint(**f.target)
}

func (f optionalBoolFlag) Set(value string) error {
	parsed, err := ParseBool(value, true)
	if err != nil {
		return err
	}
	*f.target = &parsed
	return nil
}

func (optionalBoolFlag) IsBoolFlag() bool { return true }

func (c *CommandLine) validate() error {
	if c.Mode != "" {
		switch strings.ToLower(strings.TrimSpace(c.Mode)) {
		case "dev", "devel", "development", "prod", "production", "debug":
		default:
			return fmt.Errorf("invalid --mode %q: expected production, development, or debug", c.Mode)
		}
	}
	c.Color = NormalizeColorOrDefault("--color", c.Color)
	if c.Port != 0 && (c.Port < 1 || c.Port > 65535) {
		return fmt.Errorf("invalid --port %d: expected 1-65535", c.Port)
	}
	if c.BaseURLSet || c.BaseURL != "" {
		baseURL, err := SafeBaseURL(c.BaseURL)
		if err != nil {
			return fmt.Errorf("invalid --baseurl %q: %w", c.BaseURL, err)
		}
		c.BaseURL = baseURL
	}
	for _, path := range []*string{&c.ConfigDir, &c.DataDir, &c.CacheDir, &c.LogDir, &c.BackupDir} {
		if *path == "" {
			continue
		}
		safe, err := SafeDirPath(*path)
		if err != nil {
			return fmt.Errorf("invalid directory override: %w", err)
		}
		*path = safe
	}
	return nil
}

// SafeDirPath validates a filesystem directory override without changing its
// absolute or relative meaning.
func SafeDirPath(input string) (string, error) {
	if input == "" {
		return "", fmt.Errorf("empty path")
	}
	for _, character := range input {
		if unicode.IsControl(character) {
			return "", fmt.Errorf("path contains a control character")
		}
	}
	for _, segment := range strings.Split(filepath.ToSlash(input), "/") {
		if segment == ".." {
			return "", fmt.Errorf("path traversal is not allowed")
		}
	}
	return filepath.Clean(input), nil
}

// ApplyEnvironment exports command-line path and listener overrides.
func (c *CommandLine) ApplyEnvironment() error {
	for _, key := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "DATABASE_DIR"} {
		value := os.Getenv(key)
		if value == "" {
			continue
		}
		safe, err := SafeDirPath(value)
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARN: invalid %s; using platform default\n", key)
			if err := os.Unsetenv(key); err != nil {
				return fmt.Errorf("failed to clear invalid %s: %w", key, err)
			}
			continue
		}
		if err := os.Setenv(key, safe); err != nil {
			return fmt.Errorf("failed to normalize %s: %w", key, err)
		}
	}
	values := map[string]string{
		"CONFIG_DIR": c.ConfigDir, "DATA_DIR": c.DataDir, "CACHE_DIR": c.CacheDir,
		"LOG_DIR": c.LogDir, "BACKUP_DIR": c.BackupDir, "PID_FILE": c.PIDFile,
		"MODE": c.Mode, "LISTEN": c.Address,
	}
	if c.PortSet {
		values["PORT"] = c.PortValue
	}
	for key, value := range values {
		if value == "" {
			continue
		}
		if err := os.Setenv(key, value); err != nil {
			return fmt.Errorf("failed to set %s: %w", key, err)
		}
	}
	if c.DebugSet {
		if err := os.Setenv("DEBUG", strconv.FormatBool(c.Debug)); err != nil {
			return fmt.Errorf("failed to set DEBUG: %w", err)
		}
	}
	if c.I2P != nil {
		if err := os.Setenv("I2P_ENABLED", fmt.Sprint(*c.I2P)); err != nil {
			return fmt.Errorf("failed to set I2P_ENABLED: %w", err)
		}
	}
	return nil
}

func normalizeServiceArgs(args []string) []string {
	result := append([]string(nil), args...)
	for index := 0; index+1 < len(result); index++ {
		if result[index] != "--service" || !strings.HasPrefix(result[index+1], "--") {
			continue
		}
		switch strings.TrimLeft(strings.ToLower(result[index+1]), "-") {
		case "install", "uninstall", "disable", "help":
			result[index] = "--service=" + strings.TrimLeft(result[index+1], "-")
			result = append(result[:index+1], result[index+2:]...)
		}
	}
	return result
}

func commandHelp(args []string, commands ...string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i+1] != "--help" && args[i+1] != "-h" && args[i+1] != "help" {
			continue
		}
		for _, command := range commands {
			if args[i] == "--"+command {
				return command
			}
		}
	}
	return ""
}

func normalizeServiceCommand(value string) string {
	normalized := strings.TrimLeft(strings.ToLower(strings.TrimSpace(value)), "-")
	switch normalized {
	case "install", "uninstall", "disable", "help":
		return normalized
	default:
		return value
	}
}
