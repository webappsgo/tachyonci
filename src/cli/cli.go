package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/mode"
)

// Description is the one-line summary shown in --help.
const Description = "CI/CD application server"

// Config holds every value the server binary accepts on the command line.
type Config struct {
	Mode           string
	ConfigDir      string
	DataDir        string
	CacheDir       string
	LogDir         string
	BackupDir      string
	PIDFile        string
	Address        string
	Port           int
	BaseURL        string
	Daemon         bool
	Debug          bool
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

// BinaryName returns the name the binary was invoked as, so renamed binaries
// display their actual name in help, version, and error output.
func BinaryName() string {
	return filepath.Base(os.Args[0])
}

// Parse parses command line arguments using the stdlib flag package.
func Parse(version string) (*Config, error) {
	return ParseArgs(os.Args[1:], version)
}

// ParseArgs parses the provided command-line arguments using the stdlib flag package.
func ParseArgs(args []string, version string) (*Config, error) {
	parsed, err := config.ParseArgs(args, version)
	if err != nil {
		return nil, err
	}
	return FromCommandLine(parsed), nil
}

// FromCommandLine adapts config.Load's parsed arguments for CLI operations.
func FromCommandLine(parsed *config.CommandLine) *Config {
	if parsed == nil {
		return nil
	}
	return &Config{
		Mode: parsed.Mode, ConfigDir: parsed.ConfigDir, DataDir: parsed.DataDir, CacheDir: parsed.CacheDir,
		LogDir: parsed.LogDir, BackupDir: parsed.BackupDir, PIDFile: parsed.PIDFile, Address: parsed.Address,
		Port: parsed.Port, BaseURL: parsed.BaseURL, Daemon: parsed.Daemon, Debug: parsed.Debug,
		Color: parsed.Color, ColorSet: parsed.ColorSet, Lang: parsed.Lang, ShowHelp: parsed.ShowHelp, ShowVersion: parsed.ShowVersion,
		ShowStatus: parsed.ShowStatus, Service: parsed.Service, Maintenance: parsed.Maintenance,
		MaintenanceArg: parsed.MaintenanceArg, Update: parsed.Update, UpdateBranch: parsed.UpdateBranch,
		Shell: parsed.Shell, ShellArg: parsed.ShellArg,
	}
}

// validate protects callers that construct CLI configurations directly.
func (c *Config) validate() error {
	if c.Mode != "" {
		canonical := mode.NormalizeAppMode(c.Mode)
		if canonical == "" {
			return fmt.Errorf("invalid --mode %q: expected production, development, or debug", c.Mode)
		}
		c.Mode = canonical
	}
	c.Color = config.NormalizeColorOrDefault("--color", c.Color)
	if c.Port != 0 && (c.Port < 1 || c.Port > 65535) {
		return fmt.Errorf("invalid --port %d: expected 1-65535", c.Port)
	}
	if c.BaseURL != "" && !strings.HasPrefix(c.BaseURL, "/") {
		return fmt.Errorf("invalid --baseurl %q: must start with /", c.BaseURL)
	}
	return nil
}

func commandHelp(args []string, commands ...string) string {
	for index := 0; index+1 < len(args); index++ {
		if args[index+1] != "--help" && args[index+1] != "-h" && args[index+1] != "help" {
			continue
		}
		for _, command := range commands {
			if args[index] == "--"+command {
				return command
			}
		}
	}
	return ""
}

// ShowHelp displays the full flag reference for the server binary.
func ShowHelp(version string) {
	name := BinaryName()

	fmt.Printf("%s %s - %s\n\n", name, version, Description)
	fmt.Printf("Usage:\n  %s [flags]\n\n", name)
	fmt.Print(`Information:
-h, --help                             - Show help
-v, --version                          - Show version
--status                               - Show server status and health

Shell Integration:
--shell completions [SHELL]            - Print shell completions
--shell init [SHELL]                   - Print shell init command
--shell help                           - Show shell help

Server Configuration:
--mode {production|development|debug}  - Application mode (default: production)
--config DIR                           - Config directory
--data DIR                             - Data directory
--cache DIR                            - Cache directory
--log DIR                              - Log directory
--backup DIR                           - Backup directory
--pid FILE                             - PID file path
--address ADDR                         - Listen address (default: 0.0.0.0)
--port PORT                            - Listen port (default: random 64xxx, 80 in container)
--baseurl PATH                         - URL path prefix (default: /)
--daemon                               - Run as daemon (detach from terminal)
--debug                                - Enable debug mode
--color {auto|on|off}                  - Color output (default: auto; accepts truthy/falsey values)
--lang CODE                            - Language for output (default: auto)

Service Management:
--service CMD                          - Service management (run --service help for details)
--maintenance CMD                      - Maintenance operations (run --maintenance help for details)
--update [CMD]                         - Check/perform updates (run --update help for details)

`)
	fmt.Printf("Run '%s <command> help' for detailed help on any command.\n", name)
	fmt.Println("Exit codes: 0 success, 1 general error, 2 usage, 65 invalid data, 66 not found, 69 unavailable, 74 I/O error, 75 temporary failure, 77 authentication or permission, 78 configuration.")
}

// ShowVersion displays the build metadata embedded at link time.
func ShowVersion(version, buildDate, commit string) {
	fmt.Printf("%s %s (%s)\nBuilt: %s\nGo: %s\nOS/Arch: %s/%s\n",
		BinaryName(), version, commit, buildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

// ShouldRunServer reports whether the parsed flags ask for the HTTP server
// rather than a one-shot informational or management command.
func (c *Config) ShouldRunServer() bool {
	return !c.ShowHelp &&
		!c.ShowVersion &&
		!c.ShowStatus &&
		c.Shell == "" &&
		c.Service == "" &&
		c.Maintenance == "" &&
		c.Update == ""
}

// ApplyEnvironment exports directory overrides so the config package resolves
// the same paths the user asked for on the command line.
func (c *Config) ApplyEnvironment() error {
	overrides := map[string]string{
		"CONFIG_DIR": c.ConfigDir,
		"DATA_DIR":   c.DataDir,
		"CACHE_DIR":  c.CacheDir,
		"LOG_DIR":    c.LogDir,
		"BACKUP_DIR": c.BackupDir,
		"PID_FILE":   c.PIDFile,
		"MODE":       c.Mode,
		"LISTEN":     c.Address,
	}

	if c.Port != 0 {
		overrides["PORT"] = fmt.Sprintf("%d", c.Port)
	}

	for key, val := range overrides {
		if val == "" {
			continue
		}
		if err := os.Setenv(key, val); err != nil {
			return fmt.Errorf("failed to set %s: %w", key, err)
		}
	}
	if c.Debug {
		if err := os.Setenv("DEBUG", "true"); err != nil {
			return fmt.Errorf("failed to set DEBUG: %w", err)
		}
	}

	return nil
}
