package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	outputcli "github.com/webappsgo/tachyonci/src/cli"
	commonbanner "github.com/webappsgo/tachyonci/src/common/banner"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	appmode "github.com/webappsgo/tachyonci/src/mode"
	"github.com/webappsgo/tachyonci/src/paths"
)

var (
	projectName  = "tachyonci"
	Version      = "devel"
	CommitID     = "N/A"
	BuildDate    = "N/A"
	BuildEpoch   = "0"
	OfficialSite = ""
)

func init() {
	BuildDate = agentBuildDate(BuildEpoch)
}

func agentBuildDate(epoch string) string {
	seconds, err := strconv.ParseInt(epoch, 10, 64)
	if err != nil || seconds <= 0 {
		return "N/A"
	}
	return time.Unix(seconds, 0).UTC().Format(time.RFC3339)
}

func main() {
	cleanupOldBinary()
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", filepath.Base(os.Args[0]), err)
		if hint := outputcli.UsageHint(filepath.Base(os.Args[0]), err); hint != "" {
			fmt.Fprintln(os.Stderr, hint)
		}
		os.Exit(agentExitCode(err))
	}
}

func agentExitCode(err error) int {
	var restart restartRequired
	if errors.As(err, &restart) {
		return 75
	}
	var apiError *APIError
	if errors.As(err, &apiError) {
		if apiError.Code == "VALIDATION_FAILED" || apiError.Code == "BAD_REQUEST" {
			return 65
		}
		switch apiError.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return 77
		case http.StatusNotFound:
			return 66
		case http.StatusTooManyRequests:
			return 75
		case http.StatusServiceUnavailable:
			return 69
		}
	}
	return outputcli.ExitCode(err)
}

func run(args []string) error {
	config.SetBuildInfo(Version, CommitID, BuildEpoch)
	args = normalizeAgentArgs(args)
	flags := flag.NewFlagSet("tachyonci-agent", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	configDir := flags.String("config", "", "configuration directory")
	dataDir := flags.String("data", "", "data directory")
	logDir := flags.String("log", "", "log directory")
	server := flags.String("server", "", "server URL")
	tokenFile := flags.String("token-file", "", "authentication token file (- reads one line from standard input)")
	mode := flags.String("mode", "", "application mode")
	lang := flags.String("lang", "", "output language")
	debug := flags.Bool("debug", false, "enable debug logging")
	statusFlag := flags.Bool("status", false, "show agent health")
	shell := flags.String("shell", "", "shell operation (completions or init)")
	color := flags.String("color", "auto", "color output: auto, on, off (any truthy/falsey value)")
	update := flags.String("update", "", "check or install an update")
	service := flags.String("service", "", "service operation")
	showVersion := flags.Bool("version", false, "show version")
	flags.BoolVar(showVersion, "v", false, "show version")
	help := flags.Bool("help", false, "show help")
	flags.BoolVar(help, "h", false, "show help")
	if err := flags.Parse(args); err != nil {
		return outputcli.NewUsageError(err)
	}
	colorSpecified := false
	flags.Visit(func(value *flag.Flag) {
		if value.Name == "color" {
			colorSpecified = true
		}
	})
	if *help {
		showAgentHelp()
		return nil
	}
	if *showVersion {
		fmt.Printf("%s %s (%s)\nBuilt: %s\n", filepath.Base(os.Args[0]), Version, CommitID, BuildDate)
		return nil
	}
	*color = config.NormalizeColorOrDefault("--color", *color)
	if *configDir != "" {
		_ = os.Setenv("CONFIG_DIR", *configDir)
	}
	if *dataDir != "" {
		_ = os.Setenv("DATA_DIR", *dataDir)
	}
	if *logDir != "" {
		_ = os.Setenv("LOG_DIR", *logDir)
	}
	if err := paths.MigrateLegacyInternalName(args...); err != nil {
		return fmt.Errorf("migrate legacy application paths: %w", err)
	}
	if *shell != "" {
		if flags.NArg() == 0 {
			shellName := detectShell()
			if shellName == "" {
				return outputcli.NewUsageError(errors.New("could not detect shell; provide a shell name"))
			}
			return printShell(*shell, shellName)
		}
		return printShell(*shell, flags.Arg(0))
	}
	if *service != "" {
		return serviceAction(*service)
	}
	if *statusFlag {
		cfg, _, configErr := loadAgentConfig(ConfigOverrides{
			ConfigDir: *configDir, OutputColor: *color, OutputColorSet: colorSpecified,
		})
		if configErr == nil {
			outputcli.SetOutputPreferences(string(cfg.Output.Color), cfg.Output.Emoji.Pointer())
		}
		return checkStatus(*dataDir)
	}
	if *update != "" && *update != "check" && *update != "yes" {
		return outputcli.NewUsageError(errors.New("--update must be check or yes"))
	}
	cmd := "run"
	if flags.NArg() > 0 {
		cmd = flags.Arg(0)
	}
	if cmd != "run" && cmd != "status" && cmd != "test" && cmd != "register" {
		return outputcli.NewUsageError(fmt.Errorf("unknown command %q", cmd))
	}
	if flags.NArg() > 1 {
		return outputcli.NewUsageError(fmt.Errorf("command %q does not accept additional arguments", cmd))
	}
	if *statusFlag {
		cmd = "status"
	}
	if cmd == "status" {
		cfg, _, configErr := loadAgentConfig(ConfigOverrides{
			ConfigDir: *configDir, OutputColor: *color, OutputColorSet: colorSpecified,
		})
		if configErr == nil {
			outputcli.SetOutputPreferences(string(cfg.Output.Color), cfg.Output.Emoji.Pointer())
		}
		return showStatus(*dataDir)
	}
	if *debug && *mode == "" {
		*mode = "debug"
	}
	cfg, configPath, err := loadAgentConfig(ConfigOverrides{
		ConfigDir: *configDir, DataDir: *dataDir, LogDir: *logDir,
		Server: *server, TokenFile: *tokenFile, Mode: *mode, Language: *lang,
		Debug: *debug, DebugSet: *debug, OutputColor: *color, OutputColorSet: colorSpecified,
	})
	if err != nil {
		return outputcli.NewExitCodeError(78, err)
	}
	if cfg.Mode == "" {
		cfg.Mode = "production"
	}
	appmode.SetAppMode(cfg.Mode)
	if cfg.Mode != "debug" {
		appmode.SetDebugEnabled(cfg.Debug)
	}
	outputcli.SetOutputPreferences(string(cfg.Output.Color), cfg.Output.Emoji.Pointer())
	if cfg.Auth.Token == "" {
		return outputcli.NewExitCodeError(78, errors.New("agent token is required; set auth.token or use --token-file"))
	}
	if err := configureAgentLog(cfg.Logging, *logDir); err != nil {
		return fmt.Errorf("configure agent log: %w", err)
	}
	defer closeAgentLog()
	if cmd == "test" || cmd == "register" {
		agent, err := newAgent(cfg, configPath, *dataDir)
		if err != nil {
			return err
		}
		if err := agent.run(context.Background(), true); err != nil {
			return err
		}
		fmt.Printf("Connected and registered with %s\n", agent.state.Server)
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	agent, err := newAgent(cfg, configPath, *dataDir)
	if err != nil {
		return err
	}
	if *update != "" {
		return agent.runUpdateCommand(ctx, *update)
	}
	if cmd == "run" {
		printAgentStartupBanner(agent)
	}
	if cmd == "run" && *server != "" && cfg.Auth.Token != "" && agentIsElevated() {
		if err := agent.run(ctx, true); err != nil {
			return err
		}
		if err := serviceAction("install"); err != nil {
			return fmt.Errorf("agent registered, but automatic service installation failed: %w", err)
		}
		fmt.Println("Agent registered, configuration saved, and service installed and started")
		return nil
	}
	serviceRunning, err := runAsService(func(serviceCtx context.Context) error { return agent.run(serviceCtx, false) })
	if err != nil {
		slog.Error("agent service ended", "error", err)
		return err
	}
	if serviceRunning {
		return nil
	}
	return agent.run(ctx, false)
}

func printAgentStartupBanner(agent *Agent) {
	if agent == nil {
		return
	}
	hostname := strings.TrimSpace(agent.config.Identity.Hostname)
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	serverURL := agent.state.Server
	if serverURL == "" {
		serverURL = agent.config.Server.Primary
	}
	lang := agent.config.Language
	t := func(key string) string { return i18n.T(lang, key) }
	name := filepath.Base(os.Args[0])
	modeName := appmode.GetAppModeString()
	modeIcon := "🔒"
	if strings.HasPrefix(modeName, "development") || strings.HasPrefix(modeName, "debug") {
		modeIcon = "🔧"
	}
	connection := t("cli.banner_waiting_label")
	connectionIcon := "⏳"
	if agent.state.Status == "connected" {
		connection, connectionIcon = t("cli.banner_connected_label"), "✅"
	}
	groups := [][]commonbanner.Line{
		{{Plain: name + " · " + config.Version(), Fancy: "🚀 " + name + " · 📦 " + config.Version()}},
		{{Icon: modeIcon, Plain: t("cli.running_in_mode_label") + ": " + modeName}},
		{{Icon: "📡", Plain: t("cli.banner_server_label") + ": " + serverURL}, {Icon: "🏷️", Plain: t("cli.banner_hostname_label") + ": " + hostname}},
	}
	if len(agent.config.Identity.Tags) > 0 {
		groups[2] = append(groups[2], commonbanner.Line{Icon: "🏷️", Plain: t("cli.banner_tags_label") + ": " + strings.Join(agent.config.Identity.Tags, ", ")})
	}
	groups = append(groups, []commonbanner.Line{
		{Icon: connectionIcon, Plain: connection},
		{Icon: "✅", Plain: t("cli.banner_agent_started_label") + " " + agent.state.StartedAt.Local().Format("January 02, 2006 at 15:04:05 MST")},
	})
	micro := name + " " + hostname
	if serverURL != "" {
		micro += " → " + serverURL
	}
	commonbanner.Print(commonbanner.Banner{Groups: groups, Micro: micro, Color: outputcli.ColorEnabled(string(agent.config.Output.Color))})
}

func normalizeAgentArgs(args []string) []string {
	var output []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--service" {
			if i+1 < len(args) {
				operation := strings.TrimPrefix(args[i+1], "--")
				if operation == "install" || operation == "uninstall" || operation == "start" || operation == "stop" || operation == "restart" || operation == "status" || !strings.HasPrefix(args[i+1], "-") {
					output = append(output, "--service", operation)
					i++
					continue
				}
			}
			output = append(output, "--service", "status")
			continue
		}
		if args[i] == "--update" {
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				output = append(output, args[i], args[i+1])
				i++
				continue
			}
			output = append(output, args[i], "check")
			continue
		}
		output = append(output, args[i])
	}
	return output
}

func detectShell() string {
	value := os.Getenv("SHELL")
	if value == "" {
		value = os.Getenv("COMSPEC")
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(value, `\`, "/")))
	if base == "powershell.exe" {
		return "powershell"
	}
	if base == "pwsh.exe" {
		return "pwsh"
	}
	return strings.TrimSuffix(base, ".exe")
}

func showStatus(dataDir string) error {
	return renderAgentStatus(dataDir, false)
}

func checkStatus(dataDir string) error {
	if err := renderAgentStatus(dataDir, true); err != nil {
		return outputcli.NewExitCodeError(1, err)
	}
	return nil
}

func renderAgentStatus(dataDir string, healthCheck bool) error {
	if dataDir == "" {
		dataDir = paths.DataDir()
	}
	content, err := os.ReadFile(filepath.Join(dataDir, "agent", "status.json"))
	if err != nil {
		return fmt.Errorf("agent status is unavailable: %w", err)
	}
	var state runtimeState
	if err := json.Unmarshal(content, &state); err != nil {
		return fmt.Errorf("decode agent status: %w", err)
	}
	status := state.Status
	marker := "[OK]"
	if state.Status != "connected" {
		marker = "[WARN]"
	}
	if outputcli.EmojiEnabled() {
		marker = "✅"
		if state.Status != "connected" {
			marker = "⚠️"
		}
	}
	if outputcli.ColorEnabled("auto") {
		color := "\033[32m"
		if state.Status != "connected" {
			color = "\033[33m"
		}
		status = color + status + "\033[0m"
	}
	lastActivity := state.LastHeartbeat
	if lastActivity.IsZero() {
		lastActivity = state.LastReport
	}
	healthy := state.Status == "connected" && !lastActivity.IsZero() && time.Since(lastActivity) <= 3*time.Minute
	if healthCheck && !healthy {
		return fmt.Errorf("agent is unhealthy or disconnected (state: %s)", state.Status)
	}
	fmt.Printf("Agent: tachyonci-agent %s\nHostname: %s\nServer: %s\nStatus: %s %s\n", config.Version(), state.Name, state.Server, marker, status)
	if !state.LastReport.IsZero() {
		fmt.Printf("Last Report: %s\n", state.LastReport.Local().Format("2006-01-02 15:04:05"))
	}
	if !healthy {
		return fmt.Errorf("agent is unhealthy or disconnected (state: %s)", state.Status)
	}
	return nil
}

func showAgentHelp() {
	name := filepath.Base(os.Args[0])
	fmt.Printf("%s %s - Agent for TachyonCI\n\nUsage: %s [flags] [run|status|test|register]\n\n", name, config.Version(), name)
	fmt.Println("Flags: --config DIR --data DIR --log DIR --server URL --token-file PATH --mode MODE --debug --color auto|on|off --lang CODE --status --service CMD --update [check|yes] --shell completions|init [SHELL] --version --help")
	fmt.Println("Exit codes: 0 success, 1 general error, 2 usage, 65 invalid data, 66 not found, 69 unavailable, 74 I/O error, 75 temporary failure, 77 authentication or permission, 78 configuration.")
}

func printShell(operation, shell string) error {
	if operation != "completions" && operation != "init" {
		return outputcli.NewUsageError(errors.New("--shell operation must be completions or init"))
	}
	shell = strings.ToLower(shell)
	switch shell {
	case "bash", "zsh", "fish", "sh", "dash", "ksh", "powershell", "pwsh":
	case "":
		return outputcli.NewUsageError(errors.New("shell name is required"))
	default:
		return outputcli.NewUsageError(fmt.Errorf("unsupported shell %q", shell))
	}
	if operation == "init" {
		switch shell {
		case "bash":
			fmt.Println("source <(tachyonci-agent --shell completions bash)")
		case "zsh":
			fmt.Println("source <(tachyonci-agent --shell completions zsh)")
		case "fish":
			fmt.Println("tachyonci-agent --shell completions fish | source")
		case "powershell", "pwsh":
			fmt.Println("tachyonci-agent --shell completions powershell | Out-String | Invoke-Expression")
		default:
			fmt.Printf("# Run `tachyonci-agent --help` for command usage (%s has no native completion hook).\n", shell)
		}
		return nil
	}
	commands := "status test register run"
	flagsText := "--help --version --status --config --data --log --server --token-file --mode --debug --color --lang --service --update --shell"
	switch shell {
	case "bash":
		fmt.Printf("_tachyonci_agent_complete() { COMPREPLY=( $(compgen -W '%s %s' -- \"${COMP_WORDS[COMP_CWORD]}\") ); }\ncomplete -F _tachyonci_agent_complete tachyonci-agent\n", commands, flagsText)
	case "zsh":
		fmt.Printf("#compdef tachyonci-agent\n_arguments '*:command:((%s %s))'\n", commands, flagsText)
	case "fish":
		for _, item := range strings.Fields(commands) {
			fmt.Printf("complete -c tachyonci-agent -f -a '%s'\n", item)
		}
		for _, item := range strings.Fields(flagsText) {
			fmt.Printf("complete -c tachyonci-agent -f -l '%s'\n", strings.TrimPrefix(item, "--"))
		}
	case "powershell", "pwsh":
		fmt.Printf("Register-ArgumentCompleter -CommandName tachyonci-agent -ScriptBlock { param($wordToComplete) '%s %s'.Split(' ') | Where-Object { $_ -like \"$wordToComplete*\" } }\n", commands, flagsText)
	default:
		fmt.Printf("# tachyonci-agent commands: %s\n# flags: %s\n", commands, flagsText)
	}
	return nil
}
