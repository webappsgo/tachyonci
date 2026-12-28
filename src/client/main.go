package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	servercli "github.com/webappsgo/tachyonci/src/cli"
	"github.com/webappsgo/tachyonci/src/client/tui"
	"github.com/webappsgo/tachyonci/src/common/display"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/common/terminal"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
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
	BuildDate = clientBuildDateFromEpoch(BuildEpoch)
}

func clientBuildDate() string { return BuildDate }

func clientBuildDateFromEpoch(epoch string) string {
	seconds, err := strconv.ParseInt(epoch, 10, 64)
	if err != nil || seconds <= 0 {
		return "N/A"
	}
	return time.Unix(seconds, 0).UTC().Format(time.RFC3339)
}

type cliConfig struct {
	Server struct {
		Primary string
		Cluster []string
	}
	Output struct {
		Format string
		Color  config.ColorPreference
		Emoji  config.BoolPreference
	}
	TUI struct {
		Theme string `yaml:"theme"`
	} `yaml:"tui"`
	Display struct {
		Mode string `yaml:"mode"`
	} `yaml:"display"`
	Defaults struct {
		Lang string
	}
	Debug bool
	Auth  struct {
		Token     string `yaml:"token"`
		TokenFile string `yaml:"token_file"`
	} `yaml:"auth"`
}

type client struct {
	baseURL string
	api     string
	token   string
	http    *http.Client
	lang    string
	debug   bool
	color   string
	theme   string
	format  string
}

type clientBoolFlag bool

func (value *clientBoolFlag) String() string {
	return strconv.FormatBool(bool(*value))
}

func (value *clientBoolFlag) Set(input string) error {
	parsed, err := config.ParseBool(input, false)
	if err != nil {
		return err
	}
	*value = clientBoolFlag(parsed)
	return nil
}

func (value *clientBoolFlag) IsBoolFlag() bool { return true }

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		if hint := servercli.UsageHint(filepath.Base(os.Args[0]), err); hint != "" {
			fmt.Fprintln(os.Stderr, hint)
		}
		os.Exit(servercli.ExitCode(err))
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet(filepath.Base(os.Args[0]), flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	serverURL := fs.String("server", OfficialSite, "TachyonCI server URL")
	configFile := fs.String("config", "", "Load a CLI profile or config file")
	apiVersion := fs.String("api-version", "v1", "API version")
	formatFlag := fs.String("format", "", "Output format: table, json, or plain")
	tokenFlag := fs.String("token", "", "API token")
	tokenFile := fs.String("token-file", "", "Read API token from a private file")
	userFlag := fs.String("user", "", "Target user for a user-scoped API route")
	colorFlag := fs.String("color", "auto", "Color output: auto, on, off (any truthy/falsey value)")
	langFlag := fs.String("lang", "", "Language for output")
	shellCommand := fs.String("shell", "", "Shell integration: completions, init, or help")
	var debugFlag clientBoolFlag
	fs.Var(&debugFlag, "debug", "Enable debug output")
	showVersion := fs.Bool("version", false, "Show version")
	showHelp := fs.Bool("help", false, "Show help")
	fs.BoolVar(showHelp, "h", false, "Show help")
	fs.BoolVar(showVersion, "v", false, "Show version")
	if clientShellHelpRequested(args) {
		return servercli.HandleShellForBinary(filepath.Base(os.Args[0]), "help", "", clientCompletionCommands)
	}
	if err := fs.Parse(args); err != nil {
		return servercli.NewUsageError(err)
	}
	if *shellCommand != "" {
		shell := ""
		if len(fs.Args()) > 1 {
			return servercli.NewUsageError(errors.New("usage: --shell [completions|init] [SHELL]"))
		}
		if len(fs.Args()) == 1 {
			shell = fs.Arg(0)
		}
		return servercli.HandleShellForBinary(filepath.Base(os.Args[0]), *shellCommand, shell, clientCompletionCommands)
	}
	if *showVersion {
		fmt.Printf("%s %s (%s)\nBuilt: %s\n", filepath.Base(os.Args[0]), Version, CommitID, clientBuildDate())
		return nil
	}
	if *showHelp {
		showUsage(fs)
		return nil
	}
	if clientFlagProvided(fs.Args(), "--user") {
		return servercli.NewUsageError(errors.New("--user is a global flag and must appear before the command"))
	}
	commandArgs, err := scopeClientUser(*userFlag, fs.Args())
	if err != nil {
		return err
	}
	if err := paths.MigrateLegacyInternalName(args...); err != nil {
		return fmt.Errorf("migrate legacy application paths: %w", err)
	}
	configPath, err := resolveClientConfigPath(*configFile)
	if err != nil {
		return servercli.NewExitCodeError(78, err)
	}
	cliCfg, err := readCLIConfigAt(configPath)
	if err != nil {
		return err
	}
	interactiveMode := display.DisplayModeCLI
	environment := display.DisplayEnv{}
	if fs.NArg() == 0 {
		environment = display.DetectDisplayEnv()
		interactiveMode, err = resolveClientDisplayMode(cliCfg.Display.Mode, environment, clientGUISupported())
		if err != nil {
			return err
		}
	}
	if !validAPIVersion(*apiVersion) {
		return servercli.NewUsageError(fmt.Errorf("invalid API version %q", *apiVersion))
	}
	serverFlagProvided := false
	fs.Visit(func(value *flag.Flag) {
		if value.Name == "server" {
			serverFlagProvided = true
		}
	})
	explicitServer := ""
	if serverFlagProvided {
		explicitServer = *serverURL
	}
	resolvedServer, err := resolveServerAddress(explicitServer, cliCfg)
	if err != nil {
		if fs.NArg() != 0 || serverFlagProvided || !hasNoResolvedClientServer(err) {
			return err
		}
		if !shouldOfferClientSetup(err, environment) {
			return servercli.NewUsageError(errors.New("no connection is configured; set server.primary in cli.yml or pass --server"))
		}
		setup, complete, setupErr := runClientSetup(interactiveMode, configPath, *apiVersion, cliCfg.TUI.Theme)
		if setupErr != nil {
			return setupErr
		}
		if !complete {
			return nil
		}
		resolvedServer, err = normalizeConnectionURL(setup.ServerURL)
		if err != nil {
			return servercli.NewUsageError(fmt.Errorf("invalid setup server URL: %w", err))
		}
		cliCfg.Server.Primary = resolvedServer
		if setup.Token != "" {
			cliCfg.Auth.Token = setup.Token
		}
		if setup.Save {
			if err := saveCLIConnection(configPath, resolvedServer, setup.Token); err != nil {
				return servercli.NewExitCodeError(74, fmt.Errorf("save CLI configuration: %w", err))
			}
			if setup.SetAsDefault {
				defaultPath, pathErr := cliConfigPath()
				if pathErr != nil {
					return servercli.NewExitCodeError(78, fmt.Errorf("resolve default CLI configuration: %w", pathErr))
				}
				if filepath.Clean(defaultPath) != filepath.Clean(configPath) {
					if err := saveCLIConnection(defaultPath, resolvedServer, setup.Token); err != nil {
						return servercli.NewExitCodeError(74, fmt.Errorf("save default CLI configuration: %w", err))
					}
				}
			}
		}
		if interactiveMode == display.DisplayModeCLI {
			if setup.Save {
				if _, err := fmt.Fprintln(os.Stdout, "Connection verified and CLI configuration saved."); err != nil {
					return fmt.Errorf("write setup result: %w", err)
				}
			} else {
				if _, err := fmt.Fprintln(os.Stdout, "Connection verified; CLI configuration was not saved."); err != nil {
					return fmt.Errorf("write setup result: %w", err)
				}
			}
			return nil
		}
	}
	u, _ := url.Parse(resolvedServer)
	colorSpecified := false
	fs.Visit(func(value *flag.Flag) {
		if value.Name == "color" {
			colorSpecified = true
		}
	})
	color := *colorFlag
	if !colorSpecified {
		color = string(cliCfg.Output.Color)
	}
	setting := "output.color"
	if colorSpecified {
		setting = "--color"
	}
	color = config.NormalizeColorOrDefault(setting, color)
	servercli.SetOutputPreferences(color, cliCfg.Output.Emoji.Pointer())
	colorOverride := clientColorOverride(color, colorSpecified)
	debug := bool(debugFlag)
	if !clientFlagProvided(args, "--debug") {
		if value := os.Getenv("DEBUG"); value != "" {
			debug, err = config.ParseBool(value, cliCfg.Debug)
			if err != nil {
				return fmt.Errorf("invalid DEBUG: %w", err)
			}
		} else {
			debug = cliCfg.Debug
		}
	}
	lang := resolveClientLanguage(*langFlag, cliCfg)
	themeMode := clientThemeMode(cliCfg.TUI.Theme)
	format := *formatFlag
	if format == "" {
		format = strings.TrimSpace(config.Environment("TACHYONCI_OUTPUT_FORMAT"))
	}
	if format == "" {
		format = cliCfg.Output.Format
	}
	if format == "" {
		format = "table"
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format != "table" && format != "json" && format != "plain" {
		return servercli.NewExitCodeError(78, errors.New("output.format must be table, json, or plain"))
	}
	c := &client{baseURL: u.String(), api: "/api/" + *apiVersion, http: &http.Client{}, lang: lang, debug: debug, color: colorOverride, theme: themeMode, format: format}
	c.token, err = loadTokenWithConfig(*tokenFlag, *tokenFile, cliCfg)
	if err != nil {
		return err
	}
	if fs.NArg() == 0 && interactiveMode == display.DisplayModeGUI {
		return launchClientGUI(c)
	}
	if fs.NArg() == 0 {
		if interactiveMode == display.DisplayModeHeadless {
			return servercli.NewUsageError(errors.New("no interactive display is available; configure server.primary in cli.yml or pass a command"))
		}
		if interactiveMode == display.DisplayModeCLI {
			return servercli.NewUsageError(errors.New("TERM=dumb disables the full-screen interface; use a configured server or a plain CLI command"))
		}
		selected, runErr := tui.Run(cliCfg.TUI.Theme)
		if runErr != nil {
			return fmt.Errorf("run terminal interface: %w", runErr)
		}
		if selected == "" {
			return nil
		}
		interactiveCommand, parseErr := splitClientCommand(selected)
		if parseErr != nil {
			return servercli.NewUsageError(parseErr)
		}
		return c.command(interactiveCommand)
	}
	return c.command(commandArgs)
}

func scopeClientUser(target string, args []string) ([]string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return args, nil
	}
	if strings.HasPrefix(target, "+") {
		return nil, servercli.NewUsageError(errors.New("--user +ORG requires PART 35 organizations, which this project does not enable"))
	}
	target = strings.TrimPrefix(target, "@")
	if target == "" || target == "." || target == ".." || strings.ContainsAny(target, "/\\?#") {
		return nil, servercli.NewUsageError(errors.New("--user requires a valid user name"))
	}
	if len(args) < 3 || args[0] != "api" {
		return nil, servercli.NewUsageError(errors.New("--user applies only to /users/{resource} API routes; this command uses a different route family"))
	}
	segments := strings.Split(strings.Trim(args[2], "/"), "/")
	if !strings.HasPrefix(args[2], "/") || len(segments) != 2 || segments[0] != "users" || segments[1] == "" {
		return nil, servercli.NewUsageError(errors.New("--user applies only to /users/{resource} API routes; the supplied route is outside that family or already names a target"))
	}
	result := append([]string(nil), args...)
	result[2] = "/users/" + url.PathEscape(target) + "/" + segments[1]
	return result, nil
}

func resolveClientDisplayMode(configured string, environment display.DisplayEnv, guiBuilt bool) (display.DisplayMode, error) {
	configured = strings.ToLower(strings.TrimSpace(configured))
	if configured == "" {
		configured = "auto"
	}
	switch configured {
	case "auto":
		if environment.Mode != display.DisplayModeGUI || guiBuilt {
			return environment.Mode, nil
		}
		if environment.IsTerminal && !environment.IsDumbTerminal() {
			return display.DisplayModeTUI, nil
		}
		return display.DisplayModeHeadless, nil
	case "gui":
		if !environment.HasDisplay || environment.IsSSH || environment.IsMosh || !guiBuilt {
			return display.DisplayModeHeadless, servercli.NewExitCodeError(69, errors.New("gui_unavailable: a local display and a GUI-enabled client build are required"))
		}
		return display.DisplayModeGUI, nil
	case "tui":
		if !environment.IsTerminal || environment.IsDumbTerminal() {
			return display.DisplayModeHeadless, servercli.NewExitCodeError(69, errors.New("tui_unavailable: an interactive terminal with TERM other than dumb is required"))
		}
		return display.DisplayModeTUI, nil
	default:
		return display.DisplayModeHeadless, servercli.NewExitCodeError(78, errors.New("display.mode must be auto, gui, or tui"))
	}
}

func clientColorOverride(color string, specified bool) string {
	if specified {
		return color
	}
	return "auto"
}

func clientThemeMode(value string) string {
	themeMode := strings.ToLower(strings.TrimSpace(value))
	if themeMode != "dark" && themeMode != "light" && themeMode != "system" {
		return "dark"
	}
	return themeMode
}

func resolveServerAddress(explicit string, cfg cliConfig) (string, error) {
	type candidate struct {
		value    string
		source   string
		explicit bool
	}
	candidates := make([]candidate, 0, len(cfg.Server.Cluster)+6)
	if explicit != "" {
		candidates = append(candidates, candidate{value: explicit, source: "--server", explicit: true})
	} else {
		if value := strings.TrimSpace(config.Environment("TACHYONCI_SERVER_PRIMARY")); value != "" {
			candidates = append(candidates, candidate{value: value, source: "TACHYONCI_SERVER_PRIMARY", explicit: true})
		}
		if value := domainServerURL(os.Getenv("DOMAIN"), os.Getenv("PORT")); value != "" {
			candidates = append(candidates, candidate{value: value, source: "DOMAIN", explicit: true})
		}
		if cfg.Server.Primary != "" {
			candidates = append(candidates, candidate{value: cfg.Server.Primary, source: "server.primary"})
		}
		for _, value := range cfg.Server.Cluster {
			candidates = append(candidates, candidate{value: value, source: "server.cluster"})
		}
		if OfficialSite != "" {
			candidates = append(candidates, candidate{value: OfficialSite, source: "OfficialSite"})
		}
	}
	var tried []string
	for _, candidate := range candidates {
		baseURL, err := normalizeConnectionURL(candidate.value)
		if err != nil {
			tried = append(tried, candidate.source+" (invalid URL)")
			if candidate.explicit {
				code := 78
				if candidate.source == "--server" {
					code = 2
				}
				return "", servercli.NewExitCodeError(code, fmt.Errorf("%s is invalid: %w", candidate.source, err))
			}
			continue
		}
		tried = append(tried, baseURL)
		if err := verifyProjectServer(baseURL); err == nil {
			return baseURL, nil
		} else if candidate.explicit {
			return "", servercli.NewExitCodeError(69, fmt.Errorf("%s did not resolve to a TachyonCI server: %w", candidate.source, err))
		}
	}
	if len(tried) == 0 {
		return "", servercli.NewExitCodeError(78, errors.New("server URL is required; pass --server, set TACHYONCI_SERVER_PRIMARY or DOMAIN, or configure server.primary in cli.yml"))
	}
	return "", servercli.NewExitCodeError(69, fmt.Errorf("no TachyonCI server URL passed /api/autodiscover (tried %s); configure --server, TACHYONCI_SERVER_PRIMARY, DOMAIN, server.primary, server.cluster, or OfficialSite", strings.Join(tried, ", ")))
}

func domainServerURL(domain, port string) string {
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

func normalizeConnectionURL(value string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(value))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("expected an HTTP(S) URL without credentials, query, or fragment")
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return "", errors.New("HTTPS is required for non-local servers")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

func verifyProjectServer(baseURL string) (resultErr error) {
	request, err := http.NewRequest(http.MethodGet, baseURL+"/api/autodiscover", nil)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(request.Context(), 10*time.Second)
	defer cancel()
	request = request.WithContext(ctx)
	response, err := (&http.Client{Timeout: 10 * time.Second}).Do(request)
	if err != nil {
		return err
	}
	defer func() {
		if err := response.Body.Close(); err != nil && resultErr == nil {
			resultErr = fmt.Errorf("close autodiscover response: %w", err)
		}
	}()
	var document struct {
		OK   bool `json:"ok"`
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("autodiscover returned HTTP %d", response.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&document); err != nil {
		return fmt.Errorf("decode autodiscover response: %w", err)
	}
	if !document.OK || document.Data.Name != projectName {
		return fmt.Errorf("autodiscover project name was %q", document.Data.Name)
	}
	return nil
}

const clientCompletionCommands = "--help --version --server --api-version --format --token --token-file --user --debug --color --lang --shell status health projects builds infrastructure budgets security notifications credentials audit compliance account api login"

func clientShellHelpRequested(args []string) bool {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == "--shell" && (args[index+1] == "--help" || args[index+1] == "-h" || args[index+1] == "help") {
			return true
		}
	}
	return false
}

func clientFlagProvided(args []string, name string) bool {
	for _, arg := range args {
		if arg == name || strings.HasPrefix(arg, name+"=") {
			return true
		}
	}
	return false
}

func resolveClientLanguage(flagLanguage string, cliCfg cliConfig) string {
	for _, candidate := range []string{flagLanguage, cliCfg.Defaults.Lang, os.Getenv("LC_ALL"), os.Getenv("LANG")} {
		candidate = strings.TrimSpace(candidate)
		if candidate != "" && !strings.EqualFold(candidate, "auto") {
			return i18n.Normalize(candidate)
		}
	}
	return "en"
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *client) command(args []string) error {
	if len(args) == 0 {
		return servercli.NewUsageError(errors.New("a client command is required"))
	}
	switch args[0] {
	case "status", "health":
		return c.request(http.MethodGet, c.api+"/server/healthz", nil, false)
	case "projects":
		if len(args) == 1 || args[1] == "list" {
			return c.request(http.MethodGet, c.api+"/projects", nil, true)
		}
		if args[1] == "create" {
			return c.createProject(args[2:])
		}
		if len(args) < 3 {
			return clientUsage("projects show|update|delete ID [JSON_BODY]")
		}
		projectPath := c.api + "/projects/" + url.PathEscape(args[2])
		switch args[1] {
		case "show":
			return c.requireArgs(args, 3, 3, http.MethodGet, projectPath, nil, true)
		case "update":
			body, err := requiredJSON(args, 3)
			if err != nil {
				return err
			}
			return c.request(http.MethodPatch, projectPath, body, true)
		case "delete":
			return c.requireArgs(args, 3, 3, http.MethodDelete, projectPath, nil, true)
		case "pipelines":
			if len(args) == 3 {
				return c.request(http.MethodGet, projectPath+"/pipelines", nil, true)
			}
			if len(args) == 5 && args[3] == "show" {
				return c.request(http.MethodGet, projectPath+"/pipelines/"+url.PathEscape(args[4]), nil, true)
			}
			return clientUsage("projects pipelines ID [show PIPELINE_ID]")
		case "builds":
			if len(args) == 3 {
				return c.request(http.MethodGet, projectPath+"/builds", nil, true)
			}
			if len(args) == 5 && args[3] == "create" {
				body, err := parseJSON(args[4])
				if err != nil {
					return err
				}
				return c.request(http.MethodPost, projectPath+"/builds", body, true)
			}
			return clientUsage("projects builds ID [create JSON_BODY]")
		default:
			return servercli.NewUsageError(errors.New("unknown projects command; use list, create, show, update, delete, pipelines, or builds"))
		}
	case "builds":
		if len(args) < 3 {
			return clientUsage("builds show|cancel|logs|artifacts BUILD_ID [ARTIFACT_ID]")
		}
		id := url.PathEscape(args[2])
		path := c.api + "/builds/" + id
		switch args[1] {
		case "show":
			return c.requireArgs(args, 3, 3, http.MethodGet, path, nil, true)
		case "cancel":
			return c.requireArgs(args, 3, 3, http.MethodPost, path+"/cancel", map[string]any{}, true)
		case "logs":
			return c.requireArgs(args, 3, 3, http.MethodGet, path+"/logs", nil, true)
		case "artifacts":
			return c.requireArgs(args, 3, 3, http.MethodGet, path+"/artifacts", nil, true)
		case "artifact":
			if len(args) != 5 {
				return clientUsage("builds artifact BUILD_ID ARTIFACT_ID OUTPUT_FILE")
			}
			return c.downloadArtifact(path+"/artifacts/"+url.PathEscape(args[3]), args[4])
		default:
			return clientUsage("builds show|cancel|logs|artifacts BUILD_ID [ARTIFACT_ID]")
		}
	case "infrastructure":
		if len(args) < 2 {
			return clientUsage("infrastructure connections list|create|show|update|delete|destroy-hourly")
		}
		if args[1] == "connections" {
			base := c.api + "/infrastructure/connections"
			if len(args) == 3 && args[2] == "list" {
				return c.request(http.MethodGet, base, nil, true)
			}
			if len(args) == 4 && args[2] == "create" {
				body, err := parseJSON(args[3])
				if err != nil {
					return err
				}
				return c.request(http.MethodPost, base, body, true)
			}
			if len(args) < 4 {
				return clientUsage("infrastructure connections show|update|delete ID [JSON_BODY]")
			}
			path := base + "/" + url.PathEscape(args[3])
			switch args[2] {
			case "show":
				return c.requireArgs(args, 4, 4, http.MethodGet, path, nil, true)
			case "delete":
				return c.requireArgs(args, 4, 4, http.MethodDelete, path, nil, true)
			case "update":
				body, err := requiredJSON(args, 4)
				if err != nil {
					return err
				}
				return c.request(http.MethodPatch, path, body, true)
			default:
				return clientUsage("infrastructure connections list|create|show|update|delete")
			}
		}
		if len(args) == 2 && args[1] == "destroy-hourly" {
			return c.request(http.MethodPost, c.api+"/infrastructure/hourly-instances/destroy-all", map[string]any{}, true)
		}
		return clientUsage("infrastructure connections|destroy-hourly")
	case "budgets":
		if len(args) == 1 || args[1] == "show" {
			return c.requireArgs(args, 1, 2, http.MethodGet, c.api+"/budgets", nil, true)
		}
		if args[1] == "set" {
			body, err := requiredJSON(args, 2)
			if err != nil {
				return err
			}
			return c.request(http.MethodPut, c.api+"/budgets", body, true)
		}
		return clientUsage("budgets [show|set JSON_BODY]")
	case "security":
		if len(args) < 2 {
			return clientUsage("security reports|config|statistics")
		}
		switch args[1] {
		case "reports":
			if len(args) == 2 || args[2] == "list" {
				return c.request(http.MethodGet, c.api+"/security/reports", nil, true)
			}
			if len(args) == 3 {
				return c.request(http.MethodGet, c.api+"/security/reports/"+url.PathEscape(args[2]), nil, true)
			}
			return clientUsage("security reports [REPORT_ID]")
		case "config":
			if len(args) > 2 && args[2] == "update" {
				body, err := requiredJSON(args, 3)
				if err != nil {
					return err
				}
				return c.request(http.MethodPut, c.api+"/security/config", body, true)
			}
			return c.resourceCommand(args[2:], c.api+"/security/config", http.MethodGet, http.MethodPut)
		case "statistics":
			return c.requireArgs(args, 2, 2, http.MethodGet, c.api+"/security/statistics", nil, true)
		default:
			return clientUsage("security reports|config|statistics")
		}
	case "notifications":
		return c.notificationsCommand(args[1:])
	case "credentials":
		return c.credentialsCommand(args[1:])
	case "audit":
		return c.auditCommand(args[1:])
	case "compliance":
		return c.complianceCommand(args[1:])
	case "account":
		if len(args) == 1 || args[1] == "show" {
			return c.request(http.MethodGet, c.api+"/users/settings", nil, true)
		}
		if args[1] == "update" {
			body, err := requiredJSON(args, 2)
			if err != nil {
				return err
			}
			return c.request(http.MethodPatch, c.api+"/users/settings", body, true)
		}
		if (args[1] == "appearance" || args[1] == "privacy") && len(args) >= 3 {
			path := c.api + "/users/settings/" + args[1]
			return c.resourceCommand(args[2:], path, http.MethodGet, http.MethodPatch)
		}
		return clientUsage("account [show|update JSON_BODY|appearance show|update JSON_BODY|privacy show|update JSON_BODY]")
	case "api":
		if len(args) < 3 || len(args) > 4 {
			return servercli.NewUsageError(errors.New("usage: tachyonci-cli api METHOD /resource [JSON_BODY]"))
		}
		method := strings.ToUpper(args[1])
		switch method {
		case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			return servercli.NewUsageError(fmt.Errorf("unsupported API method %q", method))
		}
		path := args[2]
		if !strings.HasPrefix(path, "/") || strings.Contains(path, "?") || strings.Contains(path, "#") || strings.Contains(path, "..") {
			return servercli.NewUsageError(errors.New("API resource must be a safe path beginning with /"))
		}
		var body any
		if len(args) == 4 {
			if err := json.Unmarshal([]byte(args[3]), &body); err != nil {
				return servercli.NewExitCodeError(65, fmt.Errorf("invalid JSON body: %w", err))
			}
		}
		return c.request(method, c.api+path, body, true)
	case "login":
		return c.login(args[1:])
	default:
		return servercli.NewUsageError(fmt.Errorf("unknown command %q", args[0]))
	}
}

func (c *client) createProject(args []string) error {
	if len(args) < 2 || len(args) > 3 {
		return clientUsage("projects create NAME REPOSITORY_URL [BRANCH]")
	}
	branch := "main"
	if len(args) == 3 {
		branch = args[2]
	}
	body := map[string]string{"name": args[0], "repository_url": args[1], "branch": branch}
	return c.request(http.MethodPost, c.api+"/projects", body, true)
}

func (c *client) requireArgs(args []string, minimum, maximum int, method, path string, body any, authenticated bool) error {
	if len(args) < minimum || len(args) > maximum {
		return clientUsage("invalid arguments for " + strings.Join(args[:min(len(args), 2)], " "))
	}
	return c.request(method, path, body, authenticated)
}

func (c *client) resourceCommand(args []string, path, getMethod, writeMethod string) error {
	if len(args) == 0 || args[0] == "show" {
		if len(args) > 1 {
			return clientUsage("show")
		}
		return c.request(getMethod, path, nil, true)
	}
	if args[0] == "update" {
		body, err := requiredJSON(args, 1)
		if err != nil {
			return err
		}
		return c.request(writeMethod, path, body, true)
	}
	return clientUsage("show|update JSON_BODY")
}

func (c *client) notificationsCommand(args []string) error {
	base := c.api + "/notifications"
	if len(args) == 0 || args[0] == "list" {
		return c.requireArgs(args, 0, 1, http.MethodGet, base, nil, true)
	}
	if args[0] == "types" || args[0] == "events" {
		return c.requireArgs(args, 1, 1, http.MethodGet, base+"/"+args[0], nil, true)
	}
	if args[0] == "create" {
		body, err := requiredJSON(args, 1)
		if err != nil {
			return err
		}
		return c.request(http.MethodPost, base, body, true)
	}
	if len(args) < 2 {
		return clientUsage("notifications show|update|delete|test ID [JSON_BODY]")
	}
	path := base + "/" + url.PathEscape(args[1])
	switch args[0] {
	case "show":
		return c.requireArgs(args, 2, 2, http.MethodGet, path, nil, true)
	case "delete":
		return c.requireArgs(args, 2, 2, http.MethodDelete, path, nil, true)
	case "test":
		return c.requireArgs(args, 2, 2, http.MethodPost, path+"/test", map[string]any{}, true)
	case "update":
		body, err := requiredJSON(args, 2)
		if err != nil {
			return err
		}
		return c.request(http.MethodPatch, path, body, true)
	default:
		return clientUsage("notifications list|create|types|events|show|update|delete|test")
	}
}

func (c *client) credentialsCommand(args []string) error {
	if len(args) == 0 || args[0] != "user" {
		return clientUsage("credentials user list|create|show|update|delete")
	}
	base := c.api + "/credentials/user"
	if len(args) == 1 || args[1] == "list" {
		return c.requireArgs(args, 1, 2, http.MethodGet, base, nil, true)
	}
	if args[1] == "create" {
		body, err := requiredJSON(args, 2)
		if err != nil {
			return err
		}
		return c.request(http.MethodPost, base, body, true)
	}
	if len(args) < 3 {
		return clientUsage("credentials user show|update|delete ID [JSON_BODY]")
	}
	path := base + "/" + url.PathEscape(args[2])
	switch args[1] {
	case "show":
		return c.requireArgs(args, 3, 3, http.MethodGet, path, nil, true)
	case "delete":
		return c.requireArgs(args, 3, 3, http.MethodDelete, path, nil, true)
	case "update":
		body, err := requiredJSON(args, 3)
		if err != nil {
			return err
		}
		return c.request(http.MethodPatch, path, body, true)
	default:
		return clientUsage("credentials user list|create|show|update|delete")
	}
}

func (c *client) auditCommand(args []string) error {
	if len(args) == 0 || args[0] == "events" {
		return c.requireArgs(args, 0, 1, http.MethodGet, c.api+"/audit/events", nil, true)
	}
	switch args[0] {
	case "status":
		return c.requireArgs(args, 1, 1, http.MethodGet, c.api+"/audit/status", nil, true)
	case "config":
		return c.resourceCommand(args[1:], c.api+"/audit/config", http.MethodGet, http.MethodPatch)
	case "cleanup":
		return c.requireArgs(args, 1, 1, http.MethodPost, c.api+"/audit/cleanup", map[string]any{}, true)
	default:
		return clientUsage("audit events|status|config [update JSON_BODY]|cleanup")
	}
}

func (c *client) complianceCommand(args []string) error {
	if len(args) == 0 {
		return clientUsage("compliance config|modes|mode|preset|check")
	}
	base := c.api + "/compliance"
	switch args[0] {
	case "config":
		return c.resourceCommand(args[1:], base+"/config", http.MethodGet, http.MethodPut)
	case "modes":
		return c.requireArgs(args, 1, 1, http.MethodGet, base+"/modes", nil, true)
	case "preset":
		return c.requireArgs(args, 1, 1, http.MethodGet, base+"/preset", nil, true)
	case "mode":
		body, err := requiredJSON(args, 1)
		if err != nil {
			return err
		}
		return c.request(http.MethodPost, base+"/mode", body, true)
	case "check":
		body := map[string]any{}
		if len(args) > 1 {
			parsed, err := parseJSON(args[1])
			if err != nil {
				return err
			}
			object, ok := parsed.(map[string]any)
			if !ok {
				return servercli.NewExitCodeError(65, errors.New("JSON body must be an object"))
			}
			body = object
		}
		if len(args) > 2 {
			return clientUsage("compliance check [JSON_BODY]")
		}
		return c.request(http.MethodPost, base+"/check", body, true)
	default:
		return clientUsage("compliance config|modes|mode|preset|check")
	}
}

func requiredJSON(args []string, index int) (any, error) {
	if len(args) != index+1 {
		return nil, clientUsage("a single JSON_BODY argument is required")
	}
	return parseJSON(args[index])
}

func parseJSON(value string) (any, error) {
	var body any
	if err := json.Unmarshal([]byte(value), &body); err != nil {
		return nil, servercli.NewExitCodeError(65, fmt.Errorf("invalid JSON body: %w", err))
	}
	if body == nil {
		return nil, servercli.NewExitCodeError(65, errors.New("JSON body must not be null"))
	}
	return body, nil
}

func clientUsage(text string) error {
	return servercli.NewUsageError(fmt.Errorf("usage: tachyonci-cli %s", text))
}

func splitClientCommand(value string) ([]string, error) {
	var arguments []string
	var current strings.Builder
	var quote rune
	jsonDepth := 0
	jsonString := false
	jsonEscaped := false
	escaped := false
	started := false
	for _, character := range strings.TrimSpace(value) {
		if jsonDepth > 0 {
			current.WriteRune(character)
			started = true
			if jsonString {
				if jsonEscaped {
					jsonEscaped = false
				} else if character == '\\' {
					jsonEscaped = true
				} else if character == '"' {
					jsonString = false
				}
			} else {
				switch character {
				case '"':
					jsonString = true
				case '{', '[':
					jsonDepth++
				case '}', ']':
					jsonDepth--
				}
			}
			continue
		}
		if escaped {
			current.WriteRune(character)
			escaped = false
			started = true
			continue
		}
		if character == '\\' && quote == '"' {
			escaped = true
			continue
		}
		if quote != 0 {
			if character == quote {
				quote = 0
			} else {
				current.WriteRune(character)
			}
			started = true
			continue
		}
		if character == '\'' || character == '"' {
			quote = character
			started = true
			continue
		}
		if character == ' ' || character == '\t' || character == '\n' || character == '\r' {
			if started {
				arguments = append(arguments, current.String())
				current.Reset()
				started = false
			}
			continue
		}
		if character == '{' || character == '[' {
			jsonDepth = 1
		}
		current.WriteRune(character)
		started = true
	}
	if quote != 0 || escaped {
		return nil, errors.New("command has an unfinished quote or escape")
	}
	if started {
		arguments = append(arguments, current.String())
	}
	if len(arguments) == 0 {
		return nil, errors.New("enter a CLI command")
	}
	return arguments, nil
}

func (c *client) login(args []string) error {
	if len(args) != 1 {
		return servercli.NewUsageError(errors.New("usage: tachyonci-cli login USERNAME (enter password on stdin)"))
	}
	password, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
	if err != nil {
		return fmt.Errorf("read password from stdin: %w", err)
	}
	if len(password) == 0 || len(password) > 4096 {
		return servercli.NewExitCodeError(65, errors.New("password input is empty or too long"))
	}
	var response struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
		Token string `json:"token"`
	}
	if err := c.do(http.MethodPost, c.api+"/server/auth/login", map[string]string{"username": args[0], "password": strings.TrimSpace(string(password))}, false, &response); err != nil {
		return err
	}
	token := response.Data.Token
	if token == "" {
		token = response.Token
	}
	if token == "" {
		return servercli.NewExitCodeError(65, errors.New("login succeeded without an API token; regular-user login must be enabled"))
	}
	path, err := tokenPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return servercli.NewExitCodeError(74, fmt.Errorf("create credential directory: %w", err))
	}
	if err := os.WriteFile(path, []byte(token+"\n"), 0600); err != nil {
		return servercli.NewExitCodeError(74, fmt.Errorf("save token: %w", err))
	}
	if err := os.Chmod(path, 0600); err != nil {
		return servercli.NewExitCodeError(74, fmt.Errorf("secure token file: %w", err))
	}
	marker := "[OK]"
	if servercli.EmojiEnabled() {
		marker = "✅"
	}
	message := fmt.Sprintf("%s API token saved to %s", marker, path)
	message = servercli.Colorize(message, servercli.ColorSuccess, c.theme, c.color)
	fmt.Println(message)
	return nil
}

func (c *client) request(method, path string, body any, authenticated bool) error {
	return c.do(method, path, body, authenticated, nil)
}

func (c *client) downloadArtifact(path, outputPath string) error {
	request, err := http.NewRequest(http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/octet-stream")
	request.Header.Set("User-Agent", projectName+"-cli/"+Version)
	request.Header.Set("Accept-Language", c.lang)
	if c.token == "" {
		return servercli.NewExitCodeError(77, errors.New("an API token is required; pass --token or run login"))
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	response, err := c.http.Do(request)
	if err != nil {
		return servercli.NewExitCodeError(69, fmt.Errorf("download request failed: %w", err))
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if readErr != nil {
			return fmt.Errorf("read artifact error response: %w", readErr)
		}
		var envelope struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &envelope)
		return servercli.NewExitCodeError(clientAPIExitCode(response.StatusCode, envelope.Error), fmt.Errorf("server returned %s: %s", response.Status, strings.TrimSpace(string(data))))
	}
	file, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return servercli.NewExitCodeError(74, fmt.Errorf("create artifact output %s: %w", outputPath, err))
	}
	complete := false
	defer func() {
		_ = file.Close()
		if !complete {
			_ = os.Remove(outputPath)
		}
	}()
	if _, err := io.Copy(file, response.Body); err != nil {
		return servercli.NewExitCodeError(74, fmt.Errorf("write artifact output %s: %w", outputPath, err))
	}
	if err := file.Sync(); err != nil {
		return servercli.NewExitCodeError(74, fmt.Errorf("sync artifact output %s: %w", outputPath, err))
	}
	if err := file.Close(); err != nil {
		return servercli.NewExitCodeError(74, fmt.Errorf("close artifact output %s: %w", outputPath, err))
	}
	complete = true
	_, err = fmt.Fprintln(os.Stdout, outputPath)
	return err
}

func (c *client) do(method, path string, body any, authenticated bool, result any) error {
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.baseURL+path, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", projectName+"-cli/"+Version)
	req.Header.Set("Accept-Language", c.lang)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authenticated && c.token == "" {
		return servercli.NewExitCodeError(77, errors.New("an API token is required; pass --token or run login"))
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.debug {
		_, _ = fmt.Fprintf(os.Stderr, "debug: request %s %s\n", method, path)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return servercli.NewExitCodeError(69, fmt.Errorf("request failed: %w", err))
	}
	defer func() { _ = resp.Body.Close() }()
	if c.debug {
		_, _ = fmt.Fprintf(os.Stderr, "debug: response %s\n", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var envelope struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &envelope)
		return servercli.NewExitCodeError(clientAPIExitCode(resp.StatusCode, envelope.Error), fmt.Errorf("server returned %s: %s", resp.Status, strings.TrimSpace(string(data))))
	}
	if result != nil {
		if err := json.Unmarshal(data, result); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
		return nil
	}
	return writeClientResponse(os.Stdout, data, resp.Header.Get("Content-Type"), c.format)
}

func writeClientResponse(writer io.Writer, data []byte, contentType, format string) error {
	if strings.HasPrefix(contentType, "text/") || format == "plain" && !json.Valid(data) {
		_, err := fmt.Fprintln(writer, strings.TrimRight(string(data), "\r\n"))
		return err
	}
	if !json.Valid(data) {
		_, err := fmt.Fprintln(writer, strings.TrimRight(string(data), "\r\n"))
		return err
	}
	if format == "json" || format == "plain" {
		if format == "plain" {
			var value any
			if err := json.Unmarshal(data, &value); err == nil {
				if scalar, ok := value.(string); ok {
					_, err := fmt.Fprintln(writer, scalar)
					return err
				}
			}
			_, err := fmt.Fprintln(writer, strings.TrimSpace(string(data)))
			return err
		}
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, data, "", "  "); err != nil {
			return err
		}
		_, err := fmt.Fprintln(writer, pretty.String())
		return err
	}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	return writeTableResponse(writer, value)
}

func writeTableResponse(writer io.Writer, value any) error {
	maxColumns := 0
	maxCellWidth := 0
	if term.IsTerminal(int(os.Stdout.Fd())) {
		size := terminal.GetTerminalSize()
		maxColumns = size.Mode.MaxTableColumns()
		maxCellWidth = size.Cols
	}
	return writeTableResponseSized(writer, value, maxColumns, maxCellWidth)
}

func writeTableResponseSized(writer io.Writer, value any, maxColumns, maxCellWidth int) error {
	rows, ok := value.([]any)
	if ok && len(rows) > 0 {
		if _, objects := rows[0].(map[string]any); objects {
			columns := make([]string, 0)
			seen := make(map[string]bool)
			for _, row := range rows {
				object, valid := row.(map[string]any)
				if !valid {
					continue
				}
				for key := range object {
					if !seen[key] {
						seen[key] = true
						columns = append(columns, key)
					}
				}
			}
			sort.Strings(columns)
			columns = selectTableColumns(columns, maxColumns)
			cellWidth := maxCellWidth
			if cellWidth > 0 {
				cellWidth = max(cellWidth/len(columns)-2, 8)
			}
			if _, err := fmt.Fprintln(writer, strings.Join(columns, "\t")); err != nil {
				return err
			}
			for _, row := range rows {
				object, valid := row.(map[string]any)
				if !valid {
					continue
				}
				values := make([]string, len(columns))
				for index, column := range columns {
					values[index] = truncateTableCell(tableCell(object[column]), cellWidth)
				}
				if _, err := fmt.Fprintln(writer, strings.Join(values, "\t")); err != nil {
					return err
				}
			}
			return nil
		}
		for _, row := range rows {
			if _, err := fmt.Fprintln(writer, tableCell(row)); err != nil {
				return err
			}
		}
		return nil
	}
	if object, ok := value.(map[string]any); ok {
		keys := make([]string, 0, len(object))
		for key := range object {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if _, err := fmt.Fprintf(writer, "%s\t%s\n", key, tableCell(object[key])); err != nil {
				return err
			}
		}
		return nil
	}
	_, err := fmt.Fprintln(writer, tableCell(value))
	return err
}

func selectTableColumns(columns []string, limit int) []string {
	if limit <= 0 || len(columns) <= limit {
		return columns
	}
	selected := make([]string, 0, limit)
	used := make(map[string]bool, limit)
	for _, preferred := range []string{"id", "name", "status"} {
		for _, column := range columns {
			if strings.EqualFold(column, preferred) && !used[column] {
				selected = append(selected, column)
				used[column] = true
				break
			}
		}
	}
	for _, column := range columns {
		if len(selected) == limit {
			break
		}
		if !used[column] {
			selected = append(selected, column)
		}
	}
	return selected
}

func truncateTableCell(value string, limit int) string {
	runes := []rune(value)
	if limit <= 0 || len(runes) <= limit {
		return value
	}
	if limit == 1 {
		return "…"
	}
	return string(runes[:limit-1]) + "…"
}

func tableCell(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return strings.ReplaceAll(strings.ReplaceAll(text, "\t", " "), "\n", " ")
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func clientAPIExitCode(status int, errorCode string) int {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return 77
	case status == http.StatusNotFound || errorCode == "NOT_FOUND":
		return 66
	case errorCode == "VALIDATION_FAILED" || errorCode == "BAD_REQUEST":
		return 65
	case status == http.StatusTooManyRequests:
		return 75
	case status == http.StatusServiceUnavailable:
		return 69
	default:
		return 1
	}
}

func loadToken(flagToken, flagPath string) (string, error) {
	cliCfg, err := readCLIConfig()
	if err != nil {
		return "", err
	}
	return loadTokenWithConfig(flagToken, flagPath, cliCfg)
}

func loadTokenWithConfig(flagToken, flagPath string, cliCfg cliConfig) (string, error) {
	if flagToken != "" {
		return flagToken, nil
	}
	if flagPath != "" {
		return readPrivateToken(flagPath)
	}
	if token := config.Environment("TACHYONCI_TOKEN"); token != "" {
		return token, nil
	}
	if token := strings.TrimSpace(os.Getenv("TOKEN")); token != "" {
		return token, nil
	}
	path, err := tokenPath()
	if err != nil {
		return "", err
	}
	if cliCfg.Auth.Token != "" {
		return cliCfg.Auth.Token, nil
	}
	if cliCfg.Auth.TokenFile != "" {
		configPath := cliCfg.Auth.TokenFile
		if !filepath.IsAbs(configPath) {
			configPath = filepath.Join(filepath.Dir(path), configPath)
		}
		return readPrivateToken(configPath)
	}
	if _, err := os.Stat(path); err == nil {
		return readPrivateToken(path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return "", nil
}

func readPrivateToken(path string) (string, error) {
	if err := verifyPrivateFile(path); err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", servercli.NewExitCodeError(65, errors.New("token file is empty"))
	}
	return token, nil
}

func verifyPrivateFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0077 != 0 {
		return servercli.NewExitCodeError(77, fmt.Errorf("credential file %s has loose permissions; run chmod 0600", path))
	}
	return nil
}

func tokenPath() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("find user config directory: %w", err)
	}
	return filepath.Join(base, paths.InternalOrg, paths.InternalName, "token"), nil
}

func cliConfigPath() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("find user config directory: %w", err)
	}
	return filepath.Join(base, paths.InternalOrg, paths.InternalName, "cli.yml"), nil
}

func readCLIConfig() (cliConfig, error) {
	var cfg cliConfig
	path, err := cliConfigPath()
	if err != nil {
		return cfg, servercli.NewExitCodeError(78, fmt.Errorf("find CLI config: %w", err))
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		cfg.Display.Mode = "auto"
		applyClientOutputEnvironment(&cfg)
		return cfg, nil
	}
	if err != nil {
		return cfg, servercli.NewExitCodeError(78, fmt.Errorf("read CLI config: %w", err))
	}
	if err := verifyPrivateFile(path); err != nil {
		return cfg, servercli.NewExitCodeError(78, fmt.Errorf("read CLI config: %w", err))
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, servercli.NewExitCodeError(78, fmt.Errorf("read CLI config: %w", err))
	}
	if cfg.Display.Mode == "" {
		cfg.Display.Mode = "auto"
	}
	cfg.Display.Mode = strings.ToLower(strings.TrimSpace(cfg.Display.Mode))
	if cfg.Display.Mode != "auto" && cfg.Display.Mode != "gui" && cfg.Display.Mode != "tui" {
		return cfg, servercli.NewExitCodeError(78, errors.New("display.mode must be auto, gui, or tui"))
	}
	applyClientOutputEnvironment(&cfg)
	return cfg, nil
}

func applyClientOutputEnvironment(cfg *cliConfig) {
	if cfg.Output.Color == "" {
		cfg.Output.Color = "auto"
	}
	cfg.Output.Color = config.ColorPreference(config.NormalizeColorOrDefault("output.color", string(cfg.Output.Color)))
	if value := config.Environment("TACHYONCI_OUTPUT_COLOR"); value != "" {
		cfg.Output.Color = config.ColorPreference(config.NormalizeColorOrDefault("TACHYONCI_OUTPUT_COLOR", value))
	}
	if value := config.Environment("TACHYONCI_OUTPUT_EMOJI"); value != "" {
		emoji, err := config.ParseBool(value, false)
		if err != nil {
			slog.Warn("invalid output preference; using auto", "setting", "TACHYONCI_OUTPUT_EMOJI")
			cfg.Output.Emoji = config.BoolPreference{}
		} else {
			cfg.Output.Emoji = config.BoolPreference{Value: emoji, Set: true}
		}
	}
}

func validAPIVersion(value string) bool {
	if len(value) < 2 || value[0] != 'v' {
		return false
	}
	for _, r := range value[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func showUsage(fs *flag.FlagSet) {
	_, _ = fmt.Fprintf(fs.Output(), "%s %s\n\nUsage: %s [flags] COMMAND\n\nCommands:\n  status | health                                  Show server health\n  projects list|create|show|update|delete          Manage owned projects\n  projects pipelines ID [show PIPELINE_ID]         Inspect project pipelines\n  projects builds ID [create JSON_BODY]              List or start project builds\n  builds show|cancel|logs|artifacts BUILD_ID        Inspect or cancel a build\n  builds artifact BUILD_ID ARTIFACT_ID OUTPUT_FILE  Download an artifact\n  infrastructure connections ACTION [ID]            Manage owned infrastructure\n  infrastructure destroy-hourly                     Destroy owned hourly instances\n  budgets [show|set JSON_BODY]                      Review or set spending budgets\n  security reports|config|statistics                Review security reports/settings\n  notifications ACTION [ID]                         Manage notification integrations\n  credentials user ACTION [ID]                      Manage encrypted user credentials\n  audit events|status|config|cleanup                Review audit events and controls\n  compliance config|modes|mode|preset|check          Review compliance configuration\n  account [show|update|appearance|privacy]           Manage current-user settings\n  --user NAME api METHOD /users/RESOURCE [JSON_BODY] Scope an API request to one user\n  api METHOD /resource [JSON_BODY]                   Call any versioned API route\n  login USERNAME                                     Authenticate; read password from stdin\n\n", filepath.Base(os.Args[0]), Version, filepath.Base(os.Args[0]))
	fs.PrintDefaults()
	_, _ = fmt.Fprintln(fs.Output(), "Exit codes: 0 success, 1 general error, 2 usage, 65 invalid data, 66 not found, 69 unavailable, 74 I/O, 75 temporary failure, 77 authentication or permission, 78 configuration.")
}
