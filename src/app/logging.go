package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/cli"
	"github.com/webappsgo/tachyonci/src/common/logging"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/mode"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/server"
	serverbanner "github.com/webappsgo/tachyonci/src/server/banner"
	"golang.org/x/term"
)

func printSetupTokenNotice(_ *config.Config, setupToken string) {
	if setupToken == "" || !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return
	}
	logging.ConsoleMu.Lock()
	defer logging.ConsoleMu.Unlock()
	_, _ = fmt.Fprintf(os.Stdout, "\nSetup token (shown once): %s\nKeep this token private.\n", setupToken)
}

func takeOperatorTokenForDisclosure(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	token := cfg.FirstStartOperatorToken
	cfg.FirstStartOperatorToken = ""
	return token
}

func printStartupBanner(cfg *config.Config, colorFlag, lang, operatorToken, setupToken string) {
	title := cfg.Server.ApplicationName
	if title == "" {
		title = "TachyonCI"
	}
	systemHostname, err := os.Hostname()
	if err != nil {
		systemHostname = ""
	}
	host, invalidHostnameEnv := resolveStartupHostname(os.Getenv("DOMAIN"), systemHostname, os.Getenv("HOSTNAME"), mode.IsAppModeDev(), startupInterfaceAddresses())
	if invalidHostnameEnv {
		slog.Warn("invalid DOMAIN or HOSTNAME value ignored during startup URL resolution")
	}
	if host == "" {
		slog.Warn("no public hostname or address could be resolved; startup URLs are omitted")
	}
	protocol, setupPort := "http", cfg.Server.Port
	if cfg.Server.TLSEnabled && cfg.Server.HTTPSPort > 0 {
		protocol, setupPort = "https", cfg.Server.HTTPSPort
	}
	setupURL := ""
	if setupToken != "" && host != "" {
		adminPath := strings.Trim(cfg.Server.AdminPath, "/")
		if adminPath == "" {
			adminPath = "administration"
		}
		setupURL = startupAbsoluteURL(protocol, host, setupPort, cfg.Server.BaseURL) + "/server/" + adminPath + "/setup"
	}
	var urls []string
	if host != "" {
		urls = append(urls, startupAbsoluteURL("http", host, cfg.Server.Port, cfg.Server.BaseURL))
	}
	if host != "" && cfg.Server.TLSEnabled && cfg.Server.HTTPSPort > 0 {
		urls = append(urls, startupAbsoluteURL("https", host, cfg.Server.HTTPSPort, cfg.Server.BaseURL))
	}
	serverbanner.PrintServerStartupBanner(serverbanner.ServerBannerInfo{
		AppName: title, Version: config.Version(), AppMode: mode.GetAppModeString(),
		StartupDatetime: time.Now().Format("January 02, 2006 at 15:04:05 MST"),
		URLs:            urls, AdminToken: operatorToken, SetupURL: setupURL, Lang: lang,
		Color: cli.ColorEnabled(colorFlag),
	})
}

type fanoutHandler struct {
	handlers []slog.Handler
}

func (h *fanoutHandler) Enabled(ctx context.Context, level slog.Level) bool {
	for _, handler := range h.handlers {
		if handler.Enabled(ctx, level) {
			return true
		}
	}
	return false
}

func (h *fanoutHandler) Handle(ctx context.Context, record slog.Record) error {
	var result error
	for _, handler := range h.handlers {
		if handler.Enabled(ctx, record.Level) {
			if err := handler.Handle(ctx, record.Clone()); err != nil {
				result = errors.Join(result, err)
			}
		}
	}
	return result
}

func (h *fanoutHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	handlers := make([]slog.Handler, len(h.handlers))
	for index, handler := range h.handlers {
		handlers[index] = handler.WithAttrs(attrs)
	}
	return &fanoutHandler{handlers: handlers}
}

func (h *fanoutHandler) WithGroup(name string) slog.Handler {
	handlers := make([]slog.Handler, len(h.handlers))
	for index, handler := range h.handlers {
		handlers[index] = handler.WithGroup(name)
	}
	return &fanoutHandler{handlers: handlers}
}

type levelFilterHandler struct {
	next  slog.Handler
	debug bool
	error bool
}

func (h levelFilterHandler) Enabled(ctx context.Context, level slog.Level) bool {
	if h.debug && level > slog.LevelDebug {
		return false
	}
	if h.error && level < slog.LevelError {
		return false
	}
	return h.next.Enabled(ctx, level)
}

func (h levelFilterHandler) Handle(ctx context.Context, record slog.Record) error {
	return h.next.Handle(ctx, record)
}

func (h levelFilterHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.next = h.next.WithAttrs(attrs)
	return h
}

func (h levelFilterHandler) WithGroup(name string) slog.Handler {
	h.next = h.next.WithGroup(name)
	return h
}

func setupConfiguredLogging(debugMode bool, configLogging config.LoggingConfig) (func(), error) {
	previousLogger := slog.Default()
	previousLogOutput := log.Writer()
	previousLogFlags := log.Flags()
	level := slog.LevelInfo
	switch configLogging.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	case "":
		if debugMode {
			level = slog.LevelDebug
		}
	}
	handlers := []slog.Handler{slog.NewJSONHandler(logging.Writer(os.Stdout), &slog.HandlerOptions{Level: level})}
	writers := make([]io.Closer, 0, 3)
	var standardWriters []io.Writer
	initialized := false
	defer func() {
		if !initialized {
			for _, writer := range writers {
				_ = writer.Close()
			}
		}
	}()

	openFile := func(name string, policy config.LogKindConfig) (io.Writer, error) {
		writer, err := server.NewConfiguredFileWriter(paths.LogDir(), name, policy)
		if err != nil {
			return nil, err
		}
		writers = append(writers, writer)
		return writer, nil
	}
	if configLogging.Server.Enabled {
		writer, err := openFile("server.log", configLogging.Server)
		if err != nil {
			return nil, err
		}
		handlers = append(handlers, fileSlogHandler(writer, configLogging.Server.Format, level))
		standardWriters = append(standardWriters, writer)
	}
	if configLogging.Error.Enabled {
		writer, err := openFile("error.log", configLogging.Error)
		if err != nil {
			return nil, err
		}
		handlers = append(handlers, levelFilterHandler{next: fileSlogHandler(writer, configLogging.Error.Format, slog.LevelDebug), error: true})
	}
	if configLogging.Debug.Enabled {
		writer, err := openFile("debug.log", configLogging.Debug)
		if err != nil {
			return nil, err
		}
		handlers = append(handlers, levelFilterHandler{next: fileSlogHandler(writer, configLogging.Debug.Format, level), debug: true})
	}
	slog.SetDefault(slog.New(&fanoutHandler{handlers: handlers}))
	logWriters := []io.Writer{logging.Writer(os.Stderr)}
	logWriters = append(logWriters, standardWriters...)
	log.SetOutput(io.MultiWriter(logWriters...))
	log.SetFlags(log.Ldate | log.Ltime | log.LUTC)

	closeLogging := func() {
		log.SetOutput(previousLogOutput)
		log.SetFlags(previousLogFlags)
		slog.SetDefault(previousLogger)
		for _, writer := range writers {
			_ = writer.Close()
		}
	}
	initialized = true
	return closeLogging, nil
}

func fileSlogHandler(writer io.Writer, format string, level slog.Level) slog.Handler {
	options := &slog.HandlerOptions{Level: level}
	if format == "json" {
		return slog.NewJSONHandler(writer, options)
	}
	return slog.NewTextHandler(writer, options)
}
