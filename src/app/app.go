package app

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/backup"
	"github.com/webappsgo/tachyonci/src/cli"
	"github.com/webappsgo/tachyonci/src/common/publicip"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/executor"
	"github.com/webappsgo/tachyonci/src/mode"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/scheduler"
	"github.com/webappsgo/tachyonci/src/securitykey"
	"github.com/webappsgo/tachyonci/src/server"
	processsignal "github.com/webappsgo/tachyonci/src/signal"
	"github.com/webappsgo/tachyonci/src/ssl"
	overlaytor "github.com/webappsgo/tachyonci/src/tor"
)

// Exit codes follow the sysexits.h conventions the project standardises on.
const (
	exitOK          = 0
	exitError       = 1
	exitUsage       = 2
	exitUnavailable = 69
	exitSoftware    = 1
	exitTempFail    = 75
	exitConfig      = 78
)

type boundServerListeners struct {
	HTTP  net.Listener
	HTTPS net.Listener
}

func (listeners boundServerListeners) close() {
	if listeners.HTTP != nil {
		_ = listeners.HTTP.Close()
	}
	if listeners.HTTPS != nil {
		_ = listeners.HTTPS.Close()
	}
}

// shutdownTimeout bounds how long in-flight requests may finish draining.
const shutdownTimeout = 30 * time.Second

// ExitError preserves process exit semantics for the thin binary entry point.
type ExitError struct {
	Code int
}

func (e ExitError) Error() string { return fmt.Sprintf("application exited with status %d", e.Code) }

// Run executes the configured application lifecycle.
func Run(ctx context.Context, cfg config.ServerConfig) error {
	if cfg.Arguments == nil {
		return fmt.Errorf("process arguments are missing from configuration")
	}
	config.SetBuildInfo(cfg.Build.Version, cfg.Build.CommitID, cfg.Build.BuildEpoch, cfg.Build.OfficialSite)
	if code := runCLI(cli.FromCommandLine(cfg.Arguments), ctx, &cfg); code != exitOK {
		return ExitError{Code: code}
	}
	return nil
}

// run remains the test seam for command dispatch; the binary calls Run.
func run() int {
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", cli.BinaryName(), err)
		if config.IsArgumentError(err) {
			return exitUsage
		}
		return exitConfig
	}
	cfg.Build = config.BuildMetadata{Version: config.Version(), CommitID: config.CommitID(), BuildEpoch: config.BuildEpoch(), OfficialSite: config.OfficialSite()}
	return runCLI(cli.FromCommandLine(cfg.Arguments), context.Background(), &cfg)
}

func runCLI(cliCfg *cli.Config, parent context.Context, runtimeConfig *config.ServerConfig) int {
	switch {
	case cliCfg.ShowHelp:
		cli.ShowHelp(config.Version())
		return exitOK
	case cliCfg.ShowVersion:
		cli.ShowVersion(config.Version(), config.BuildDate(), config.CommitID())
		return exitOK
	}
	if err := paths.MigrateBrandAssets(); err != nil {
		slog.Error("failed to migrate branding assets", "error", err)
		return exitConfig
	}

	mode.FromEnv()

	if cliCfg.ShowStatus {
		return runStatus(cliCfg)
	}

	switch {
	case cliCfg.Shell != "":
		return reportError(cli.HandleShell(cliCfg.Shell, cliCfg.ShellArg))
	case cliCfg.Service != "":
		return reportError(cli.HandleService(cliCfg.Service))
	case cliCfg.Maintenance != "":
		return reportError(cli.HandleMaintenance(cliCfg.Maintenance, cliCfg.MaintenanceArg))
	case cliCfg.Update != "":
		return reportError(cli.HandleUpdate(cliCfg.Update, cliCfg.UpdateBranch))
	}
	if handled, err := cli.RunWindowsService(func(ctx context.Context) error {
		if code := runServerContext(cliCfg, ctx, runtimeConfig); code != exitOK {
			return fmt.Errorf("server exited with status %d", code)
		}
		return nil
	}); handled {
		if err != nil {
			return reportError(err)
		}
		return exitOK
	}

	return runServerContext(cliCfg, parent, runtimeConfig)
}

func logReopenSignal() {
	slog.Info("log reopen signal received; configured log writers open files for each write")
}

func dumpProcessStatus() {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	slog.Info("process status dump",
		"pid", os.Getpid(),
		"goroutines", runtime.NumGoroutine(),
		"heap_alloc_bytes", memory.HeapAlloc,
		"heap_sys_bytes", memory.HeapSys,
		"gc_cycles", memory.NumGC,
	)
}

// runStatus resolves the configured address and queries the health endpoint.
func runStatus(_ *cli.Config) int {
	preferences, err := config.ReadOutputPreferences()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", cli.BinaryName(), err)
		return exitConfig
	}
	cli.SetOutputPreferences(preferences.Color, preferences.Emoji)
	address, port, useTLS, err := config.ReadStatusListener()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", cli.BinaryName(), err)
		return exitConfig
	}
	if err := cli.ShowStatus(address, port, useTLS); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", cli.BinaryName(), err)
		return 1
	}

	return exitOK
}

func runServerContext(cliCfg *cli.Config, parent context.Context, runtimeConfigs ...*config.ServerConfig) int {
	startedAt := time.Now()
	startedElevated := cli.StartedElevated()
	updateAttempt := cli.UpdateAttemptVersion()
	updateDeadline := time.Time{}
	if updateAttempt != "" {
		updateDeadline = time.Now().Add(60 * time.Second)
	}
	if _, err := cli.RecoverPendingUpdateWithAttempt(startedElevated, updateAttempt); err != nil {
		slog.Error("pending update recovery failed", "error", err)
		return exitSoftware
	}
	if applied, err := cli.ApplyStagedUpdate(startedElevated); err != nil {
		slog.Error("staged update could not be applied; continuing with current binary", "error", err)
	} else if applied {
		if err := cli.RestartUpdatedCandidate(); err != nil {
			slog.Error("updated binary could not be started", "error", err)
			return exitUnavailable
		}
		return exitTempFail
	}
	if err := cli.PrepareServerRuntime(); err != nil {
		slog.Error("failed to prepare service identity", "error", err)
		return exitUnavailable
	}
	cli.FreezeServerPaths()
	if err := config.PrepareRuntimeDirectories(); err != nil {
		slog.Error("failed to prepare application directories", "error", err)
		return exitUnavailable
	}
	if startedElevated {
		if err := cli.PrepareServerRuntime(); err != nil {
			slog.Error("failed to set service directory ownership", "error", err)
			return exitUnavailable
		}
	}
	if os.Getenv("PID_FILE") == "" {
		if err := os.Setenv("PID_FILE", paths.PIDFile()); err != nil {
			slog.Error("failed to freeze PID path", "error", err)
			return exitUnavailable
		}
	}
	earlyConfig, err := applyEarlyStartupConfig()
	if err != nil {
		slog.Error("failed to apply early startup configuration", "error", err)
		return exitConfig
	}
	if os.Getenv("PORT") == "" && !earlyConfig.HasPort && startedElevated && cli.IsContainer() {
		if err := os.Setenv("PORT", "80"); err != nil {
			slog.Error("failed to select application-container listen port", "error", err)
			return exitConfig
		}
	}
	daemonStarted, err := cli.DaemonizeIfRequested(cliCfg.Daemon || earlyConfig.Daemonize)
	if err != nil {
		slog.Error("failed to start daemon process", "error", err)
		return exitUnavailable
	}
	if daemonStarted {
		return exitOK
	}
	listeners, err := bindEarlyPrivilegedListeners(earlyConfig)
	if err != nil {
		slog.Error("failed to bind privileged server listener", "error", err)
		return exitUnavailable
	}
	defer listeners.close()
	if err := cli.DropServerPrivileges(); err != nil {
		listeners.close()
		slog.Error("failed to drop service privileges", "error", err)
		return exitUnavailable
	}
	if err := cli.VerifyBackupWritable(); err != nil {
		slog.Error("backup directory is not writable; backup jobs will fail", "error", err)
	}
	mode.FromEnv()
	closeLogging, err := setupConfiguredLogging(mode.IsDebugEnabled(), config.LoggingConfig{
		Server: config.LogKindConfig{Enabled: true},
	})
	if err != nil {
		slog.Error("failed to initialize default application logs", "error", err)
		return exitUnavailable
	}
	defer func() {
		if closeLogging != nil {
			closeLogging()
		}
	}()
	slog.Info("server starting", "version", config.Version())
	pidPath := paths.PIDFile()
	if earlyConfig.PIDFileEnabled && !cli.IsContainer() {
		if running, pid, err := cli.CheckPIDFile(pidPath); err != nil {
			slog.Error("failed to check server PID file", "error", err)
			return exitUnavailable
		} else if running {
			slog.Error("server is already running", "pid", pid)
			return 1
		}
		if err := cli.WritePIDFile(pidPath); err != nil {
			slog.Error("failed to write server PID file", "error", err)
			return exitUnavailable
		}
		defer func() {
			if err := cli.RemovePIDFile(pidPath); err != nil {
				slog.Error("failed to remove server PID file", "error", err)
			}
		}()
	}
	loaded, err := config.LoadRuntime()
	if err != nil {
		slog.Error("failed to load configuration", "error", err)
		return exitConfig
	}
	cfg := loaded
	if len(runtimeConfigs) > 0 && runtimeConfigs[0] != nil {
		loaded.Arguments = runtimeConfigs[0].Arguments
		loaded.Build = runtimeConfigs[0].Build
		*runtimeConfigs[0] = *loaded
		cfg = runtimeConfigs[0]
	}
	if cfg.Arguments != nil && cfg.Arguments.BaseURLSet {
		cfg.Server.BaseURL = cfg.Arguments.BaseURL
	}
	cli.SetOutputPreferences(cfg.Output.Color, cfg.Output.Emoji)
	if cfg.Server.TLSLetsEncrypt.Enabled && cfg.Server.TLSLetsEncrypt.Challenges == nil {
		cfg.Server.TLSLetsEncrypt.Challenges = ssl.NewChallengeResponders()
	}
	if cfg.Server.TLSLetsEncrypt.Enabled {
		settings := cfg.Server.TLSLetsEncrypt
		manager, managerErr := ssl.NewManager(ssl.ACMEConfig{
			ConfigDir: paths.ConfigDir(), Email: settings.Email, Domains: strings.Split(strings.TrimSpace(cfg.Server.Domain), ","),
			Challenge: settings.Challenge, DNSProvider: settings.DNSProvider, Credentials: settings.DNSCredentials,
			HTTP01Provider:    challengeProvider(settings.Challenges, true),
			TLSALPN01Provider: challengeProvider(settings.Challenges, false),
		})
		if managerErr != nil {
			slog.Error("failed to initialize Let's Encrypt manager", "error", managerErr)
			return exitConfig
		}
		cfg.Server.TLSLetsEncrypt.Manager = manager
	}

	mode.SetAppMode(cfg.Server.Mode)
	mode.FromEnv()
	closeLogging()
	closeLogging, err = setupConfiguredLogging(mode.IsDebugEnabled(), cfg.Server.Logs)
	if err != nil {
		slog.Error("failed to initialize application logs", "error", err)
		return exitUnavailable
	}
	if err := verifyAndBindListeners(&listeners, cfg); err != nil {
		slog.Error("failed to bind server listeners", "error", err)
		return exitUnavailable
	}

	ctx, stop := processsignal.NotifyContext(parent, processsignal.Callbacks{
		ReopenLogs: logReopenSignal,
		DumpStatus: dumpProcessStatus,
	})
	defer stop()
	mailDetectionCtx, cancelMailDetection := context.WithTimeout(ctx, 8*time.Second)
	mailer := server.NewSMTPMailer(cfg.Server.Email)
	detectedEmail, mailDetectionErr := mailer.DetectAndSave(mailDetectionCtx)
	cancelMailDetection()
	if mailDetectionErr != nil {
		slog.Warn("email delivery is unavailable; email-dependent account features are disabled", "error", mailDetectionErr)
	} else {
		cfg.Server.Email = detectedEmail
		cfg.Server.EmailConfigured = true
	}

	db, runtimeServers, handlerSwitch, serverErrCh, err := openDatabaseWithMaintenanceListeners(ctx, cfg, listeners.HTTP, listeners.HTTPS)
	if err != nil {
		if ctx.Err() != nil {
			return exitOK
		}
		slog.Error("database startup could not recover", "error", err)
		return exitUnavailable
	}
	cfg.Cluster.Enabled = config.IsClusterDatabaseDriver(db.GetType())
	defer func() {
		if runtimeServers.ValidationDB != nil {
			if closeErr := runtimeServers.ValidationDB.Close(); closeErr != nil {
				slog.Warn("startup maintenance session database close failed", "error", closeErr)
			}
		}
	}()
	defer func() {
		if err := db.Close(); err != nil {
			slog.Error("failed to close database", "error", err)
		}
	}()

	srv, err := server.New(cfg, db)
	if err != nil {
		slog.Error("failed to initialize server", "error", err)
		return exitSoftware
	}
	warnClusterAPIKeyEnabled(ctx, db, slog.Default())
	operatorTokenForDisclosure := takeOperatorTokenForDisclosure(cfg)
	setupTokenForDisclosure := srv.TakeSetupTokenForConsole()
	restoreRequested := make(chan server.BackupRestoreRequest, 1)
	srv.SetBackupRestoreChannel(restoreRequested)

	hostname, err := os.Hostname()
	if err != nil {
		hostname = "tachyonci"
	}
	restartRequested := make(chan struct{}, 1)
	srv.SetUpdateRestartChannel(restartRequested, startedElevated)
	updateTask := updateCheckHandler(cfg, srv, startedElevated, restartRequested)
	jobs, err := scheduler.NewWithDatabase(db, scheduler.Options{
		NodeID:          fmt.Sprintf("%s-%d", hostname, os.Getpid()),
		ClusterEnabled:  cfg.Cluster.Enabled,
		AllowGlobalTask: srv.IsClusterPrimary,
		Timezone:        cfg.Server.Scheduler.Timezone,
		CatchUpWindow:   cfg.Server.Scheduler.CatchUpWindow,
		Tasks:           schedulerTasksWithUpdate(cfg, db, updateTask, srv),
		RecordFailureAudit: func(ctx context.Context, action string, task scheduler.Task, taskErr error) error {
			auditErr := srv.RecordScheduledTaskFailureAudit(ctx, action, task.Name, taskErr)
			var notificationErr error
			switch task.ID {
			case "backup_daily", "backup_hourly":
				// The backup handler records its dedicated failure notification.
			case "ssl_renewal":
				// The renewal handler records the dedicated failure notification.
			default:
				notificationErr = srv.NotifyAdministrators(ctx, "scheduler_error", "Scheduled task failed", task.Name+": "+taskErr.Error(), "/server/"+cfg.Server.AdminPath+"/scheduler", "scheduler_error", map[string]string{
					"task_name": task.Name, "error": taskErr.Error(),
				})
			}
			return errors.Join(auditErr, notificationErr)
		},
	})
	if err != nil {
		slog.Error("failed to initialize scheduler", "error", err)
		return exitSoftware
	}
	if err := jobs.Start(ctx); err != nil {
		slog.Error("failed to start scheduler", "error", err)
		return exitSoftware
	}
	srv.SetScheduler(jobs)
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := jobs.Close(closeCtx); err != nil {
			slog.Error("scheduler shutdown failed", "error", err)
		}
	}()

	var errCh <-chan error
	if runtimeServers.HTTP != nil {
		errCh = serverErrCh
		handlerSwitch.Replace(srv.HTTPHandler())
		if runtimeServers.ValidationDB != nil {
			if closeErr := runtimeServers.ValidationDB.Close(); closeErr != nil {
				slog.Warn("startup maintenance session database close failed", "error", closeErr)
			}
			runtimeServers.ValidationDB = nil
		}
		srv.AdoptHTTPServer(runtimeServers.HTTP, runtimeServers.HTTPS)
	} else {
		startErrCh := make(chan error, 1)
		errCh = startErrCh
		go func() { startErrCh <- srv.StartWithListeners(listeners.HTTP, listeners.HTTPS) }()
	}
	if updateAttempt != "" {
		if err := waitForLocalReadinessListeners(ctx, cfg, listeners.HTTP, listeners.HTTPS, updateDeadline); err != nil {
			srv.SetShuttingDown(true)
			shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
			if shutdownErr := srv.Shutdown(shutdownCtx); shutdownErr != nil {
				slog.Error("server shutdown after update readiness failure failed", "error", shutdownErr)
			}
			cancel()
			return exitUnavailable
		}
		if err := cli.MarkUpdateReady(updateAttempt); err != nil {
			slog.Error("could not write update readiness marker", "error", err)
			return exitUnavailable
		}
		if staged, found, statusErr := srv.UpdateStatus(ctx); statusErr == nil && found && staged.State == "staged" {
			if notifyErr := srv.NotifyAdministrators(ctx, "update_installed", "Update installed", staged.AvailableVersion, "/server/"+cfg.Server.AdminPath+"/updates", "update_installed", map[string]string{
				"previous_version": staged.CurrentVersion, "new_version": staged.AvailableVersion,
			}); notifyErr != nil {
				slog.Error("update installed notification failed", "error", notifyErr)
			}
		}
	}

	slog.Info("server started",
		"version", config.Version(),
		"commit", config.CommitID(),
		"mode", mode.GetAppModeString(),
		"address", cfg.Server.Host,
		"port", cfg.Server.Port,
		"https_port", cfg.Server.HTTPSPort,
		"tls_enabled", cfg.Server.TLSEnabled,
		"site", config.OfficialSite(),
	)
	startupMailCtx, cancelStartupMail := context.WithTimeout(ctx, 8*time.Second)
	notifyLifecycleEmail(startupMailCtx, cfg, "startup", map[string]string{"version": config.Version(), "mode": mode.GetAppModeString()})
	cancelStartupMail()
	if cfg.Server.HTTPSPort > 0 {
		slog.Info("HTTPS listener active", "address", cfg.Server.Host, "port", cfg.Server.HTTPSPort)
	}
	publicIPCtx, cancelPublicIP := context.WithTimeout(ctx, 10*time.Second)
	if err := publicip.Refresh(publicIPCtx); err != nil {
		slog.Warn("public IP discovery did not return an address", "error", err)
	}
	cancelPublicIP()
	printStartupBanner(cfg, cliCfg.Color, cliCfg.Lang, operatorTokenForDisclosure, setupTokenForDisclosure)
	printSetupTokenNotice(cfg, setupTokenForDisclosure)

	restartForUpdate := false
	var restoreRequest *server.BackupRestoreRequest
	shutdownReason := "signal"
	select {
	case err := <-errCh:
		if err != nil {
			slog.Error("server stopped", "error", err)
			return exitUnavailable
		}
	case <-ctx.Done():
		slog.Info("shutdown signal received")
	case <-restartRequested:
		shutdownReason = "supervisor restart"
		slog.Info("restart requested; shutting down for supervisor restart")
		restartForUpdate = true
	case request := <-restoreRequested:
		shutdownReason = "backup restore"
		if request.Started != nil {
			<-request.Started
		}
		restoreRequest = &request
		slog.Info("verified online backup restore accepted; entering maintenance")
	}
	srv.SetShuttingDown(true)
	shutdownMailCtx, cancelShutdownMail := context.WithTimeout(context.Background(), 8*time.Second)
	notifyLifecycleEmail(shutdownMailCtx, cfg, "shutdown", map[string]string{"reason": shutdownReason, "uptime": time.Since(startedAt).Round(time.Second).String()})
	cancelShutdownMail()
	if restoreRequest == nil {
		select {
		case request := <-restoreRequested:
			if request.Started != nil {
				<-request.Started
			}
			restoreRequest = &request
			slog.Info("verified online backup restore accepted during shutdown; entering maintenance")
		default:
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if restoreRequest != nil {
		if err := jobs.Close(shutdownCtx); err != nil {
			slog.Error("scheduler shutdown before restore failed", "error", err)
			return exitSoftware
		}
	}

	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("graceful shutdown failed", "error", err)
		return exitSoftware
	}
	if restoreRequest != nil {
		if err := db.Close(); err != nil {
			slog.Error("database shutdown before restore failed", "error", err)
			return exitSoftware
		}
		if err := restoreBackupAfterShutdown(cfg, *restoreRequest); err != nil {
			slog.Error("online backup restore failed", "error", err)
			return exitSoftware
		}
		slog.Info("online backup restore completed; restarting through the supervisor", "backup", restoreRequest.BackupFile)
		return exitTempFail
	}

	if restartForUpdate {
		return exitTempFail
	}
	return exitOK
}

func applyEarlyStartupConfig() (config.EarlyStartupConfig, error) {
	peek := config.PeekEarlyStartup()
	if os.Getenv("PORT") == "" && peek.HasPort {
		if err := os.Setenv("PORT", peek.PortValue); err != nil {
			return peek, fmt.Errorf("apply early server.port: %w", err)
		}
	}
	if os.Getenv("LISTEN") == "" && peek.Address != "" {
		if err := os.Setenv("LISTEN", peek.Address); err != nil {
			return peek, fmt.Errorf("apply early server.address: %w", err)
		}
	}
	return peek, nil
}

func waitForLocalReadiness(ctx context.Context, cfg *config.Config, listener net.Listener, deadline time.Time) error {
	return waitForLocalReadinessListeners(ctx, cfg, listener, nil, deadline)
}

func waitForLocalReadinessListeners(ctx context.Context, cfg *config.Config, httpListener, httpsListener net.Listener, deadline time.Time) error {
	listener := httpListener
	useTLS := cfg.Server.TLSEnabled && httpsListener == nil
	if cfg.Server.HTTPSPort > 0 {
		listener = httpsListener
		useTLS = true
	}
	if listener == nil {
		return errors.New("updated server has no bound listener")
	}
	address := listener.Addr().String()
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("resolve bound listener address: %w", err)
	}
	host := strings.TrimSpace(cfg.Server.Host)
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	scheme := "http"
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", address)
	}}
	if useTLS {
		scheme = "https"
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	}
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	defer transport.CloseIdleConnections()
	endpoint := scheme + "://" + net.JoinHostPort(host, port) + "/server/healthz"
	for time.Now().Before(deadline) {
		requestCtx, cancel := context.WithDeadline(ctx, deadline)
		request, requestErr := http.NewRequestWithContext(requestCtx, http.MethodGet, endpoint, nil)
		if requestErr == nil {
			request.Header.Set("Accept", "application/json")
			response, requestErr := client.Do(request)
			if requestErr == nil {
				var health struct {
					Status string `json:"status"`
				}
				decodeErr := json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&health)
				closeErr := response.Body.Close()
				if response.StatusCode == http.StatusOK && decodeErr == nil && closeErr == nil && health.Status != "unhealthy" && health.Status != "maintenance" {
					cancel()
					return nil
				}
			}
		}
		cancel()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return errors.New("updated server did not become locally ready within 60 seconds")
}

func bindEarlyPrivilegedListeners(peek config.EarlyStartupConfig) (boundServerListeners, error) {
	ports := configPortPair(peek.Port, peek.HTTPSPort)
	if value := strings.TrimSpace(os.Getenv("PORT")); value != "" {
		if configuredPorts, err := parseAppPortSetting(value); err == nil {
			ports = configuredPorts
		}
	}
	if (runtime.GOOS == "windows" || os.Geteuid() != 0) || (ports.HTTP >= 1024 && ports.HTTPS >= 1024) {
		return boundServerListeners{}, nil
	}
	address := strings.TrimSpace(os.Getenv("LISTEN"))
	if address == "" {
		address = peek.Address
	}
	if address == "" {
		address = "[::]"
	}
	var listeners boundServerListeners
	var err error
	if ports.HTTP > 0 && ports.HTTP < 1024 {
		listeners.HTTP, err = listenServer(address, ports.HTTP)
		if err != nil {
			return boundServerListeners{}, err
		}
	}
	if ports.HTTPS > 0 && ports.HTTPS < 1024 {
		listeners.HTTPS, err = listenServer(address, ports.HTTPS)
		if err != nil {
			listeners.close()
			return boundServerListeners{}, err
		}
	}
	return listeners, nil
}

type appPortPair struct{ HTTP, HTTPS int }

func configPortPair(httpPort, httpsPort int) appPortPair {
	return appPortPair{HTTP: httpPort, HTTPS: httpsPort}
}

func parseAppPortSetting(value string) (appPortPair, error) {
	parts := strings.Split(value, ",")
	if len(parts) < 1 || len(parts) > 2 {
		return appPortPair{}, errors.New("must be a port or HTTP,HTTPS pair")
	}
	ports := appPortPair{}
	values := []*int{&ports.HTTP, &ports.HTTPS}
	for index, part := range parts {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || port < 1 || port > 65535 {
			return appPortPair{}, fmt.Errorf("port %q must be between 1 and 65535", part)
		}
		*values[index] = port
	}
	if len(parts) == 2 && ports.HTTP == ports.HTTPS {
		return appPortPair{}, errors.New("HTTP and HTTPS ports must be different")
	}
	return ports, nil
}

func verifyAndBindListeners(listeners *boundServerListeners, cfg *config.Config) error {
	verify := func(listener net.Listener, expected int) error {
		if listener == nil {
			return nil
		}
		tcp, ok := listener.Addr().(*net.TCPAddr)
		if !ok || tcp.Port != expected {
			return fmt.Errorf("early listener does not match configured port %d", expected)
		}
		return nil
	}
	if err := verify(listeners.HTTP, cfg.Server.Port); err != nil {
		return err
	}
	if cfg.Server.HTTPSPort > 0 {
		if err := verify(listeners.HTTPS, cfg.Server.HTTPSPort); err != nil {
			return err
		}
	} else if listeners.HTTPS != nil {
		return errors.New("unexpected early HTTPS listener")
	}
	bind := func(port int, destination *net.Listener) error {
		if *destination != nil || port == 0 {
			return nil
		}
		if runtime.GOOS != "windows" && os.Geteuid() != 0 && port < 1024 {
			return fmt.Errorf("unprivileged server cannot bind a port below 1024: %d", port)
		}
		listener, err := listenServer(cfg.Server.Host, port)
		if err == nil {
			*destination = listener
		}
		return err
	}
	if err := bind(cfg.Server.Port, &listeners.HTTP); err != nil {
		return err
	}
	return bind(cfg.Server.HTTPSPort, &listeners.HTTPS)
}

var ipv4FallbackWarning sync.Once

func listenServer(address string, port int) (net.Listener, error) {
	host := strings.Trim(address, "[]")
	listener, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err == nil || host != "::" {
		return listener, err
	}
	ipv4FallbackWarning.Do(func() {
		slog.Warn("IPv6 wildcard listener unavailable; falling back to IPv4 wildcard")
	})
	return net.Listen("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
}

func restoreBackupAfterShutdown(cfg *config.Config, request server.BackupRestoreRequest) error {
	archivePath := filepath.Join(paths.BackupDir(), request.BackupFile)
	encrypted := strings.HasSuffix(request.BackupFile, ".tar.gz.enc")
	var prepareFiles func(map[string][]byte) error
	if encrypted {
		prepareFiles = func(files map[string][]byte) error {
			secrets, err := config.PrepareBackupRestoreSecrets(files["secrets.yml"], request.ScheduledBackupPassword)
			if err != nil {
				return err
			}
			files["secrets.yml"] = secrets
			return nil
		}
	}
	if err := backup.Restore(archivePath, request.Password, backup.Options{
		ConfigDir: paths.ConfigDir(), DataDir: paths.DataDir(), DatabaseDir: paths.DatabaseDir(),
		AppVersion: config.Version(),
		RestoreLimits: backup.RestoreLimits{
			MaxArchiveSize: cfg.Server.Restore.MaxArchiveSize, MaxExpandedSize: cfg.Server.Restore.MaxExpandedSize,
			MaxFiles: cfg.Server.Restore.MaxFiles, MaxPathLength: cfg.Server.Restore.MaxPathLength,
		},
		SecurityKeyManagerFactory: func(appSecrets []backup.AppSecretRecord) (*securitykey.Manager, error) {
			for _, secret := range appSecrets {
				if secret.Name == "installation_secret" {
					return securitykey.NewManagerFromEncodedSecret(paths.ConfigDir(), secret.Value)
				}
			}
			return nil, errors.New("backup application secrets are missing installation_secret")
		},
		AppSecretsRestorer: func(ctx context.Context, data []byte) error {
			var records []database.AppSecretBackupRecord
			if err := json.Unmarshal(data, &records); err != nil {
				return err
			}
			db, err := database.New(ctx, cfg.Database)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			_, err = db.ImportAppSecretsIfEmpty(ctx, records)
			return err
		},
		KeyserverHosts:      cfg.Server.Security.Keyservers,
		PrepareRestoreFiles: prepareFiles,
	}); err != nil {
		return err
	}
	if err := cli.RecordBackupRestore(request.BackupFile, request.ActorID, request.ActorName); err != nil {
		slog.Warn("backup restored but audit event could not be recorded", "error", err)
	}
	return nil
}

func schedulerTasks(cfg *config.Config, db *database.Database) []scheduler.Task {
	return schedulerTasksWithUpdate(cfg, db, nil)
}

var (
	checkScheduledUpdate = cli.CheckForScheduledUpdate
	stageScheduledUpdate = cli.StageUpdate
)

type scheduledTaskDefinition struct {
	name               string
	taskType           string
	skippable          bool
	failureAuditAction string
	handler            func(context.Context) error
}

func schedulerTasksWithUpdate(cfg *config.Config, db *database.Database, updateHandler func(context.Context) error, servers ...*server.Server) []scheduler.Task {
	clusterEnabled := cfg.Cluster.Enabled
	if db != nil {
		clusterEnabled = config.IsClusterDatabaseDriver(db.GetType())
	}
	known := map[string]scheduledTaskDefinition{
		"ssl_renewal": {
			name: "SSL certificate renewal", taskType: "global",
			handler: scheduledFeatureHandler(cfg.Server.TLSEnabled && cfg.Server.TLSLetsEncrypt.Enabled, sslRenewalHandler(cfg, db, servers...)),
		},
		"geoip_update": {
			name: "GeoIP database update", taskType: "global", skippable: true,
			handler: unavailableScheduledIntegration("GeoIP database updates"),
		},
		"blocklist_update": {
			name: "Network blocklist update", taskType: "global", skippable: true,
			handler: scheduledFeatureHandler(cfg.Server.Blocklists.Enabled, unavailableScheduledIntegration("network blocklist updates")),
		},
		"privacy_request_worker": {
			name: "User data request processing", taskType: "global",
			handler: func(ctx context.Context) error {
				if len(servers) == 0 || servers[0] == nil {
					return errors.New("user data request processor is unavailable")
				}
				return servers[0].ScheduledPrivacyRequestWorker(ctx)
			},
		},
		"privacy_request_cleanup": {
			name: "Privacy request and user deletion cleanup", taskType: "global",
			handler: func(ctx context.Context) error {
				if len(servers) == 0 || servers[0] == nil {
					return errors.New("privacy request cleanup is unavailable")
				}
				return servers[0].ScheduledPrivacyRequestCleanup(ctx)
			},
		},
		"healthcheck_self": {
			name: "Self health check", taskType: "local", handler: databasePingHandler(db),
		},
		"health_probe": {
			name: "Core health probes", taskType: "local",
			handler: func(ctx context.Context) error {
				if len(servers) == 0 || servers[0] == nil {
					return errors.New("core health probe server is unavailable")
				}
				return servers[0].ScheduledCoreHealthProbe(ctx)
			},
		},
		"cookie_key_rotation": {
			name: "Cookie signing key rotation", taskType: "global",
			handler: func(ctx context.Context) error {
				if len(servers) == 0 || servers[0] == nil {
					return errors.New("cookie signing key rotation server is unavailable")
				}
				return servers[0].ScheduledCookieKeyRotation(ctx)
			},
		},
		"saml_cert_rotation": {
			name: "SAML SP certificate rotation", taskType: "global",
			handler: func(ctx context.Context) error {
				if len(servers) == 0 || servers[0] == nil {
					return errors.New("SAML certificate rotation server is unavailable")
				}
				return servers[0].ScheduledSAMLKeyRotation(ctx)
			},
		},
		"session_cleanup": {
			name: "Expired session cleanup", taskType: "local", handler: sessionCleanupHandler(db),
		},
		"temp_cleanup": {
			name: "Stale temporary run cleanup", taskType: "local", handler: scheduledTempCleanup,
		},
		"token_cleanup": {
			name: "Expired token cleanup", taskType: "local", handler: tokenCleanupHandler(db),
		},
		"ip_block_cleanup": {
			name: "Expired IP block refresh", taskType: "global",
			handler: func(ctx context.Context) error {
				if len(servers) == 0 || servers[0] == nil {
					return errors.New("IP block repository is unavailable")
				}
				return servers[0].ScheduledIPBlockExpiry(ctx)
			},
		},
		"keyserver_retry": {
			name: "PGP keyserver retry", taskType: "global",
			handler: func(ctx context.Context) error {
				if len(servers) == 0 || servers[0] == nil {
					return errors.New("PGP keyserver retry service is unavailable")
				}
				return servers[0].ScheduledKeyserverRetry(ctx)
			},
		},
		"cve_update": {
			name: "CVE and scanner database update", taskType: "global", skippable: true,
			handler: executor.CVEUpdateHandler(cfg.Server, paths.DataDir()),
		},
		"tor_health": {
			name: "Tor health check", taskType: "local",
			handler: overlayHealthHandler(servers, true),
		},
		"i2p_health": {
			name: "I2P health check", taskType: "local",
			handler: overlayHealthHandler(servers, false),
		},
		"cluster_heartbeat": {
			name: "Cluster node heartbeat", taskType: "local",
			handler: scheduledFeatureHandler(clusterEnabled, func(ctx context.Context) error {
				if len(servers) == 0 || servers[0] == nil {
					return errors.New("cluster node heartbeat server is unavailable")
				}
				return servers[0].ClusterHeartbeat(ctx)
			}),
		},
		"cluster_prune": {
			name: "Cluster node pruning", taskType: "global",
			handler: scheduledFeatureHandler(clusterEnabled, func(ctx context.Context) error {
				if len(servers) == 0 || servers[0] == nil {
					return errors.New("cluster node pruning server is unavailable")
				}
				return servers[0].ScheduledClusterPrune(ctx)
			}),
		},
		"public_ip_refresh": {
			name: "Public IP refresh", taskType: "local", skippable: true,
			handler: func(ctx context.Context) error { return publicip.Refresh(ctx) },
		},
		"disk_check": {
			name: "Disk space check", taskType: "global", skippable: true,
			handler: diskCheckHandler(cfg, db, servers...),
		},
		"database_check": {
			name: "Database connection check", taskType: "local",
			handler: databaseConnectionCheckHandler(cfg, db, servers...),
		},
	}
	if updateHandler != nil {
		known["update_check"] = scheduledTaskDefinition{name: "Update check", taskType: "global", skippable: true, handler: updateHandler}
	} else {
		known["update_check"] = scheduledTaskDefinition{name: "Update check", taskType: "global", skippable: true, handler: unavailableScheduledIntegration("release update checks")}
	}
	if len(servers) > 0 && servers[0] != nil {
		known["security_cleanup"] = scheduledTaskDefinition{name: "Security and audit cleanup", taskType: "global", handler: servers[0].ScheduledSecurityCleanup}
		known["log_rotation"] = scheduledTaskDefinition{name: "Log rotation", taskType: "local", handler: servers[0].ScheduledLogRotation}
		known["geoip_update"] = scheduledTaskDefinition{name: "GeoIP database update", taskType: "global", skippable: true, handler: servers[0].ScheduledGeoIPUpdate}
		known["blocklist_update"] = scheduledTaskDefinition{name: "Network blocklist update", taskType: "global", skippable: true, handler: servers[0].ScheduledBlocklistUpdate}
	} else {
		known["security_cleanup"] = scheduledTaskDefinition{name: "Security and audit cleanup", taskType: "global", handler: unavailableScheduledIntegration("security and audit retention cleanup")}
		known["log_rotation"] = scheduledTaskDefinition{name: "Log rotation", taskType: "local", handler: unavailableScheduledIntegration("configured log rotation")}
	}
	known["backup_daily"] = scheduledTaskDefinition{name: "Daily backup", taskType: "local", skippable: true, failureAuditAction: "backup.failed", handler: dailyBackupHandler(cfg, db, servers...)}
	known["backup_hourly"] = scheduledTaskDefinition{name: "Hourly backup", taskType: "local", skippable: true, failureAuditAction: "backup.failed", handler: hourlyBackupHandler(cfg, db, servers...)}
	torAvailable := false
	if cfg.Server.Tor.Enabled {
		if _, err := overlaytor.ResolveBinary(cfg.Server.Tor.Binary); err == nil {
			torAvailable = true
		}
	}
	tasks := make([]scheduler.Task, 0, len(known))
	for id, definition := range cfg.Server.Scheduler.Tasks {
		if id == "saml_cert_rotation" && !hasSAMLProvider(cfg.Server.IdentityProviders["saml"]) {
			continue
		}
		if id == "cluster_heartbeat" && !clusterEnabled {
			continue
		}
		if id == "cluster_prune" && !clusterEnabled {
			continue
		}
		if id == "tor_health" && !torAvailable || id == "i2p_health" && !cfg.Server.I2P.Enabled {
			continue
		}
		implementation, ok := known[id]
		if !ok {
			continue
		}
		enabled := definition.Enabled
		if id == "backup_daily" {
			enabled = enabled && cfg.Server.Backup.Enabled
		}
		if id == "backup_hourly" {
			enabled = cfg.Server.Backup.Enabled && (cfg.Server.Backup.HourlyEnabled || enabled)
		}
		tasks = append(tasks, scheduler.Task{
			ID: id, Name: implementation.name, Schedule: definition.Schedule,
			Enabled: enabled, Type: implementation.taskType,
			Skippable: implementation.skippable, RetryOnFail: definition.RetryOnFail,
			RetryDelay: definition.RetryDelay, Timeout: definition.Timeout,
			FailureAuditAction: implementation.failureAuditAction, Run: implementation.handler,
		})
	}
	return tasks
}

func hasSAMLProvider(providers []map[string]any) bool { return len(providers) > 0 }

func sslRenewalHandler(cfg *config.Config, db *database.Database, servers ...*server.Server) func(context.Context) error {
	return func(ctx context.Context) error {
		if cfg == nil || !cfg.Server.TLSEnabled || !cfg.Server.TLSLetsEncrypt.Enabled {
			return nil
		}
		manager := cfg.Server.TLSLetsEncrypt.Manager
		if manager == nil {
			return errors.New("let's encrypt manager is unavailable")
		}
		previous, previousErr := manager.CurrentCertificate()
		if previousErr == nil {
			if err := notifySSLExpiry(ctx, cfg, db, servers, previous); err != nil {
				slog.Warn("SSL expiry notification failed", "error", err)
			}
		}
		renewed, err := manager.RenewIfDue(ctx)
		if err != nil {
			if db != nil {
				_ = db.SetAppSecretValue(ctx, "ssl_last_attempt_at", time.Now().UTC().Format(time.RFC3339))
				_ = db.SetAppSecretValue(ctx, "ssl_last_error_code", scheduledSSLErrorClass(err))
			}
			if len(servers) > 0 && servers[0] != nil {
				certificate, certErr := manager.CurrentCertificate()
				expiresIn, expiryDate := "unknown", "unknown"
				if certErr == nil && certificate.Pair.Leaf != nil {
					expiresIn = strconv.Itoa(max(0, int(time.Until(certificate.Pair.Leaf.NotAfter).Hours()/24)))
					expiryDate = certificate.Pair.Leaf.NotAfter.UTC().Format(time.RFC3339)
				}
				_ = servers[0].NotifyAdministrators(ctx, "ssl_renewal_failed", "SSL renewal failed", err.Error(), "/server/"+cfg.Server.AdminPath+"/ssl", "ssl_renewal_failed", map[string]string{
					"fqdn": cfg.Server.Domain, "error": err.Error(), "expires_in": expiresIn, "expiry_date": expiryDate, "next_retry": "next scheduled renewal",
				})
			}
			return fmt.Errorf("renew app-managed TLS certificate: %w", err)
		}
		if renewed && db != nil {
			_ = db.SetAppSecretValue(ctx, "ssl_last_attempt_at", time.Now().UTC().Format(time.RFC3339))
			_ = db.DeleteAppSecretValue(ctx, "ssl_last_error_code")
			if cfg.Server.TLSLetsEncrypt.Challenge == ssl.ChallengeDNS01 {
				_ = db.SetAppSecretValue(ctx, "dns_validated_at", time.Now().UTC().Format(time.RFC3339))
			}
		}
		if renewed {
			certificate, certErr := manager.CurrentCertificate()
			if certErr == nil && len(servers) > 0 && servers[0] != nil {
				validUntil := "unknown"
				if certificate.Pair.Leaf != nil {
					validUntil = certificate.Pair.Leaf.NotAfter.UTC().Format(time.RFC3339)
				}
				if notifyErr := servers[0].NotifyAdministrators(ctx, "ssl_renewed", "SSL certificate renewed", cfg.Server.Domain, "/server/"+cfg.Server.AdminPath+"/ssl", "ssl_renewed", map[string]string{"fqdn": cfg.Server.Domain, "valid_until": validUntil}); notifyErr != nil {
					slog.Warn("SSL renewal notification failed", "error", notifyErr)
				}
			}
			if db != nil {
				for _, rung := range []int{7, 3, 1} {
					_ = db.DeleteAppSecretValue(ctx, fmt.Sprintf("ssl_expiry_notified_%d", rung))
				}
			}
		}
		return nil
	}
}

func notifySSLExpiry(ctx context.Context, cfg *config.Config, db *database.Database, servers []*server.Server, certificate ssl.Certificate) error {
	if cfg == nil || db == nil || len(servers) == 0 || servers[0] == nil || certificate.Pair.Leaf == nil {
		return nil
	}
	remaining := time.Until(certificate.Pair.Leaf.NotAfter)
	days := int((remaining + 24*time.Hour - time.Nanosecond) / (24 * time.Hour))
	if days < 0 {
		days = 0
	}
	remind, email := sslExpiryReminder(days, cfg.Server.Email.SSLExpiringDays)
	if !remind {
		return nil
	}
	key := fmt.Sprintf("ssl_expiry_notified_%d", days)
	seen, found, err := db.GetAppSecretValue(ctx, key)
	if err != nil {
		return err
	}
	expiry := certificate.Pair.Leaf.NotAfter.UTC().Format(time.RFC3339)
	if found && seen == expiry {
		return nil
	}
	if days == 30 || days == 14 {
		slog.Warn("SSL certificate expiry reminder", "fqdn", cfg.Server.Domain, "expires_in", days, "expiry_date", expiry)
	}
	template := ""
	if email && cfg.Server.Email.EventsSSLExpiring {
		template = "ssl_expiring"
	}
	if err := servers[0].NotifyAdministrators(ctx, "ssl_expiring", "SSL certificate expiring", fmt.Sprintf("%s expires in %d days", cfg.Server.Domain, days), "/server/"+cfg.Server.AdminPath+"/ssl", template, map[string]string{
		"fqdn": cfg.Server.Domain, "expires_in": strconv.Itoa(days), "expiry_date": expiry,
	}); err != nil {
		return err
	}
	return db.SetAppSecretValue(ctx, key, expiry)
}

func sslExpiryReminder(days, largestEmailRung int) (bool, bool) {
	switch days {
	case 30, 14:
		return true, false
	case 7, 3, 1:
		return true, largestEmailRung >= days
	default:
		return false, false
	}
}

func scheduledSSLErrorClass(err error) string {
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "timeout") || strings.Contains(message, "deadline"):
		return "timeout"
	case strings.Contains(message, "dns") || strings.Contains(message, "challenge"):
		return "challenge_failed"
	default:
		return "acme_error"
	}
}

func challengeProvider(responders *ssl.ChallengeResponders, httpChallenge bool) interface {
	Present(context.Context, string, string, string) error
	CleanUp(context.Context, string, string, string) error
} {
	if responders == nil {
		return nil
	}
	if httpChallenge {
		return responders.HTTP01Provider()
	}
	return responders.TLSALPN01Provider()
}

func unavailableScheduledIntegration(name string) func(context.Context) error {
	return func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return fmt.Errorf("scheduled integration is unavailable: %s", name)
	}
}

func databasePingHandler(db *database.Database) func(context.Context) error {
	return func(ctx context.Context) error {
		if db == nil {
			return fmt.Errorf("database is unavailable")
		}
		return db.Ping(ctx)
	}
}

// Session cookies are signed JWTs with bounded expirations, so no server-side
// session rows exist to delete. Cancellation still stops this scheduler task.
func statelessSessionCleanupHandler(ctx context.Context) error {
	return ctx.Err()
}

func sessionCleanupHandler(db *database.Database) func(context.Context) error {
	return func(ctx context.Context) error {
		if err := statelessSessionCleanupHandler(ctx); err != nil {
			return err
		}
		if db == nil {
			return fmt.Errorf("session cleanup database is unavailable")
		}
		return db.CleanupWebhookDeliveries(ctx, time.Now().UTC().Add(-24*time.Hour).Unix())
	}
}

func scheduledFeatureHandler(enabled bool, handler func(context.Context) error) func(context.Context) error {
	if enabled {
		return handler
	}
	return func(ctx context.Context) error { return ctx.Err() }
}

func backupFeatureHandler(enabled bool, handler func(context.Context) error) func(context.Context) error {
	return scheduledFeatureHandler(enabled, handler)
}

func torHealthHandler(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := exec.LookPath("tor"); err != nil {
		return nil
	}
	return unavailableScheduledIntegration("Tor process health management")(ctx)
}

func overlayHealthHandler(servers []*server.Server, tor bool) func(context.Context) error {
	return func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(servers) == 0 || servers[0] == nil {
			return nil
		}
		return servers[0].ScheduledOverlayHealth(ctx, tor)
	}
}

func updateCheckHandler(cfg *config.Config, srv *server.Server, startedElevated bool, restart chan<- struct{}) func(context.Context) error {
	return func(ctx context.Context) error {
		release, err := checkScheduledUpdate(ctx, config.Version(), cfg.Server.Update.Branch, cfg.Server.Update.DeferDays)
		if err != nil {
			return err
		}
		if release == nil {
			return srv.StoreUpdateStatus(ctx, server.UpdateStatus{CurrentVersion: config.Version(), Channel: cfg.Server.Update.Branch, State: "up_to_date"})
		}
		status := server.UpdateStatus{
			CurrentVersion: config.Version(), AvailableVersion: release.TagName,
			Channel: cfg.Server.Update.Branch, PublishedAt: release.PublishedAt, State: "available",
		}
		if !cfg.Server.Update.AutoInstall {
			if err := srv.StoreUpdateStatus(ctx, status); err != nil {
				return err
			}
			return srv.RecordUpdateAudit(ctx, "update.available", release.TagName, true, "")
		}
		if !startedElevated || runtime.GOOS == "windows" {
			status.State = "install_skipped"
			status.ManualCommand = "tachyonci --update yes"
			if runtime.GOOS != "windows" {
				status.ManualCommand = "sudo tachyonci --update yes"
			}
			if err := srv.StoreUpdateStatus(ctx, status); err != nil {
				return err
			}
			return srv.RecordUpdateAudit(ctx, "update.install_skipped", release.TagName, false, "reason=not_elevated")
		}
		if cfg.Cluster.Enabled {
			status.ManualCommand = "tachyonci --update yes"
			if err := srv.StoreUpdateStatus(ctx, status); err != nil {
				return err
			}
			return srv.RecordUpdateAudit(ctx, "update.install_skipped", release.TagName, false, "reason=cluster_rollout_required")
		}
		if _, err := stageScheduledUpdate(ctx, *release); err != nil {
			status.State = "failed"
			if saveErr := srv.StoreUpdateStatus(ctx, status); saveErr != nil {
				return fmt.Errorf("stage update: %w (save update status: %v)", err, saveErr)
			}
			_ = srv.RecordUpdateAudit(ctx, "update.failed", release.TagName, false, "")
			return err
		}
		status.State = "staged"
		if err := srv.StoreUpdateStatus(ctx, status); err != nil {
			return err
		}
		if err := srv.RecordUpdateAudit(ctx, "update.staged", release.TagName, true, ""); err != nil {
			return err
		}
		select {
		case restart <- struct{}{}:
		default:
		}
		return nil
	}
}

func dailyBackupHandler(cfg *config.Config, db *database.Database, servers ...*server.Server) func(context.Context) error {
	return func(ctx context.Context) error {
		if cfg.Server.Backup.EncryptionEnabled && cfg.Server.Backup.Password == "" {
			return fmt.Errorf("backup encryption is enabled but no backup password is configured")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		options, err := backupOptions(cfg, db)
		if err != nil {
			return err
		}
		configureScheduledBackupOptions(&options, cfg, servers)
		options.Context = ctx
		filename, _, err := backup.CreateDaily(options)
		if err != nil {
			if len(servers) > 0 && servers[0] != nil {
				_ = servers[0].NotifyAdministrators(ctx, "backup_failed", "Backup failed", err.Error(), "/server/"+cfg.Server.AdminPath+"/backup", "backup_failed", map[string]string{"error": err.Error()})
			}
			return err
		}
		if filename != "" && len(servers) > 0 && servers[0] != nil {
			info, statErr := os.Stat(filename)
			if statErr == nil {
				_ = servers[0].NotifyAdministrators(ctx, "backup_complete", "Backup complete", filepath.Base(filename), "/server/"+cfg.Server.AdminPath+"/backup", "backup_complete", map[string]string{"filename": filepath.Base(filename), "size": fmt.Sprintf("%d bytes", info.Size())})
			}
		}
		return err
	}
}

func hourlyBackupHandler(cfg *config.Config, db *database.Database, servers ...*server.Server) func(context.Context) error {
	return func(ctx context.Context) error {
		if cfg.Server.Backup.EncryptionEnabled && cfg.Server.Backup.Password == "" {
			return fmt.Errorf("backup encryption is enabled but no backup password is configured")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		options, err := backupOptions(cfg, db)
		if err != nil {
			return err
		}
		configureScheduledBackupOptions(&options, cfg, servers)
		options.Context = ctx
		filename, err := backup.CreateHourly(options)
		if err != nil {
			if len(servers) > 0 && servers[0] != nil {
				_ = servers[0].NotifyAdministrators(ctx, "backup_failed", "Backup failed", err.Error(), "/server/"+cfg.Server.AdminPath+"/backup", "backup_failed", map[string]string{"error": err.Error()})
			}
			return err
		}
		if filename != "" && len(servers) > 0 && servers[0] != nil {
			info, statErr := os.Stat(filename)
			if statErr == nil {
				_ = servers[0].NotifyAdministrators(ctx, "backup_complete", "Backup complete", filepath.Base(filename), "/server/"+cfg.Server.AdminPath+"/backup", "backup_complete", map[string]string{"filename": filepath.Base(filename), "size": fmt.Sprintf("%d bytes", info.Size())})
			}
		}
		return err
	}
}

func configureScheduledBackupOptions(options *backup.Options, cfg *config.Config, servers []*server.Server) {
	if options == nil || cfg == nil {
		return
	}
	options.DiskThreshold = cfg.Server.Maintenance.DiskThreshold
	options.CheckDiskSpace = true
	if len(servers) == 0 || servers[0] == nil {
		return
	}
	options.Audit = servers[0].RecordBackupAudit
}

var scheduledBackupFilesystemSpace = backup.VolumeSpace

func backupOptions(cfg *config.Config, databases ...*database.Database) (backup.Options, error) {
	volumeBytes, err := backup.VolumeBytes(paths.BackupDir())
	if err != nil {
		return backup.Options{}, fmt.Errorf("determine backup filesystem capacity: %w", err)
	}
	retention := cfg.Server.Backup.Retention
	options := backup.Options{
		ConfigDir: paths.ConfigDir(), DataDir: paths.DataDir(),
		DatabaseDir: paths.DatabaseDir(), BackupDir: paths.BackupDir(),
		AppVersion: config.Version(), Driver: cfg.Database.Type,
		Password: cfg.Server.Backup.Password, IncludeSSL: true, IncludeData: true,
		MaxBackups: retention.MaxBackups, KeepWeekly: retention.KeepWeekly,
		KeepMonthly: retention.KeepMonthly, KeepYearly: retention.KeepYearly,
		MaxTotalSize: retention.MaxTotalSize, BackupVolumeBytes: volumeBytes,
		FilesystemSpace: scheduledBackupFilesystemSpace,
	}
	if len(databases) > 0 && databases[0] != nil && databases[0].SQLiteStoresAvailable() {
		options.SQLiteSnapshot = databases[0].SnapshotSQLite
	}
	if len(databases) > 0 && databases[0] != nil {
		options.AppSecretsProvider = databases[0].ExportAppSecretsJSON
		installationSecret, _, err := databases[0].GetOrCreateAppSecret(context.Background(), "installation_secret", 32)
		if err != nil {
			return backup.Options{}, fmt.Errorf("load installation secret for backup: %w", err)
		}
		keyManager, err := securitykey.NewManager(paths.ConfigDir(), installationSecret)
		if err != nil {
			return backup.Options{}, fmt.Errorf("initialize security key backup: %w", err)
		}
		options.SecurityKeyManager = keyManager
		options.KeyserverHosts = append([]string(nil), cfg.Server.Security.Keyservers...)
	}
	return options, nil
}

func diskCheckHandler(cfg *config.Config, db *database.Database, servers ...*server.Server) func(context.Context) error {
	return func(ctx context.Context) error {
		if cfg == nil || db == nil || len(servers) == 0 || servers[0] == nil {
			return errors.New("disk notification dependencies are unavailable")
		}
		policy := cfg.Server.DiskLowNotification
		if !policy.Enabled {
			return ctx.Err()
		}
		seenVolumes := make(map[string]struct{}, 3)
		for _, directory := range []string{paths.DataDir(), paths.LogDir(), paths.BackupDir()} {
			if err := ctx.Err(); err != nil {
				return err
			}
			volumeID, err := backup.VolumeID(directory)
			if err != nil {
				return err
			}
			if _, seen := seenVolumes[volumeID]; seen {
				continue
			}
			seenVolumes[volumeID] = struct{}{}
			total, available, err := backup.VolumeSpace(directory)
			if err != nil {
				return err
			}
			if total <= 0 || available < 0 || available > total {
				return fmt.Errorf("invalid filesystem capacity for %s", directory)
			}
			usedPercent := int((total - available) * 100 / total)
			hash := sha256.Sum256([]byte(volumeID))
			stateKey := "disk_low_last_notified_" + hex.EncodeToString(hash[:12])
			if usedPercent < policy.ThresholdPercent-5 {
				if _, found, stateErr := db.GetAppSecretValue(ctx, stateKey); stateErr != nil {
					return stateErr
				} else if found {
					if err := db.DeleteAppSecretValue(ctx, stateKey); err != nil {
						return err
					}
					slog.Info("Disk space recovered", "path", directory)
				}
				continue
			}
			if usedPercent < policy.ThresholdPercent {
				continue
			}
			last, found, err := db.GetAppSecretValue(ctx, stateKey)
			if err != nil {
				return err
			}
			if found {
				lastAt, parseErr := time.Parse(time.RFC3339Nano, last)
				if parseErr == nil && time.Since(lastAt) < policy.Repeat {
					continue
				}
			}
			free := formatNotificationBytes(available)
			variables := map[string]string{
				"path": directory, "used_percent": strconv.Itoa(usedPercent),
				"free": free, "threshold_percent": strconv.Itoa(policy.ThresholdPercent),
			}
			if err := servers[0].NotifyAdministrators(ctx, "disk_low", "Disk space low", fmt.Sprintf("%s is %d%% used", directory, usedPercent), "/server/"+cfg.Server.AdminPath+"/backup", "disk_low", variables); err != nil {
				return err
			}
			if err := db.SetAppSecretValue(ctx, stateKey, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				return err
			}
		}
		return nil
	}
}

func formatNotificationBytes(value int64) string {
	const unit = 1024
	if value < unit {
		return fmt.Sprintf("%d B", value)
	}
	amount := float64(value)
	units := []string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	for _, suffix := range units {
		amount /= unit
		if amount < unit || suffix == units[len(units)-1] {
			return fmt.Sprintf("%.1f %s", amount, suffix)
		}
	}
	return fmt.Sprintf("%d B", value)
}

type databaseNotificationState struct {
	Failures     int       `json:"failures"`
	Since        time.Time `json:"since"`
	LastNotified time.Time `json:"last_notified,omitempty"`
}

func databaseConnectionCheckHandler(cfg *config.Config, db *database.Database, servers ...*server.Server) func(context.Context) error {
	return func(ctx context.Context) error {
		if cfg == nil || db == nil || len(servers) == 0 || servers[0] == nil {
			return errors.New("database notification dependencies are unavailable")
		}
		policy := cfg.Server.DatabaseErrorNotification
		if !policy.Enabled {
			return ctx.Err()
		}
		const stateKey = "database_error_notification_state"
		stateText, found, err := db.GetAppSecretValue(ctx, stateKey)
		if err != nil {
			return err
		}
		var state databaseNotificationState
		if found {
			if err := json.Unmarshal([]byte(stateText), &state); err != nil {
				return fmt.Errorf("read database notification state: %w", err)
			}
		}
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		probeErr := db.Ping(probeCtx)
		cancel()
		if probeErr == nil {
			if found {
				slog.Info("Database connection recovered")
				return db.DeleteAppSecretValue(ctx, stateKey)
			}
			return nil
		}
		now := time.Now().UTC()
		if state.Failures == 0 {
			state.Since = now
		}
		state.Failures++
		if state.Failures >= policy.Failures && (state.LastNotified.IsZero() || now.Sub(state.LastNotified) >= policy.Repeat) {
			errorText := server.SanitizeDatabaseNotificationError(probeErr)
			if err := servers[0].NotifyDatabaseDegraded(ctx, state.Since, probeErr); err != nil {
				return err
			}
			state.LastNotified = now
			slog.Error("Database connection problem", "error", errorText, "since", state.Since)
		}
		encoded, err := json.Marshal(state)
		if err != nil {
			return err
		}
		return db.SetAppSecretValue(ctx, stateKey, string(encoded))
	}
}

func tokenCleanupHandler(db *database.Database) func(context.Context) error {
	return func(ctx context.Context) error {
		if db == nil {
			return fmt.Errorf("database is unavailable")
		}
		if err := writeTable(ctx, db, "tokens", "DELETE FROM tokens WHERE expires_at IS NOT NULL AND expires_at <= ?", time.Now().Unix()); err != nil {
			return fmt.Errorf("remove expired API tokens: %w", err)
		}
		if isSharedDatabase(db.GetType()) {
			if err := writeTable(ctx, db, "cluster_join_tokens", "DELETE FROM cluster_join_tokens WHERE used_at IS NOT NULL OR expires_at <= ?", time.Now()); err != nil {
				return fmt.Errorf("remove used or expired cluster join tokens: %w", err)
			}
		}
		if err := writeTable(ctx, db, "captcha_challenges", "DELETE FROM captcha_challenges WHERE expires_at <= ?", time.Now()); err != nil {
			return fmt.Errorf("remove expired captcha challenges: %w", err)
		}
		return nil
	}
}

func writeTable(ctx context.Context, db *database.Database, table, query string, args ...any) error {
	return db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
		resolved, err := database.ResolveSQLTableNames(db.GetType(), query)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, database.BindSQLPlaceholders(db.GetType(), resolved), args...)
		return err
	})
}

func isSharedDatabase(dialect string) bool {
	switch strings.ToLower(strings.TrimSpace(dialect)) {
	case "postgres", "postgresql", "mysql", "mariadb", "mssql", "sqlserver":
		return true
	default:
		return false
	}
}

type maintenanceServers struct {
	HTTP         *http.Server
	HTTPS        *http.Server
	ValidationDB *database.Database
}

func openDatabaseWithMaintenance(ctx context.Context, cfg *config.Config, listener net.Listener) (*database.Database, *http.Server, *server.HandlerSwitch, <-chan error, error) {
	db, servers, switcher, errCh, err := openDatabaseWithMaintenanceListeners(ctx, cfg, listener, nil)
	return db, servers.HTTP, switcher, errCh, err
}

func openDatabaseWithMaintenanceListeners(ctx context.Context, cfg *config.Config, httpListener, httpsListener net.Listener) (*database.Database, maintenanceServers, *server.HandlerSwitch, <-chan error, error) {
	db, err := database.New(database.WithMFAMigrationEncryptionKey(ctx, cfg.EncryptionKey), cfg.Database)
	if err == nil {
		if recovered, markerErr := takeMaintenanceMarker(); markerErr != nil {
			slog.Error("could not clear startup maintenance marker", "error", markerErr)
		} else if recovered {
			recoveredAt := time.Now().UTC()
			maintenanceEvent(cfg, "server.maintenance_exited", "reason=operator_restart", true)
			notifyMaintenanceRecovered(ctx, cfg, recoveredAt, "healthy", "operator_restart")
		}
		return db, maintenanceServers{}, nil, nil, nil
	}
	slog.Error("failed to open database; entering maintenance mode", "error", err)
	maintenanceSince := time.Now().UTC()
	maintenanceHandler, handlerErr := server.NewStartupMaintenanceHandler(cfg)
	if handlerErr != nil {
		return nil, maintenanceServers{}, nil, nil, fmt.Errorf("initialize startup maintenance handler: %w", handlerErr)
	}
	validationDB, usersDatabaseAvailable, validationErr := database.OpenMaintenanceSessionDatabase(ctx, cfg.Database)
	var sessionVerifier func(*http.Request) (*admin.Account, error)
	if validationErr != nil {
		slog.Warn("startup maintenance administrator session verification is unavailable", "error", validationErr)
	} else if usersDatabaseAvailable && validationDB != nil {
		sessionManager, managerErr := admin.NewSessionManager(cfg.EncryptionKey)
		if managerErr == nil {
			sessionManager.SetDatabase(validationDB)
			sessionManager.SetSessionLifetime(cfg.Server.Session.Admin.MaxAge, cfg.Server.Session.Admin.IdleTimeout, false)
			service := admin.NewService(validationDB, nil, admin.NewSetupTokenStore(paths.ConfigDir()))
			middleware := admin.NewMiddleware(service, sessionManager)
			sessionVerifier = middleware.SessionFromRequestReadOnly
		} else {
			slog.Warn("startup maintenance administrator session verifier could not be initialized", "error", managerErr)
		}
	}
	maintenanceHandler.SetSessionAccess(usersDatabaseAvailable, sessionVerifier)
	backupDirectory := paths.BackupDir()
	if markerErr := writeMaintenanceMarker(); markerErr != nil {
		slog.Error("could not persist startup maintenance state", "error", markerErr)
	}
	maintenanceEvent(cfg, "server.maintenance_entered", "reason=database_connection", true)
	freed, cleanupErr := cleanupDiskPressure(cfg, backupDirectory, time.Now())
	if cleanupErr != nil {
		slog.Warn("maintenance disk-pressure cleanup was incomplete", "error", cleanupErr)
	}
	if freed > 0 {
		slog.Info("maintenance disk-pressure cleanup freed space", "bytes", freed)
		maintenanceEvent(cfg, "server.disk_pressure_cleanup", fmt.Sprintf("reason=database_connection freed_bytes=%d", freed), true)
	}
	if cfg.Server.Maintenance.NotifyOnEnter {
		notifyMaintenanceOperator(ctx, cfg, "maintenance_entered", map[string]string{
			"reason": "database_connection", "since": maintenanceSince.Format(time.RFC3339),
		})
	}
	runtimeHTTP, runtimeHTTPS, handlerSwitch, serverErrCh, serveErr := server.StartRuntimeHTTPServers(cfg, httpListener, httpsListener, maintenanceHandler)
	if serveErr != nil {
		return nil, maintenanceServers{}, nil, nil, fmt.Errorf("start startup maintenance listener: %w", serveErr)
	}
	handedOff := false
	defer func() {
		if handedOff {
			return
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if shutdownErr := runtimeHTTP.Shutdown(shutdownCtx); shutdownErr != nil {
			slog.Warn("startup maintenance HTTP shutdown failed", "error", shutdownErr)
			_ = runtimeHTTP.Close()
		}
		if runtimeHTTPS != nil {
			if shutdownErr := runtimeHTTPS.Shutdown(shutdownCtx); shutdownErr != nil {
				slog.Warn("startup maintenance HTTPS shutdown failed", "error", shutdownErr)
				_ = runtimeHTTPS.Close()
			}
		}
		if validationDB != nil {
			if closeErr := validationDB.Close(); closeErr != nil {
				slog.Warn("startup maintenance session database close failed", "error", closeErr)
			}
		}
	}()
	interval := cfg.Server.Maintenance.RetryInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	attempts := 0
	next := time.Now().Add(interval)
	maintenanceHandler.ScheduleRetry(next)
	slog.Warn("database recovery retries scheduled", "interval", interval)
	for {
		timer := time.NewTimer(time.Until(next))
		select {
		case serveErr := <-serverErrCh:
			timer.Stop()
			if serveErr == nil || errors.Is(serveErr, http.ErrServerClosed) {
				return nil, maintenanceServers{}, nil, nil, fmt.Errorf("maintenance HTTP server stopped before database recovery")
			}
			return nil, maintenanceServers{}, nil, nil, fmt.Errorf("maintenance HTTP server failed: %w", serveErr)
		case <-ctx.Done():
			timer.Stop()
			return nil, maintenanceServers{}, nil, nil, ctx.Err()
		case <-timer.C:
		}
		attemptedAt := time.Now().UTC()
		db, err = database.New(database.WithMFAMigrationEncryptionKey(ctx, cfg.EncryptionKey), cfg.Database)
		if err == nil {
			slog.Info("database connection recovered; leaving startup maintenance mode", "attempts", attempts)
			if _, markerErr := takeMaintenanceMarker(); markerErr != nil {
				slog.Error("could not clear startup maintenance marker", "error", markerErr)
			}
			maintenanceEvent(cfg, "server.maintenance_exited", fmt.Sprintf("reason=database_connection attempts=%d", attempts), true)
			if cfg.Server.Maintenance.NotifyOnExit {
				notifyMaintenanceRecovered(ctx, cfg, time.Now().UTC(), "healthy", "self_healing")
			}
			handedOff = true
			return db, maintenanceServers{HTTP: runtimeHTTP, HTTPS: runtimeHTTPS, ValidationDB: validationDB}, handlerSwitch, serverErrCh, nil
		}
		attempts++
		freed, cleanupErr := cleanupDiskPressure(cfg, backupDirectory, time.Now())
		if cleanupErr != nil {
			slog.Warn("maintenance disk-pressure cleanup was incomplete", "error", cleanupErr)
		}
		if freed > 0 {
			slog.Info("maintenance disk-pressure cleanup freed space", "bytes", freed)
			maintenanceEvent(cfg, "server.disk_pressure_cleanup", fmt.Sprintf("reason=database_connection freed_bytes=%d", freed), true)
		}
		exhausted := cfg.Server.Maintenance.MaxAttempts > 0 && attempts >= cfg.Server.Maintenance.MaxAttempts
		if exhausted {
			maintenanceHandler.RecordRetry(attempts, attemptedAt, nil, true)
			slog.Error("database self-healing attempts exhausted; operator restart is required", "attempts", attempts, "reason", "database_connection")
			maintenanceEvent(cfg, "server.self_healing_exhausted", fmt.Sprintf("reason=database_connection attempts=%d", attempts), false)
			notifyMaintenanceOperator(ctx, cfg, "self_healing_exhausted", map[string]string{
				"reason": "database_connection", "attempts": fmt.Sprint(attempts), "since": maintenanceSince.Format(time.RFC3339),
			})
			for {
				select {
				case serveErr := <-serverErrCh:
					if serveErr == nil || errors.Is(serveErr, http.ErrServerClosed) {
						return nil, maintenanceServers{}, nil, nil, fmt.Errorf("maintenance HTTP server stopped while recovery was exhausted")
					}
					return nil, maintenanceServers{}, nil, nil, fmt.Errorf("maintenance HTTP server failed: %w", serveErr)
				case <-ctx.Done():
					return nil, maintenanceServers{}, nil, nil, ctx.Err()
				}
			}
		}
		next = time.Now().Add(interval)
		maintenanceHandler.RecordRetry(attempts, attemptedAt, &next, false)
		slog.Warn("database recovery attempt failed", "attempts", attempts, "next_attempt", next, "error", err)
	}
}

// setupLogging installs the structured JSON logger used across the project.
func setupLogging(debug bool) {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}

	handler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})
	slog.SetDefault(slog.New(handler))
}

// reportError prints a command error and maps it to an exit code.
func reportError(err error) int {
	if err == nil {
		return exitOK
	}

	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	if hint := cli.UsageHint(cli.BinaryName(), err); hint != "" {
		fmt.Fprintln(os.Stderr, hint)
	}
	return cli.ExitCode(err)
}
