package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/backup"
	"github.com/webappsgo/tachyonci/src/cli"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/mode"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/scheduler"
	"github.com/webappsgo/tachyonci/src/server"
	serverbanner "github.com/webappsgo/tachyonci/src/server/banner"
)

func mainTempDir(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.TempDir(), paths.ProjectOrg)
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, paths.InternalName+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func childTestCoverage(t *testing.T) ([]string, string) {
	t.Helper()
	var coverageArg, directory string
	for _, arg := range os.Args[1:] {
		if !strings.HasPrefix(arg, "-test.gocoverdir=") {
			continue
		}
		coverageArg = arg
		directory = strings.TrimPrefix(arg, "-test.gocoverdir=")
	}
	if coverageArg != "" {
		tempRoot, err := filepath.Abs(os.TempDir())
		if err != nil {
			t.Fatalf("resolve test temp root: %v", err)
		}
		coverageDir, err := filepath.Abs(directory)
		if err != nil {
			t.Fatalf("resolve coverage directory: %v", err)
		}
		relative, err := filepath.Rel(tempRoot, coverageDir)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			t.Fatalf("coverage directory %s must be beneath test temp root %s", coverageDir, tempRoot)
		}
		for parent := filepath.Dir(coverageDir); ; parent = filepath.Dir(parent) {
			mode := os.FileMode(0o711)
			if parent == tempRoot {
				mode = 0o777
			}
			if err := os.Chmod(parent, mode); err != nil {
				t.Fatalf("allow service identity to traverse coverage directory: %v", err)
			}
			if parent == tempRoot {
				break
			}
		}
		if err := os.Chmod(directory, 0o777); err != nil {
			t.Fatalf("allow service identity to write coverage data: %v", err)
		}
		return []string{coverageArg}, directory
	}
	if testing.CoverMode() == "" {
		return nil, ""
	}
	directory, err := os.MkdirTemp(os.TempDir(), "tachyonci-child-coverage-")
	if err != nil {
		t.Fatalf("create child coverage directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if err := os.Chmod(directory, 0o777); err != nil {
		t.Fatalf("allow service identity to write coverage data: %v", err)
	}
	return []string{"-test.gocoverdir=" + directory}, directory
}

func allowCoverageFlushAfterPrivilegeDrop(t *testing.T) {
	t.Helper()
	for _, arg := range os.Args[1:] {
		if !strings.HasPrefix(arg, "-test.gocoverdir=") {
			continue
		}
		directory := strings.TrimPrefix(arg, "-test.gocoverdir=")
		entries, err := os.ReadDir(directory)
		if err != nil {
			t.Fatalf("read child coverage directory: %v", err)
		}
		for _, entry := range entries {
			if entry.IsDir() || (!strings.HasPrefix(entry.Name(), "covmeta.") && !strings.HasPrefix(entry.Name(), "covcounters.")) {
				continue
			}
			if err := os.Chmod(filepath.Join(directory, entry.Name()), 0o666); err != nil {
				t.Fatalf("allow service identity to flush coverage file %s: %v", entry.Name(), err)
			}
		}
		return
	}
}

func TestApplyEarlyStartupConfigUsesConfigValuesOnlyWhenEnvironmentIsUnset(t *testing.T) {
	root := mainTempDir(t)
	configDir := filepath.Join(root, "config")
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("PORT", "")
	t.Setenv("LISTEN", "")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 64421\n  address: 127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  port: 64422\n  address: 127.0.0.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	peek, err := applyEarlyStartupConfig()
	if err != nil {
		t.Fatalf("applyEarlyStartupConfig() error = %v", err)
	}
	if !peek.HasPort || peek.Port != 64421 || peek.Address != "127.0.0.1" {
		t.Fatalf("early startup peek = %+v, want server.yml listener values", peek)
	}
	if got := os.Getenv("PORT"); got != "64421" {
		t.Fatalf("PORT = %q, want server.yml value", got)
	}
	if got := os.Getenv("LISTEN"); got != "127.0.0.1" {
		t.Fatalf("LISTEN = %q, want server.yml value", got)
	}
	t.Setenv("PORT", "64423")
	t.Setenv("LISTEN", "127.0.0.3")
	if _, err := applyEarlyStartupConfig(); err != nil {
		t.Fatalf("applyEarlyStartupConfig() with environment overrides error = %v", err)
	}
	if got := os.Getenv("PORT"); got != "64423" {
		t.Fatalf("environment PORT override = %q, want 64423", got)
	}
	if got := os.Getenv("LISTEN"); got != "127.0.0.3" {
		t.Fatalf("environment LISTEN override = %q, want 127.0.0.3", got)
	}
}

func TestApplyEarlyStartupConfigPreservesDualPortPair(t *testing.T) {
	root := mainTempDir(t)
	configDir := filepath.Join(root, "config")
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("PORT", "")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 8080,8443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	peek, err := applyEarlyStartupConfig()
	if err != nil {
		t.Fatalf("applyEarlyStartupConfig() error = %v", err)
	}
	if !peek.HasPort || peek.Port != 8080 || peek.HTTPSPort != 8443 || peek.PortValue != "8080,8443" {
		t.Fatalf("early startup port pair = %+v", peek)
	}
	if got := os.Getenv("PORT"); got != "8080,8443" {
		t.Fatalf("PORT = %q, want dual listener pair", got)
	}
}

func TestParseAppPortSettingValidatesDualListenerPair(t *testing.T) {
	for _, test := range []struct {
		value string
		want  appPortPair
		bad   bool
	}{
		{value: "8080", want: appPortPair{HTTP: 8080}},
		{value: "8080,8443", want: appPortPair{HTTP: 8080, HTTPS: 8443}},
		{value: "8080,8080", bad: true},
		{value: "8080,8443,9443", bad: true},
		{value: "0,8443", bad: true},
	} {
		got, err := parseAppPortSetting(test.value)
		if test.bad {
			if err == nil {
				t.Errorf("parseAppPortSetting(%q) = %+v, want error", test.value, got)
			}
			continue
		}
		if err != nil || got != test.want {
			t.Errorf("parseAppPortSetting(%q) = (%+v, %v), want %+v", test.value, got, err, test.want)
		}
	}
}

func TestVerifyAndBindListenersBindsBothConfiguredPorts(t *testing.T) {
	reserve := func() int {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
		return port
	}
	ports := appPortPair{HTTP: reserve(), HTTPS: reserve()}
	listeners := boundServerListeners{}
	cfg := &config.Config{Server: config.ServerSettings{Host: "127.0.0.1", Port: ports.HTTP, HTTPSPort: ports.HTTPS}}
	if err := verifyAndBindListeners(&listeners, cfg); err != nil {
		t.Fatalf("verifyAndBindListeners() error = %v", err)
	}
	defer listeners.close()
	if listeners.HTTP == nil || listeners.HTTPS == nil {
		t.Fatalf("bound listeners = %+v, want both sockets", listeners)
	}
	if got := listeners.HTTP.Addr().(*net.TCPAddr).Port; got != ports.HTTP {
		t.Errorf("HTTP listener port = %d, want %d", got, ports.HTTP)
	}
	if got := listeners.HTTPS.Addr().(*net.TCPAddr).Port; got != ports.HTTPS {
		t.Errorf("HTTPS listener port = %d, want %d", got, ports.HTTPS)
	}
}

func TestRestoreBackupAfterShutdownRestoresFilesAndRecordsAudit(t *testing.T) {
	root := mainTempDir(t)
	for name, path := range map[string]string{
		"CONFIG_DIR": filepath.Join(root, "config"), "DATA_DIR": filepath.Join(root, "data"),
		"CACHE_DIR": filepath.Join(root, "cache"), "LOG_DIR": filepath.Join(root, "logs"),
		"BACKUP_DIR": filepath.Join(root, "backups"), "DATABASE_DIR": filepath.Join(root, "database"),
	} {
		t.Setenv(name, path)
	}
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("DATABASE_URL", filepath.Join(root, "database", "server.db"))
	if _, err := config.LoadRuntime(); err != nil {
		t.Fatalf("load test configuration: %v", err)
	}
	fixturePath := filepath.Join(paths.DataDir(), "restore-fixture.txt")
	if err := os.MkdirAll(paths.DataDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixturePath, []byte("before restore"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(root, "database", "server.db"), MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	archive, createErr := backup.Create(backup.Options{
		ConfigDir: paths.ConfigDir(), DataDir: paths.DataDir(), DatabaseDir: paths.DatabaseDir(), BackupDir: paths.BackupDir(),
		Filename: "restore-fixture.tar.gz.enc", Password: "archive-only-password", IncludeData: true, IncludeSSL: true,
		SQLiteSnapshot: db.SnapshotSQLite,
	})
	closeErr := db.Close()
	if createErr != nil {
		t.Fatalf("create restore fixture: %v", createErr)
	}
	if closeErr != nil {
		t.Fatalf("close database after creating restore fixture: %v", closeErr)
	}
	if err := os.WriteFile(fixturePath, []byte("after backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	request := server.BackupRestoreRequest{
		BackupFile: filepath.Base(archive), Password: "archive-only-password",
		ScheduledBackupPassword: "new-scheduled-password", ActorID: 12, ActorName: "restore-operator",
	}
	if err := restoreBackupAfterShutdown(&config.Config{}, request); err != nil {
		t.Fatalf("restoreBackupAfterShutdown() error = %v", err)
	}
	configData, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(configData) != "before restore" {
		t.Fatalf("restored data = %s, want original fixture content", configData)
	}
	appConfig, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	if appConfig.Server.Backup.Password != "new-scheduled-password" {
		t.Fatalf("restored scheduled backup password = %q, want new scheduled password", appConfig.Server.Backup.Password)
	}
	restoredDB, err := database.New(context.Background(), appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restoredDB.Close() }()
	var count int
	if err := restoredDB.QueryRow(context.Background(), `SELECT COUNT(*) FROM audit_log WHERE action = ? AND username = ?`, "backup.restored", "restore-operator").Scan(&count); err != nil {
		t.Fatalf("query restored audit event: %v", err)
	}
	if count != 1 {
		t.Fatalf("restored audit event count = %d, want 1", count)
	}
}

func allowServiceTraversal(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat service path %s: %v", path, err)
	}
	original := info.Mode().Perm()
	updated := original | 0o111
	if updated == original {
		return
	}
	if err := os.Chmod(path, updated); err != nil {
		t.Fatalf("allow service identity to traverse %s: %v", path, err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(path, original); err != nil {
			t.Errorf("restore permissions on %s: %v", path, err)
		}
	})
}

func allowServiceWriteAccess(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat service path %s: %v", path, err)
	}
	original := info.Mode().Perm()
	if original&0o777 == 0o777 {
		return
	}
	if err := os.Chmod(path, 0o777); err != nil {
		t.Fatalf("allow service identity to write %s: %v", path, err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(path, original); err != nil {
			t.Errorf("restore permissions on %s: %v", path, err)
		}
	})
}

func childServiceTempDir(t *testing.T) string {
	t.Helper()
	base := filepath.Join("/tmp", paths.ProjectOrg, paths.InternalName)
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatalf("create child service temp root: %v", err)
	}
	directory, err := os.MkdirTemp(base, "server-test-")
	if err != nil {
		t.Fatalf("create child service temp directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	allowServiceWriteAccess(t, directory)
	allowServiceTraversal(t, filepath.Dir(filepath.Dir(directory)))
	allowServiceTraversal(t, filepath.Dir(directory))
	return directory
}

func runCapturedOutput(t *testing.T, target **os.File, run func()) string {
	t.Helper()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe() error = %v", err)
	}
	old := *target
	*target = write
	run()
	*target = old
	if err := write.Close(); err != nil {
		t.Fatalf("close output pipe writer: %v", err)
	}
	output, err := io.ReadAll(read)
	if err != nil {
		t.Fatalf("read output pipe: %v", err)
	}
	if err := read.Close(); err != nil {
		t.Fatalf("close output pipe reader: %v", err)
	}
	return string(output)
}

func TestRunUsesConfigLoaderArguments(t *testing.T) {
	cfg, err := config.Load([]string{"--help"})
	if err != nil {
		t.Fatal(err)
	}
	var runErr error
	output := runCapturedOutput(t, &os.Stdout, func() { runErr = Run(context.Background(), cfg) })
	if runErr != nil || !strings.Contains(output, "Usage:") {
		t.Fatalf("Run(config.Load(--help)) = (%v, %q)", runErr, output)
	}
	if err := Run(context.Background(), config.ServerConfig{}); err == nil {
		t.Fatal("Run() accepted a config without parsed arguments")
	}
}

func TestRunHelpAndVersion(t *testing.T) {
	originalArgs := os.Args
	t.Cleanup(func() { os.Args = originalArgs })

	os.Args = []string{"tachyonci", "--help"}
	var got int
	output := runCapturedOutput(t, &os.Stdout, func() { got = run() })
	if got != exitOK {
		t.Fatalf("run(--help) = %d, want %d", got, exitOK)
	}
	if !strings.Contains(output, "Usage:") {
		t.Fatalf("help output does not contain usage: %q", output)
	}

	os.Args = []string{"tachyonci", "--version"}
	output = runCapturedOutput(t, &os.Stdout, func() { got = run() })
	if got != exitOK {
		t.Fatalf("run(--version) = %d, want %d", got, exitOK)
	}
	if !strings.Contains(output, config.Version()) {
		t.Fatalf("version output does not contain %q: %q", config.Version(), output)
	}
}

func TestRunUnsupportedCommands(t *testing.T) {
	originalArgs := os.Args
	t.Cleanup(func() { os.Args = originalArgs })

	os.Args = []string{"tachyonci", "--service", "invalid"}
	var got int
	output := runCapturedOutput(t, &os.Stderr, func() { got = run() })
	if got != exitUsage {
		t.Fatalf("run(invalid service) = %d, want %d", got, exitUsage)
	}
	if !strings.Contains(output, "invalid") {
		t.Fatalf("invalid-service output = %q", output)
	}

	os.Args = []string{"tachyonci", "--shell", "completions", "bash"}
	output = runCapturedOutput(t, &os.Stdout, func() { got = run() })
	if got != exitOK {
		t.Fatalf("run(--shell completions bash) = %d, want %d", got, exitOK)
	}
	if !strings.Contains(output, "complete -F") {
		t.Fatalf("shell completion output = %q", output)
	}
}

func TestRunDispatchesOneShotHelpCommands(t *testing.T) {
	originalArgs := os.Args
	t.Cleanup(func() { os.Args = originalArgs })

	for _, command := range [][]string{
		{"--service", "help"},
		{"--maintenance", "help"},
		{"--update", "help"},
	} {
		t.Run(strings.Join(command, "_"), func(t *testing.T) {
			os.Args = append([]string{"tachyonci"}, command...)
			var got int
			output := runCapturedOutput(t, &os.Stdout, func() { got = run() })
			if got != exitOK {
				t.Fatalf("run(%v) = %d, want %d; output: %s", command, got, exitOK, output)
			}
			if strings.TrimSpace(output) == "" {
				t.Fatalf("run(%v) produced no help output", command)
			}
		})
	}
}

func TestRunStatusRejectsUnparseableConfigurationFile(t *testing.T) {
	configDir := filepath.Join(mainTempDir(t), "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: [invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)

	var got int
	output := runCapturedOutput(t, &os.Stderr, func() { got = runStatus(&cli.Config{}) })
	if got != exitConfig || !strings.Contains(output, "parse") {
		t.Fatalf("runStatus(unparseable config) = (%d, %q), want config error", got, output)
	}
}

func TestRunStatusReportsUnhealthyEndpoint(t *testing.T) {
	originalArgs := os.Args
	t.Cleanup(func() { os.Args = originalArgs })
	root := mainTempDir(t)
	for name, path := range map[string]string{
		"CONFIG_DIR": filepath.Join(root, "config"), "DATA_DIR": filepath.Join(root, "data"),
		"CACHE_DIR": filepath.Join(root, "cache"), "LOG_DIR": filepath.Join(root, "logs"),
		"BACKUP_DIR": filepath.Join(root, "backups"), "DATABASE_DIR": filepath.Join(root, "database"),
	} {
		t.Setenv(name, path)
	}
	t.Setenv("PORT", "64423")
	os.Args = []string{"tachyonci", "--status"}
	var got int
	var stderr string
	stdout := runCapturedOutput(t, &os.Stdout, func() {
		stderr = runCapturedOutput(t, &os.Stderr, func() { got = run() })
	})
	if got != 1 || stdout != "" || !strings.Contains(stderr, "health check failed") {
		t.Fatalf("unhealthy status result = (%d, stdout %q, stderr %q)", got, stdout, stderr)
	}
}

func TestReportError(t *testing.T) {
	if got := reportError(nil); got != exitOK {
		t.Fatalf("reportError(nil) = %d, want %d", got, exitOK)
	}
	var got int
	output := runCapturedOutput(t, &os.Stderr, func() { got = reportError(errors.New("command failed")) })
	if got != exitError {
		t.Fatalf("reportError(error) = %d, want %d", got, exitError)
	}
	if !strings.Contains(output, "command failed") {
		t.Fatalf("error output = %q", output)
	}
}

func TestReportUsageErrorUsesSharedUsageExitCode(t *testing.T) {
	oldArgs := os.Args
	os.Args = []string{"tachyonci"}
	t.Cleanup(func() { os.Args = oldArgs })
	var got int
	output := runCapturedOutput(t, &os.Stderr, func() {
		got = reportError(cli.NewUsageError(errors.New("setup is already complete")))
	})
	if got != 2 {
		t.Fatalf("reportError(usage) = (%d, %q), want exit 2 and an error line", got, output)
	}
	if output != "Error: setup is already complete\nRun 'tachyonci --help' for usage.\n" {
		t.Fatalf("usage error output = %q, want an error and help hint", output)
	}
}

func TestRunServerStartsAndShutsDownWithParentContext(t *testing.T) {
	if os.Getenv("TACHYONCI_TEST_SERVER_CHILD") == "1" {
		allowCoverageFlushAfterPrivilegeDrop(t)
		if code := runServerContext(&cli.Config{}, context.Background()); code != exitOK {
			t.Fatalf("runServerContext() = %d, want %d", code, exitOK)
		}
		return
	}
	coverageArgs, childCoverageDir := childTestCoverage(t)
	serviceTempDir := filepath.Join("/tmp", paths.ProjectOrg, paths.InternalName, "server-test")
	if err := os.MkdirAll(serviceTempDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", serviceTempDir)
	t.Cleanup(func() { _ = os.RemoveAll(serviceTempDir) })
	allowServiceTraversal(t, filepath.Dir(filepath.Dir(serviceTempDir)))
	allowServiceTraversal(t, filepath.Dir(serviceTempDir))
	root := mainTempDir(t)
	allowServiceTraversal(t, os.TempDir())
	allowServiceTraversal(t, filepath.Dir(root))
	allowServiceWriteAccess(t, root)
	for name, path := range map[string]string{
		"CONFIG_DIR": filepath.Join(root, "config"), "DATA_DIR": filepath.Join(root, "data"),
		"CACHE_DIR": filepath.Join(root, "cache"), "LOG_DIR": filepath.Join(root, "logs"),
		"BACKUP_DIR": filepath.Join(root, "backups"), "DATABASE_DIR": filepath.Join(root, "database"),
	} {
		t.Setenv(name, path)
	}
	t.Setenv("MODE", "production")
	t.Setenv("DEBUG", "")
	databasePath := filepath.Join(root, "database", "server.db")
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("DATABASE_URL", databasePath)
	portListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := portListener.Addr().(*net.TCPAddr).Port
	if err := portListener.Close(); err != nil {
		t.Fatal(err)
	}
	serverConfig := fmt.Sprintf("server:\n  address: 127.0.0.1\n  port: %s\n  mode: production\n  pidfile: false\n  database:\n    driver: sqlite\n    url: %q\n", strconv.Itoa(port), databasePath)
	if err := os.MkdirAll(filepath.Join(root, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config", "server.yml"), []byte(serverConfig), 0o600); err != nil {
		t.Fatal(err)
	}

	previousLogger := slog.Default()
	previousLogOutput := log.Writer()
	previousMode := mode.GetCurrentAppMode()
	previousDebug := mode.IsDebugEnabled()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	log.SetOutput(io.Discard)
	t.Cleanup(func() {
		slog.SetDefault(previousLogger)
		log.SetOutput(previousLogOutput)
		mode.SetAppMode(previousMode.String())
		mode.SetDebugEnabled(previousDebug)
	})

	args := append([]string{"-test.run=^TestRunServerStartsAndShutsDownWithParentContext$"}, coverageArgs...)
	command := exec.Command(os.Args[0], args...)
	command.Env = make([]string, 0, len(os.Environ())+2)
	for _, value := range os.Environ() {
		if strings.HasPrefix(value, "TACHYONCI_TEST_SERVER_CHILD=") || strings.HasPrefix(value, "GOCOVERDIR=") {
			continue
		}
		command.Env = append(command.Env, value)
	}
	command.Env = append(command.Env, "TACHYONCI_TEST_SERVER_CHILD=1")
	if childCoverageDir != "" {
		command.Env = append(command.Env, "GOCOVERDIR="+childCoverageDir)
	}
	var childOutput bytes.Buffer
	command.Stdout = &childOutput
	command.Stderr = &childOutput
	if err := command.Start(); err != nil {
		t.Fatalf("start server child: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	endpoint := "http://127.0.0.1:" + strconv.Itoa(port) + "/livez"
	client := &http.Client{Timeout: 250 * time.Millisecond}
	started := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, endpoint, nil)
		if err == nil {
			response, requestErr := client.Do(request)
			if requestErr == nil {
				_ = response.Body.Close()
				if response.StatusCode == http.StatusOK {
					started = true
					break
				}
			}
		}
		select {
		case err := <-done:
			t.Fatalf("server exited before readiness: %v; output: %s", err, childOutput.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !started {
		_ = command.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-done:
			t.Fatalf("server did not start in time; exit error %v; output: %s", err, childOutput.String())
		case <-time.After(5 * time.Second):
			_ = command.Process.Kill()
			t.Fatal("server did not stop after startup timeout")
		}
	}
	if err := command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send shutdown signal: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server child exit: %v; output: %s", err, childOutput.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not stop after parent context cancellation")
	}
}

func TestRunServerContextRejectsInvalidConfiguration(t *testing.T) {
	if os.Getenv("TACHYONCI_INVALID_CONFIG_CHILD") == "1" {
		allowCoverageFlushAfterPrivilegeDrop(t)
		if got := runServerContext(&cli.Config{}, context.Background()); got != exitConfig {
			t.Fatalf("runServerContext(invalid config) = %d, want %d", got, exitConfig)
		}
		return
	}
	t.Setenv("PORT", "18080")
	root := mainTempDir(t)
	serviceTempDir := childServiceTempDir(t)
	allowServiceTraversal(t, os.TempDir())
	allowServiceTraversal(t, filepath.Dir(root))
	allowServiceWriteAccess(t, root)
	configDir := filepath.Join(root, "config")
	for name, path := range map[string]string{
		"CONFIG_DIR": configDir, "DATA_DIR": filepath.Join(root, "data"),
		"CACHE_DIR": filepath.Join(root, "cache"), "LOG_DIR": filepath.Join(root, "logs"),
		"BACKUP_DIR": filepath.Join(root, "backups"), "DATABASE_DIR": filepath.Join(root, "database"),
	} {
		t.Setenv(name, path)
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: [invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	coverageArgs, coverageDir := childTestCoverage(t)
	args := append([]string{"-test.run=^TestRunServerContextRejectsInvalidConfiguration$"}, coverageArgs...)
	command := exec.Command(os.Args[0], args...)
	command.Env = make([]string, 0, len(os.Environ())+1)
	for _, value := range os.Environ() {
		if strings.HasPrefix(value, "GOCOVERDIR=") || strings.HasPrefix(value, "TMPDIR=") {
			continue
		}
		command.Env = append(command.Env, value)
	}
	command.Env = append(command.Env, "TACHYONCI_INVALID_CONFIG_CHILD=1")
	command.Env = append(command.Env, "TMPDIR="+serviceTempDir)
	if coverageDir != "" {
		command.Env = append(command.Env, "GOCOVERDIR="+coverageDir)
	}
	for name, path := range map[string]string{
		"CONFIG_DIR": configDir, "DATA_DIR": filepath.Join(root, "data"),
		"CACHE_DIR": filepath.Join(root, "cache"), "LOG_DIR": filepath.Join(root, "logs"),
		"BACKUP_DIR": filepath.Join(root, "backups"), "DATABASE_DIR": filepath.Join(root, "database"),
	} {
		command.Env = append(command.Env, name+"="+path)
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("isolated invalid-config startup failed: %v\n%s", err, output)
	}
}

func TestSetupLoggingLevels(t *testing.T) {
	originalLogger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(originalLogger) })

	setupLogging(false)
	if slog.Default().Enabled(context.Background(), slog.LevelDebug) || !slog.Default().Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("production logger has incorrect level")
	}
	setupLogging(true)
	if !slog.Default().Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("debug logger does not enable debug level")
	}
}

func TestFirstStartTokensFollowBannerDisclosureContract(t *testing.T) {
	t.Setenv("DOMAIN", "tachyonci.cc")
	cfg := &config.Config{
		Server:                  config.ServerSettings{Mode: "production", Host: "127.0.0.1", Port: 8080},
		FirstStartOperatorToken: "adm_0123456789abcdefghijklmnopqrstuv",
	}
	token := takeOperatorTokenForDisclosure(cfg)
	if token == "" || takeOperatorTokenForDisclosure(cfg) != "" {
		t.Fatal("first-start token disclosure was not one-time")
	}
	originalStdout := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	t.Cleanup(func() {
		os.Stdout = originalStdout
		_ = reader.Close()
		_ = writer.Close()
	})
	printStartupBanner(cfg, "never", "en", "", "")
	printStartupBanner(cfg, "never", "en", token, "setup-token-never-print")
	printStartupBanner(cfg, "never", "en", "", "")
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = originalStdout
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(output), token) != 1 {
		t.Fatalf("admin token was not written exactly once: %s", output)
	}
	adminTokenIndex := strings.Index(string(output), "Admin token (shown once): "+token)
	setupURLIndex := strings.Index(string(output), "Setup URL: http://tachyonci.cc:8080/server/administration/setup")
	if adminTokenIndex < 0 || setupURLIndex <= adminTokenIndex || strings.Contains(string(output), "setup-token-never-print") || strings.Count(string(output), "Admin token") != 1 {
		t.Fatalf("setup URL or token disclosure does not follow the banner contract: %s", output)
	}
}

func TestStartupBannerRejectsIPv6DomainAndFormatsPublicIPv6Fallback(t *testing.T) {
	ipv6 := netip.MustParseAddr("2001:4860:4860::8888")
	host, invalid := resolveStartupHostname(ipv6.String(), "", "", false, []netip.Addr{ipv6})
	if !invalid || host != ipv6.String() {
		t.Fatalf("resolveStartupHostname() = (%q, %t), want public IPv6 fallback %q and rejected DOMAIN", host, invalid, ipv6)
	}
	if got, want := startupAbsoluteURL("http", host, 8080, "/base/"), "http://[2001:4860:4860::8888]:8080/base"; got != want {
		t.Fatalf("startup URL formatting = %q, want %q", got, want)
	}
	if got, want := startupAbsoluteURL("https", host, 443, ""), "https://[2001:4860:4860::8888]"; got != want {
		t.Fatalf("default-port IPv6 startup URL = %q, want %q", got, want)
	}
}

func TestUnresolvedStartupBannerOmitsLocalhostAndURLs(t *testing.T) {
	host, invalid := resolveStartupHostname("2001:4860:4860::8888", "", "", false, nil)
	if !invalid || host != "" {
		t.Fatalf("unresolved startup hostname = (%q, %t), want empty with rejected DOMAIN", host, invalid)
	}
	if got := startupAbsoluteURL("http", host, 8080, ""); got != "" {
		t.Fatalf("unresolved startup URL = %q, want empty", got)
	}

	originalStdout := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	serverbanner.PrintServerStartupBanner(serverbanner.ServerBannerInfo{
		AppName: "TachyonCI", Version: "test", AppMode: "production",
		StartupDatetime: "January 01, 2026 at 00:00:00 UTC",
	})
	if err := writer.Close(); err != nil {
		os.Stdout = originalStdout
		t.Fatal(err)
	}
	os.Stdout = originalStdout
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = reader.Close()
	if strings.Contains(string(output), "localhost") || strings.Contains(string(output), "Listening") || strings.Contains(string(output), "Setup URL:") || strings.Contains(string(output), "http://") || strings.Contains(string(output), "https://") {
		t.Fatalf("unresolved startup banner printed a guessed host or URL: %s", output)
	}
}

func TestSetupTokenNoticeDoesNotWriteTokenWithoutInteractiveTTY(t *testing.T) {
	token := "0123456789abcdef0123456789abcdef"
	originalStdin, originalStdout := os.Stdin, os.Stdout
	stdinReader, stdinWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutReader, stdoutWriter, err := os.Pipe()
	if err != nil {
		_ = stdinReader.Close()
		_ = stdinWriter.Close()
		t.Fatal(err)
	}
	os.Stdin, os.Stdout = stdinReader, stdoutWriter
	t.Cleanup(func() {
		os.Stdin, os.Stdout = originalStdin, originalStdout
		_ = stdinReader.Close()
		_ = stdinWriter.Close()
		_ = stdoutReader.Close()
		_ = stdoutWriter.Close()
	})
	printSetupTokenNotice(&config.Config{Server: config.ServerSettings{Host: "127.0.0.1", Port: 8080}}, token)
	if err := stdoutWriter.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(stdoutReader)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(output), token) || len(output) != 0 {
		t.Fatal("setup token notice was written without an interactive TTY")
	}
}

func TestConfiguredLoggingWritesAsciiServerErrorAndDebugFiles(t *testing.T) {
	dir := mainTempDir(t)
	t.Setenv("LOG_DIR", dir)
	originalLogger := slog.Default()
	originalOutput, originalFlags := log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(originalLogger)
		log.SetOutput(originalOutput)
		log.SetFlags(originalFlags)
	})
	closeLogging, err := setupConfiguredLogging(false, config.LoggingConfig{
		Level:  "debug",
		Server: config.LogKindConfig{Enabled: true, Format: "json", Rotate: "never", Keep: "none"},
		Error:  config.LogKindConfig{Enabled: true, Format: "json", Rotate: "never", Keep: "none"},
		Debug:  config.LogKindConfig{Enabled: true, Format: "json", Rotate: "never", Keep: "none"},
	})
	if err != nil {
		t.Fatal(err)
	}
	slog.Info("server ready", "detail", "café")
	slog.Debug("debug detail")
	slog.Error("request failed")
	log.Print("standard event")
	closeLogging()

	serverLog, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverLog), "server ready") || !strings.Contains(string(serverLog), "standard event") || !strings.Contains(string(serverLog), "caf\\u00e9") {
		t.Fatalf("server.log missing events or ASCII escaping: %s", serverLog)
	}
	errorLog, err := os.ReadFile(filepath.Join(dir, "error.log"))
	if err != nil || !strings.Contains(string(errorLog), "request failed") || strings.Contains(string(errorLog), "server ready") {
		t.Fatalf("error.log = %s, %v", errorLog, err)
	}
	debugLog, err := os.ReadFile(filepath.Join(dir, "debug.log"))
	if err != nil || !strings.Contains(string(debugLog), "debug detail") || strings.Contains(string(debugLog), "server ready") {
		t.Fatalf("debug.log = %s, %v", debugLog, err)
	}
}

func TestSchedulerTasksRegisterDailyAndOptionalHourlyBackup(t *testing.T) {
	cfg := &config.Config{Server: config.ServerSettings{
		Backup: config.BackupConfig{Enabled: true},
		Scheduler: config.SchedulerConfig{Tasks: map[string]config.SchedulerTaskConfig{
			"backup_daily":  {Schedule: "0 2 * * *", Enabled: true},
			"backup_hourly": {Schedule: "@hourly", Enabled: false},
		}},
	}}
	tasks := schedulerTasks(cfg, nil)
	if len(tasks) != 2 {
		t.Fatalf("default backup tasks = %#v, want daily and hourly definitions", tasks)
	}
	for _, task := range tasks {
		switch task.ID {
		case "backup_daily":
			if !task.Enabled || !task.Skippable {
				t.Errorf("daily backup task = %#v, want enabled and skippable", task)
			}
		case "backup_hourly":
			if task.Enabled || !task.Skippable {
				t.Errorf("hourly backup task = %#v, want disabled and skippable", task)
			}
		default:
			t.Errorf("unexpected backup task: %#v", task)
		}
	}

	cfg.Server.Backup.HourlyEnabled = true
	cfg.Server.Scheduler.Tasks["backup_hourly"] = config.SchedulerTaskConfig{Schedule: "@hourly", Enabled: false}
	tasks = schedulerTasks(cfg, nil)
	if len(tasks) != 2 {
		t.Fatalf("hourly-enabled backup task count = %d, want 2", len(tasks))
	}
	for _, task := range tasks {
		if !task.Enabled || !task.Skippable {
			t.Errorf("backup task = %#v, want enabled and skippable", task)
		}
		if task.ID == "backup_hourly" && task.Schedule != "@hourly" {
			t.Fatalf("hourly backup task = %#v, want hourly schedule", task)
		}
	}
}

func TestSchedulerTasksRegisterScheduledUpdateCheck(t *testing.T) {
	cfg := &config.Config{Server: config.ServerSettings{Scheduler: config.SchedulerConfig{Tasks: map[string]config.SchedulerTaskConfig{
		"update_check": {Schedule: "0 6 * * *", Enabled: true},
	}}}}
	handler := func(context.Context) error { return nil }
	tasks := schedulerTasksWithUpdate(cfg, nil, handler)
	if len(tasks) != 1 || tasks[0].ID != "update_check" || tasks[0].Name != "Update check" || !tasks[0].Enabled || !tasks[0].Skippable {
		t.Fatalf("scheduled update task = %#v, want enabled skippable update_check", tasks)
	}
}

func TestSchedulerTasksRegisterAuditCleanupAndLogRotation(t *testing.T) {
	cfg := &config.Config{Server: config.ServerSettings{Scheduler: config.SchedulerConfig{Tasks: map[string]config.SchedulerTaskConfig{
		"security_cleanup": {Schedule: "30 3 * * *", Enabled: true},
		"log_rotation":     {Schedule: "0 0 * * *", Enabled: true},
	}}}}
	tasks := schedulerTasksWithUpdate(cfg, nil, nil, &server.Server{})
	registered := make(map[string]bool, len(tasks))
	for _, task := range tasks {
		registered[task.ID] = task.Run != nil
	}
	for _, id := range []string{"security_cleanup", "log_rotation"} {
		if !registered[id] {
			t.Errorf("scheduled task %q is not registered with a handler", id)
		}
	}
}

func TestSchedulerTaskRegistryCoversEveryRequiredTask(t *testing.T) {
	testBinary, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable for Tor binary discovery: %v", err)
	}
	ids := []string{
		"ssl_renewal", "geoip_update", "blocklist_update", "security_cleanup",
		"temp_cleanup",
		"keyserver_retry", "cve_update", "update_check", "session_cleanup",
		"privacy_request_worker", "privacy_request_cleanup",
		"token_cleanup", "log_rotation", "backup_daily", "backup_hourly", "saml_cert_rotation",
		"healthcheck_self", "health_probe", "cookie_key_rotation", "tor_health", "i2p_health", "cluster_heartbeat", "cluster_prune", "ip_block_cleanup", "public_ip_refresh",
		"database_check", "disk_check",
	}
	configured := make(map[string]config.SchedulerTaskConfig, len(ids))
	for _, id := range ids {
		schedule := "@every 1h"
		if id == "ip_block_cleanup" {
			schedule = "@every 1m"
		}
		if id == "temp_cleanup" {
			schedule = "0 4 * * 0"
		}
		configured[id] = config.SchedulerTaskConfig{Schedule: schedule, Enabled: true}
	}
	configured["backup_hourly"] = config.SchedulerTaskConfig{Schedule: "@hourly", Enabled: false}
	cfg := &config.Config{
		Cluster: config.ClusterConfig{Enabled: true},
		Server: config.ServerSettings{
			Scheduler:         config.SchedulerConfig{Tasks: configured},
			IdentityProviders: map[string][]map[string]any{"saml": {{"name": "work", "enabled": true}}},
			Backup:            config.BackupConfig{Enabled: true, HourlyEnabled: false},
			Tor:               config.TorConfig{Enabled: true, Binary: testBinary},
			I2P:               config.I2PConfig{Enabled: true},
		},
	}
	tasks := schedulerTasksWithUpdate(cfg, nil, func(context.Context) error { return nil }, &server.Server{})
	registered := make(map[string]scheduler.Task, len(tasks))
	for _, task := range tasks {
		registered[task.ID] = task
		if task.Name == "" || task.Schedule == "" || task.Run == nil {
			t.Errorf("task %q is missing its name, schedule, or handler: %+v", task.ID, task)
		}
	}
	for _, id := range ids {
		if _, ok := registered[id]; !ok {
			t.Errorf("required scheduler task %q was not registered", id)
		}
	}
	if registered["cluster_heartbeat"].Type != "local" {
		t.Errorf("cluster_heartbeat type = %q, want local execution on every cluster node", registered["cluster_heartbeat"].Type)
	}
	if registered["database_check"].Type != "local" {
		t.Errorf("database_check type = %q, want a per-node database probe", registered["database_check"].Type)
	}
	if registered["log_rotation"].Type != "local" {
		t.Errorf("log_rotation type = %q, want per-node local log rotation", registered["log_rotation"].Type)
	}
	for _, id := range []string{"backup_daily", "backup_hourly"} {
		if registered[id].Type != "local" {
			t.Errorf("%s type = %q, want node-local backup execution", id, registered[id].Type)
		}
	}
	if registered["cluster_prune"].Type != "global" || registered["cluster_prune"].Schedule != "@every 1h" {
		t.Errorf("cluster_prune task = %+v, want global execution on its configured schedule", registered["cluster_prune"])
	}
	if registered["health_probe"].Type != "local" || registered["health_probe"].Schedule != "@every 1h" {
		t.Errorf("health_probe task = %+v, want local execution on its configured schedule", registered["health_probe"])
	}
	if registered["cookie_key_rotation"].Type != "global" {
		t.Errorf("cookie_key_rotation type = %q, want one execution across the cluster", registered["cookie_key_rotation"].Type)
	}
	if registered["saml_cert_rotation"].Type != "global" {
		t.Errorf("saml_cert_rotation type = %q, want one rotation per cluster", registered["saml_cert_rotation"].Type)
	}
	withoutSAML := *cfg
	withoutSAML.Server.IdentityProviders = nil
	for _, task := range schedulerTasksWithUpdate(&withoutSAML, nil, nil, &server.Server{}) {
		if task.ID == "saml_cert_rotation" {
			t.Fatal("SAML certificate rotation was registered without a SAML provider")
		}
	}
	disabledSAML := *cfg
	disabledSAML.Server.IdentityProviders = map[string][]map[string]any{"saml": {{"name": "work", "enabled": false}}}
	disabledProviderHasTask := false
	for _, task := range schedulerTasksWithUpdate(&disabledSAML, nil, nil, &server.Server{}) {
		disabledProviderHasTask = disabledProviderHasTask || task.ID == "saml_cert_rotation"
	}
	if !disabledProviderHasTask {
		t.Fatal("SAML certificate rotation was omitted while a SAML provider exists")
	}
	if registered["update_check"].Type != "global" {
		t.Errorf("update_check type = %q, want one execution across the cluster", registered["update_check"].Type)
	}
	if registered["backup_hourly"].Enabled {
		t.Error("backup_hourly should remain registered but disabled by default")
	}
	if registered["ip_block_cleanup"].Schedule != "@every 1m" || registered["ip_block_cleanup"].Type != "global" {
		t.Errorf("ip_block_cleanup task = %+v, want global one-minute expiry refresh", registered["ip_block_cleanup"])
	}
	if registered["temp_cleanup"].Schedule != "0 4 * * 0" || registered["temp_cleanup"].Type != "local" {
		t.Errorf("temp_cleanup task = %+v, want local weekly cleanup", registered["temp_cleanup"])
	}
	if registered["public_ip_refresh"].Schedule != "@every 1h" || registered["public_ip_refresh"].Type != "local" || !registered["public_ip_refresh"].Skippable {
		t.Errorf("public_ip_refresh task = %+v, want a local, skippable refresh task", registered["public_ip_refresh"])
	}
}

func TestSchedulerOmitsClusterHeartbeatOutsideClusterMode(t *testing.T) {
	cfg := &config.Config{Server: config.ServerSettings{Scheduler: config.SchedulerConfig{Tasks: map[string]config.SchedulerTaskConfig{
		"cluster_heartbeat": {Schedule: "@every 30s", Enabled: true},
		"cluster_prune":     {Schedule: "@every 1m", Enabled: true},
	}}}}
	for _, task := range schedulerTasksWithUpdate(cfg, nil, nil) {
		if task.ID == "cluster_heartbeat" {
			t.Fatal("cluster_heartbeat was registered outside cluster mode")
		}
		if task.ID == "cluster_prune" {
			t.Fatal("cluster_prune was registered outside cluster mode")
		}
	}
}

func TestSchedulerOmitsDisabledOverlayHealthTasks(t *testing.T) {
	cfg := &config.Config{Server: config.ServerSettings{Scheduler: config.SchedulerConfig{Tasks: map[string]config.SchedulerTaskConfig{
		"tor_health": {Schedule: "@every 10m", Enabled: true},
		"i2p_health": {Schedule: "@every 10m", Enabled: true},
	}}}}
	tasks := schedulerTasksWithUpdate(cfg, nil, nil)
	for _, task := range tasks {
		if task.ID == "tor_health" || task.ID == "i2p_health" {
			t.Errorf("disabled overlay task %q was registered", task.ID)
		}
	}
}

func TestUpdateCheckHandlerStoresCurrentAndAvailableReleaseStates(t *testing.T) {
	root := mainTempDir(t)
	for name, path := range map[string]string{
		"CONFIG_DIR": filepath.Join(root, "config"), "DATA_DIR": filepath.Join(root, "data"),
		"CACHE_DIR": filepath.Join(root, "cache"), "LOG_DIR": filepath.Join(root, "logs"),
		"BACKUP_DIR": filepath.Join(root, "backups"), "DATABASE_DIR": filepath.Join(root, "database"),
	} {
		t.Setenv(name, path)
	}
	databasePath := filepath.Join(root, "database", "server.db")
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: databasePath, MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cfg := &config.Config{
		Server: config.ServerSettings{
			Host: "127.0.0.1", Port: 64001, Mode: "test", ApplicationName: "TachyonCI test",
			AdminPath: "administration", APIVersion: "v1", Update: config.UpdateConfig{Branch: "stable"},
		},
		Database:      config.DatabaseConfig{Type: "sqlite", DSN: databasePath, MaxConns: 1, MaxIdleConn: 1},
		EncryptionKey: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
	}
	srv, err := server.New(cfg, db)
	if err != nil {
		t.Fatalf("server.New() = %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("server shutdown: %v", err)
		}
	})

	previousCheck, previousStage := checkScheduledUpdate, stageScheduledUpdate
	t.Cleanup(func() { checkScheduledUpdate, stageScheduledUpdate = previousCheck, previousStage })
	var release *cli.Release
	var checkErr, stageErr error
	stagePath := ""
	stageScheduledUpdate = func(context.Context, cli.Release) (string, error) { return stagePath, stageErr }
	checkScheduledUpdate = func(context.Context, string, string, int) (*cli.Release, error) { return release, checkErr }
	handler := updateCheckHandler(cfg, srv, false, make(chan struct{}, 1))
	if err := handler(context.Background()); err != nil {
		t.Fatalf("updateCheckHandler(no release) = %v", err)
	}
	assertUpdateStatus := func(want server.UpdateStatus) {
		t.Helper()
		var raw string
		if err := db.QueryRow(context.Background(), `SELECT value FROM server_settings WHERE key='update.status'`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var got server.UpdateStatus
		if err := json.Unmarshal([]byte(raw), &got); err != nil {
			t.Fatal(err)
		}
		if got.State != want.State || got.AvailableVersion != want.AvailableVersion || got.ManualCommand != want.ManualCommand {
			t.Fatalf("stored update status = %+v, want %+v", got, want)
		}
	}
	assertUpdateStatus(server.UpdateStatus{State: "up_to_date", Channel: "stable"})

	release = &cli.Release{TagName: "v1.2.3", PublishedAt: time.Now().UTC()}
	if err := handler(context.Background()); err != nil {
		t.Fatalf("updateCheckHandler(available release) = %v", err)
	}
	assertUpdateStatus(server.UpdateStatus{AvailableVersion: "v1.2.3", State: "available", Channel: "stable"})

	cfg.Server.Update.AutoInstall = true
	if err := handler(context.Background()); err != nil {
		t.Fatalf("updateCheckHandler(unprivileged auto install) = %v", err)
	}
	assertUpdateStatus(server.UpdateStatus{AvailableVersion: "v1.2.3", State: "install_skipped", Channel: "stable", ManualCommand: "sudo tachyonci --update yes"})

	restart := make(chan struct{}, 1)
	elevatedHandler := updateCheckHandler(cfg, srv, true, restart)
	cfg.Cluster.Enabled = true
	if err := elevatedHandler(context.Background()); err != nil {
		t.Fatalf("updateCheckHandler(cluster rollout) = %v", err)
	}
	assertUpdateStatus(server.UpdateStatus{AvailableVersion: "v1.2.3", State: "available", Channel: "stable", ManualCommand: "tachyonci --update yes"})

	cfg.Cluster.Enabled = false
	stagePath = filepath.Join(root, "update", "tachyonci.new")
	if err := elevatedHandler(context.Background()); err != nil {
		t.Fatalf("updateCheckHandler(staged update) = %v", err)
	}
	assertUpdateStatus(server.UpdateStatus{AvailableVersion: "v1.2.3", State: "staged", Channel: "stable"})
	select {
	case <-restart:
	default:
		t.Fatal("staged update did not request a supervised restart")
	}

	stageErr = errors.New("download failed")
	if err := elevatedHandler(context.Background()); err == nil || !strings.Contains(err.Error(), stageErr.Error()) {
		t.Fatalf("updateCheckHandler(stage failure) = %v, want stage error", err)
	}
	assertUpdateStatus(server.UpdateStatus{AvailableVersion: "v1.2.3", State: "failed", Channel: "stable"})

	checkErr = errors.New("release API unavailable")
	if err := elevatedHandler(context.Background()); err == nil || !strings.Contains(err.Error(), checkErr.Error()) {
		t.Fatalf("updateCheckHandler(check failure) = %v, want lookup error", err)
	}
}

func TestSchedulerTasksRunHealthCleanupAndUpdateHandlers(t *testing.T) {
	root := mainTempDir(t)
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(root, "scheduler.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	updated := false
	cfg := &config.Config{Server: config.ServerSettings{Scheduler: config.SchedulerConfig{Tasks: map[string]config.SchedulerTaskConfig{
		"healthcheck_self": {Schedule: "@every 1m", Enabled: true},
		"token_cleanup":    {Schedule: "@every 1h", Enabled: true},
		"update_check":     {Schedule: "@daily", Enabled: true},
		"unknown_task":     {Schedule: "@hourly", Enabled: true},
	}}}}
	tasks := schedulerTasksWithUpdate(cfg, db, func(context.Context) error {
		updated = true
		return nil
	})
	if len(tasks) != 3 {
		t.Fatalf("scheduled tasks = %#v, want only configured known tasks", tasks)
	}
	for _, task := range tasks {
		if !task.Enabled || task.Schedule == "" {
			t.Fatalf("task has missing schedule or is disabled: %+v", task)
		}
		if err := task.Run(context.Background()); err != nil {
			t.Errorf("task %s failed: %v", task.ID, err)
		}
	}
	if !updated {
		t.Fatal("scheduled update handler did not run")
	}
}

func TestSSLExpiryReminderRungsAndEmailGate(t *testing.T) {
	tests := []struct {
		days       int
		emailRung  int
		wantNotify bool
		wantEmail  bool
	}{
		{days: 30, emailRung: 7, wantNotify: true},
		{days: 14, emailRung: 7, wantNotify: true},
		{days: 7, emailRung: 7, wantNotify: true, wantEmail: true},
		{days: 3, emailRung: 3, wantNotify: true, wantEmail: true},
		{days: 1, emailRung: 1, wantNotify: true, wantEmail: true},
		{days: 7, emailRung: 3, wantNotify: true},
		{days: 5, emailRung: 7},
	}
	for _, test := range tests {
		notify, email := sslExpiryReminder(test.days, test.emailRung)
		if notify != test.wantNotify || email != test.wantEmail {
			t.Errorf("sslExpiryReminder(%d, %d) = (%t, %t), want (%t, %t)", test.days, test.emailRung, notify, email, test.wantNotify, test.wantEmail)
		}
	}
}

func TestScheduledBackupHandlersValidateEncryptionAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler func(*config.Config, *database.Database, ...*server.Server) func(context.Context) error
	}{
		{name: "daily", handler: dailyBackupHandler},
		{name: "hourly", handler: hourlyBackupHandler},
	} {
		t.Run(tc.name+" requires an encryption password", func(t *testing.T) {
			cfg := &config.Config{Server: config.ServerSettings{Backup: config.BackupConfig{EncryptionEnabled: true}}}
			err := tc.handler(cfg, nil)(context.Background())
			if err == nil || !strings.Contains(err.Error(), "no backup password") {
				t.Fatalf("handler error = %v, want missing encryption password", err)
			}
		})
		t.Run(tc.name+" honors cancellation", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			err := tc.handler(&config.Config{}, nil)(ctx)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("handler error = %v, want context.Canceled", err)
			}
		})
	}

	dir := mainTempDir(t)
	t.Setenv("BACKUP_DIR", filepath.Join(dir, "backups"))
	t.Setenv("CONFIG_DIR", filepath.Join(dir, "config"))
	t.Setenv("DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("DATABASE_DIR", filepath.Join(dir, "database"))
	options, err := backupOptions(&config.Config{Database: config.DatabaseConfig{Type: "sqlite"}})
	if err != nil {
		t.Fatalf("backupOptions() error = %v", err)
	}
	if options.BackupDir != filepath.Join(dir, "backups") || options.Driver != "sqlite" || options.BackupVolumeBytes <= 0 {
		t.Fatalf("backupOptions() = %#v, want configured paths and a positive volume size", options)
	}
}

func TestScheduledBackupHandlersCreateDailyAndHourlyArchives(t *testing.T) {
	root := mainTempDir(t)
	configDir, dataDir := filepath.Join(root, "config"), filepath.Join(root, "data")
	databaseDir, backupDir := filepath.Join(root, "database"), filepath.Join(root, "backups")
	for _, dir := range []string{configDir, dataDir, databaseDir, backupDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "state.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("DATA_DIR", dataDir)
	t.Setenv("DATABASE_DIR", databaseDir)
	t.Setenv("BACKUP_DIR", backupDir)
	previousFilesystemSpace := scheduledBackupFilesystemSpace
	scheduledBackupFilesystemSpace = func(string) (int64, int64, error) { return 100000, 100000, nil }
	t.Cleanup(func() { scheduledBackupFilesystemSpace = previousFilesystemSpace })
	cfg := &config.Config{Database: config.DatabaseConfig{Type: "sqlite"}}
	if err := dailyBackupHandler(cfg, nil)(context.Background()); err != nil {
		t.Fatalf("daily backup handler error = %v", err)
	}
	if err := hourlyBackupHandler(cfg, nil)(context.Background()); err != nil {
		t.Fatalf("hourly backup handler error = %v", err)
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) < 2 {
		t.Fatalf("scheduled backups created %d archives, want daily and hourly", len(entries))
	}
}

func TestTokenCleanupHandlerRemovesExpiredTokensAndLeavesLegacyLocalNodeTokensUntouched(t *testing.T) {
	dir := mainTempDir(t)
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(dir, "tokens.db")})
	if err != nil {
		t.Fatalf("database.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(context.Background(), `CREATE TABLE node_tokens (token_hash TEXT PRIMARY KEY, expires_at DATETIME NOT NULL, used_at DATETIME)`); err != nil {
		t.Fatalf("create legacy node token table: %v", err)
	}

	now := time.Now()
	for _, token := range []struct {
		name      string
		expiresAt int64
	}{
		{name: "expired", expiresAt: now.Add(-time.Minute).Unix()},
		{name: "valid", expiresAt: now.Add(time.Hour).Unix()},
	} {
		if _, err := db.Exec(context.Background(), `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, expires_at) VALUES ('user', 1, ?, ?, 'prefix', ?)`, token.name, token.name+"-hash", token.expiresAt); err != nil {
			t.Fatalf("insert %s token: %v", token.name, err)
		}
	}
	for _, token := range []struct {
		hash    string
		expires time.Time
		used    any
	}{
		{hash: "node-expired", expires: now.Add(-time.Minute)},
		{hash: "node-valid", expires: now.Add(time.Hour)},
		{hash: "node-used", expires: now.Add(time.Hour), used: now},
	} {
		if _, err := db.Exec(context.Background(), `INSERT INTO node_tokens (token_hash, expires_at, used_at) VALUES (?, ?, ?)`, token.hash, token.expires, token.used); err != nil {
			t.Fatalf("insert node token %s: %v", token.hash, err)
		}
	}

	if err := tokenCleanupHandler(db)(context.Background()); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	var tokens, legacyNodeTokens int
	if err := db.QueryRow(context.Background(), `SELECT COUNT(*) FROM tokens`).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(context.Background(), `SELECT COUNT(*) FROM node_tokens`).Scan(&legacyNodeTokens); err != nil {
		t.Fatal(err)
	}
	if tokens != 1 || legacyNodeTokens != 3 {
		t.Fatalf("remaining tokens = %d API, %d legacy local node; want one valid API token and all three untouched legacy rows", tokens, legacyNodeTokens)
	}
}

func TestRunRejectsMalformedCommandLine(t *testing.T) {
	originalArgs := os.Args
	t.Cleanup(func() { os.Args = originalArgs })
	os.Args = []string{"tachyonci", "--service", "status", "unexpected"}

	var code int
	output := runCapturedOutput(t, &os.Stderr, func() { code = run() })
	if code != exitUsage {
		t.Fatalf("run(unexpected service argument) = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(output, "unexpected service argument") {
		t.Fatalf("parse error output = %q, want unexpected service argument detail", output)
	}
}

func TestRunServerContextReturnsUnavailableWhenAddressIsOccupied(t *testing.T) {
	if os.Getenv("TACHYONCI_OCCUPIED_PORT_CHILD") == "1" {
		allowCoverageFlushAfterPrivilegeDrop(t)
		if code := runServerContext(&cli.Config{}, context.Background()); code != exitUnavailable {
			t.Fatalf("runServerContext(occupied address) = %d, want %d", code, exitUnavailable)
		}
		return
	}
	root := mainTempDir(t)
	serviceTempDir := childServiceTempDir(t)
	allowServiceTraversal(t, os.TempDir())
	allowServiceTraversal(t, filepath.Dir(root))
	allowServiceWriteAccess(t, root)
	configDir := filepath.Join(root, "config")
	for name, path := range map[string]string{
		"CONFIG_DIR": configDir, "DATA_DIR": filepath.Join(root, "data"),
		"CACHE_DIR": filepath.Join(root, "cache"), "LOG_DIR": filepath.Join(root, "logs"),
		"BACKUP_DIR": filepath.Join(root, "backups"), "DATABASE_DIR": filepath.Join(root, "database"),
	} {
		t.Setenv(name, path)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	port := listener.Addr().(*net.TCPAddr).Port
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	serverConfig := fmt.Sprintf("server:\n  address: 127.0.0.1\n  port: %d\n  mode: production\n  pidfile: false\ndatabase:\n  driver: sqlite\n  url: %q\n", port, filepath.Join(root, "database", "server.db"))
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(serverConfig), 0o600); err != nil {
		t.Fatal(err)
	}

	coverageArgs, coverageDir := childTestCoverage(t)
	args := append([]string{"-test.run=^TestRunServerContextReturnsUnavailableWhenAddressIsOccupied$"}, coverageArgs...)
	command := exec.Command(os.Args[0], args...)
	command.Env = make([]string, 0, len(os.Environ())+1)
	for _, value := range os.Environ() {
		if strings.HasPrefix(value, "GOCOVERDIR=") || strings.HasPrefix(value, "TMPDIR=") {
			continue
		}
		command.Env = append(command.Env, value)
	}
	command.Env = append(command.Env, "TACHYONCI_OCCUPIED_PORT_CHILD=1")
	command.Env = append(command.Env, "TMPDIR="+serviceTempDir)
	if coverageDir != "" {
		command.Env = append(command.Env, "GOCOVERDIR="+coverageDir)
	}
	for name, path := range map[string]string{
		"CONFIG_DIR": configDir, "DATA_DIR": filepath.Join(root, "data"),
		"CACHE_DIR": filepath.Join(root, "cache"), "LOG_DIR": filepath.Join(root, "logs"),
		"BACKUP_DIR": filepath.Join(root, "backups"), "DATABASE_DIR": filepath.Join(root, "database"),
	} {
		command.Env = append(command.Env, name+"="+path)
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("isolated occupied-port startup failed: %v\n%s", err, output)
	}
}

func TestScheduledTaskWrappersRespectCancellationAndAvailability(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := unavailableScheduledIntegration("maintenance")(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("unavailable integration with canceled context = %v, want context.Canceled", err)
	}
	if err := unavailableScheduledIntegration("maintenance")(context.Background()); err == nil || !strings.Contains(err.Error(), "maintenance") {
		t.Fatalf("unavailable integration error = %v, want integration name", err)
	}

	handlerCalled := false
	handler := func(context.Context) error {
		handlerCalled = true
		return nil
	}
	if err := scheduledFeatureHandler(false, handler)(context.Background()); err != nil || handlerCalled {
		t.Fatalf("disabled feature handler = %v, called=%v; want no-op", err, handlerCalled)
	}
	if err := scheduledFeatureHandler(true, handler)(context.Background()); err != nil || !handlerCalled {
		t.Fatalf("enabled feature handler = %v, called=%v; want delegated call", err, handlerCalled)
	}

	if err := databasePingHandler(nil)(context.Background()); err == nil || !strings.Contains(err.Error(), "database is unavailable") {
		t.Fatalf("nil database ping error = %v, want unavailable", err)
	}
	if err := torHealthHandler(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("Tor health with canceled context = %v, want context.Canceled", err)
	}
}

func TestBackupOptionsPreserveConfiguredPasswordAndRetention(t *testing.T) {
	root := mainTempDir(t)
	paths := map[string]string{
		"CONFIG_DIR":   filepath.Join(root, "config"),
		"DATA_DIR":     filepath.Join(root, "data"),
		"CACHE_DIR":    filepath.Join(root, "cache"),
		"LOG_DIR":      filepath.Join(root, "logs"),
		"BACKUP_DIR":   filepath.Join(root, "backups"),
		"DATABASE_DIR": filepath.Join(root, "database"),
	}
	for name, path := range paths {
		t.Setenv(name, path)
	}

	cfg := &config.Config{
		Database: config.DatabaseConfig{Type: "postgres"},
		Server: config.ServerSettings{Backup: config.BackupConfig{
			Enabled:           true,
			HourlyEnabled:     true,
			EncryptionEnabled: true,
			Password:          "test-only-backup-password",
			Retention: config.BackupRetentionConfig{
				MaxBackups: 3, KeepWeekly: 2, KeepMonthly: 4,
				KeepYearly: 1, MaxTotalSize: "12GiB",
			},
		}},
	}
	options, err := backupOptions(cfg)
	if err != nil {
		t.Fatalf("backupOptions() error = %v", err)
	}
	if options.ConfigDir != paths["CONFIG_DIR"] || options.DataDir != paths["DATA_DIR"] ||
		options.DatabaseDir != paths["DATABASE_DIR"] || options.BackupDir != paths["BACKUP_DIR"] {
		t.Fatalf("backupOptions() paths = (%q, %q, %q, %q), want configured paths", options.ConfigDir, options.DataDir, options.DatabaseDir, options.BackupDir)
	}
	if options.Driver != "postgres" || options.Password != cfg.Server.Backup.Password ||
		options.MaxBackups != 3 || options.KeepWeekly != 2 || options.KeepMonthly != 4 ||
		options.KeepYearly != 1 || options.MaxTotalSize != "12GiB" {
		t.Fatalf("backupOptions() omitted configured driver, encryption, or retention policy: %+v", options)
	}
	if !options.IncludeSSL || !options.IncludeData || options.BackupVolumeBytes <= 0 {
		t.Fatalf("backupOptions() safety/content settings = %+v, want SSL and data inclusion plus volume capacity", options)
	}
}

func TestBackupFeatureHandlerSkipsDisabledBackups(t *testing.T) {
	dir := filepath.Join(mainTempDir(t), "must-not-be-created")
	called := false
	handler := backupFeatureHandler(false, func(context.Context) error {
		called = true
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		return nil
	})
	if err := handler(context.Background()); err != nil {
		t.Fatalf("disabled backup handler error = %v, want nil", err)
	}
	if called {
		t.Fatal("disabled backup handler invoked its backup operation")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("disabled backup handler created backup path; stat error = %v", err)
	}
}

func TestScheduledHandlerAvailabilityAndCancellation(t *testing.T) {
	ctx := context.Background()
	if err := statelessSessionCleanupHandler(ctx); err != nil {
		t.Fatalf("stateless session cleanup: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := statelessSessionCleanupHandler(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled stateless cleanup error = %v", err)
	}
	called := false
	handler := scheduledFeatureHandler(true, func(context.Context) error { called = true; return nil })
	if err := handler(ctx); err != nil || !called {
		t.Fatalf("enabled scheduled handler called=%t error=%v", called, err)
	}
	called = false
	if err := scheduledFeatureHandler(false, func(context.Context) error { called = true; return nil })(ctx); err != nil || called {
		t.Fatalf("disabled scheduled handler called=%t error=%v", called, err)
	}
	if err := backupFeatureHandler(false, func(context.Context) error { return errors.New("must not run") })(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("disabled backup handler cancellation = %v", err)
	}
	if err := overlayHealthHandler(nil, true)(ctx); err != nil {
		t.Fatalf("health handler without server: %v", err)
	}
	if err := overlayHealthHandler(nil, true)(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled overlay health handler = %v", err)
	}
	if err := databasePingHandler(nil)(ctx); err == nil {
		t.Fatal("database ping accepted a missing database")
	}
}

func TestSessionCleanupExpiresWebhookDeliveries(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now().UTC().Unix()
	if _, err := db.Exec(ctx, "INSERT INTO webhook_deliveries (provider, delivery_id, received_at) VALUES (?, ?, ?), (?, ?, ?)", "github", "expired", now-24*60*60-1, "github", "current", now); err != nil {
		t.Fatal(err)
	}
	if err := sessionCleanupHandler(db)(ctx); err != nil {
		t.Fatalf("session cleanup: %v", err)
	}
	var count int
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM webhook_deliveries").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("webhook delivery records after session cleanup = %d, want one current record", count)
	}
	var deliveryID string
	if err := db.QueryRow(ctx, "SELECT delivery_id FROM webhook_deliveries").Scan(&deliveryID); err != nil {
		t.Fatal(err)
	}
	if deliveryID != "current" {
		t.Fatalf("remaining delivery id = %q, want current", deliveryID)
	}
}
