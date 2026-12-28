package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/server"
	"github.com/webappsgo/tachyonci/src/ssl"
)

func TestMaintenanceMarkerIsConsumedOnce(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("DATA_DIR", dataDir)
	if recovered, err := takeMaintenanceMarker(); err != nil || recovered {
		t.Fatalf("takeMaintenanceMarker() without a marker = (%t, %v)", recovered, err)
	}
	if err := writeMaintenanceMarker(); err != nil {
		t.Fatalf("writeMaintenanceMarker() error = %v", err)
	}
	marker := filepath.Join(dataDir, "maintenance.active")
	info, err := os.Stat(marker)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("maintenance marker mode = %v, error = %v; want 0600", info, err)
	}
	if recovered, err := takeMaintenanceMarker(); err != nil || !recovered {
		t.Fatalf("takeMaintenanceMarker() with marker = (%t, %v)", recovered, err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("maintenance marker remains after recovery: %v", err)
	}
}

func TestDatabaseStartupRecoveryClearsMarkerAndRecordsAuditEvent(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	logDir := filepath.Join(root, "logs")
	t.Setenv("DATA_DIR", dataDir)
	t.Setenv("DATABASE_DIR", filepath.Join(dataDir, "db"))
	t.Setenv("LOG_DIR", logDir)
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeMaintenanceMarker(); err != nil {
		t.Fatalf("write maintenance marker: %v", err)
	}
	cfg := &config.Config{
		Database: config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(dataDir, "server.db"), MaxConns: 1, MaxIdleConn: 1},
		Server:   config.ServerSettings{Logs: config.LoggingConfig{Audit: config.LogKindConfig{Enabled: true, Rotate: "daily", Keep: "30d"}}},
	}
	db, servers, switcher, errCh, err := openDatabaseWithMaintenanceListeners(context.Background(), cfg, nil, nil)
	if err != nil {
		t.Fatalf("openDatabaseWithMaintenanceListeners() error = %v", err)
	}
	if db == nil || servers.HTTP != nil || servers.HTTPS != nil || switcher != nil || errCh != nil {
		t.Fatalf("successful startup returned db=%v servers=%+v switcher=%v errCh=%v", db != nil, servers, switcher, errCh)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "maintenance.active")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("maintenance marker remains after recovery: %v", err)
	}
	auditLog, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read recovery audit log: %v", err)
	}
	if !strings.Contains(string(auditLog), "server.maintenance_exited") || !strings.Contains(string(auditLog), "operator_restart") {
		t.Fatalf("recovery audit event missing: %s", auditLog)
	}
}

func TestStartupNotificationHelpersClassifyAndFormatValues(t *testing.T) {
	for _, test := range []struct {
		message string
		want    string
	}{
		{message: "request timeout", want: "timeout"},
		{message: "DNS challenge rejected", want: "challenge_failed"},
		{message: "certificate authority refused request", want: "acme_error"},
	} {
		if got := scheduledSSLErrorClass(errors.New(test.message)); got != test.want {
			t.Errorf("scheduledSSLErrorClass(%q) = %q, want %q", test.message, got, test.want)
		}
	}
	for _, test := range []struct {
		value int64
		want  string
	}{
		{value: 0, want: "0 B"},
		{value: 1024, want: "1.0 KiB"},
		{value: 1024 * 1024, want: "1.0 MiB"},
	} {
		if got := formatNotificationBytes(test.value); got != test.want {
			t.Errorf("formatNotificationBytes(%d) = %q, want %q", test.value, got, test.want)
		}
	}
}

func TestScheduledStartupHandlersHonorDisabledAndCancelledContexts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := statelessSessionCleanupHandler(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("statelessSessionCleanupHandler() error = %v, want context.Canceled", err)
	}
	if err := scheduledFeatureHandler(false, func(context.Context) error { return errors.New("must not run") })(context.Background()); err != nil {
		t.Fatalf("disabled scheduled feature = %v, want nil", err)
	}
	if err := scheduledFeatureHandler(false, nil)(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled disabled scheduled feature = %v, want context.Canceled", err)
	}
	if err := torHealthHandler(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Tor health handler = %v, want context.Canceled", err)
	}
	if err := overlayHealthHandler(nil, false)(context.Background()); err != nil {
		t.Fatalf("overlay health without server = %v, want nil", err)
	}
	if err := databasePingHandler(nil)(context.Background()); err == nil {
		t.Fatal("databasePingHandler(nil) succeeded")
	}
	if err := databasePingHandler(nil)(ctx); err == nil {
		t.Fatal("databasePingHandler(nil) ignored missing database")
	}
}

func TestDatabaseConnectionCheckHandlerAcceptsHealthySQLiteAndHonorsDisabledPolicy(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open SQLite database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	srv := &server.Server{}
	cfg := &config.Config{}
	if err := databaseConnectionCheckHandler(cfg, db, srv)(context.Background()); err != nil {
		t.Fatalf("disabled database notification check = %v, want nil", err)
	}
	cfg.Server.DatabaseErrorNotification.Enabled = true
	if err := databaseConnectionCheckHandler(cfg, db, srv)(context.Background()); err != nil {
		t.Fatalf("healthy SQLite database notification check = %v, want nil", err)
	}
}

func TestDiskCheckHandlerValidatesDependenciesAndDisabledPolicy(t *testing.T) {
	if err := diskCheckHandler(nil, nil)(context.Background()); err == nil {
		t.Fatal("diskCheckHandler() without dependencies succeeded")
	}
	cfg := &config.Config{}
	if err := diskCheckHandler(cfg, nil, &server.Server{})(context.Background()); err == nil {
		t.Fatal("diskCheckHandler() without a database succeeded")
	}
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open SQLite database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := diskCheckHandler(cfg, db, &server.Server{})(context.Background()); err != nil {
		t.Fatalf("disabled disk notification check = %v, want nil", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := diskCheckHandler(cfg, db, &server.Server{})(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled disk notification check = %v, want context.Canceled", err)
	}
}

func TestChallengeProviderSelectsConfiguredProtocol(t *testing.T) {
	if challengeProvider(nil, true) != nil {
		t.Fatal("challengeProvider(nil) returned a provider")
	}
	responders := ssl.NewChallengeResponders()
	if challengeProvider(responders, true) == nil || challengeProvider(responders, false) == nil {
		t.Fatal("challengeProvider() omitted a configured HTTP-01 or TLS-ALPN-01 provider")
	}
}

func TestSSLRenewalHandlerSkipsDisabledAndRejectsMissingManager(t *testing.T) {
	if err := sslRenewalHandler(nil, nil)(context.Background()); err != nil {
		t.Fatalf("disabled SSL renewal = %v, want nil", err)
	}
	cfg := &config.Config{}
	cfg.Server.TLSEnabled = true
	cfg.Server.TLSLetsEncrypt.Enabled = true
	if err := sslRenewalHandler(cfg, nil)(context.Background()); err == nil {
		t.Fatal("SSL renewal without a manager succeeded")
	}
}

func TestDatabaseConnectionCheckHandlesSavedStateAndCorruptState(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open SQLite database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cfg := &config.Config{}
	cfg.Server.DatabaseErrorNotification.Enabled = true
	const stateKey = "database_error_notification_state"
	if err := db.SetAppSecretValue(ctx, stateKey, `{"failures":1}`); err != nil {
		t.Fatal(err)
	}
	if err := databaseConnectionCheckHandler(cfg, db, &server.Server{})(ctx); err != nil {
		t.Fatalf("healthy database with prior failure state = %v", err)
	}
	if _, found, err := db.GetAppSecretValue(ctx, stateKey); err != nil || found {
		t.Fatalf("recovered database notification state found=%t error=%v", found, err)
	}
	if err := db.SetAppSecretValue(ctx, stateKey, "not-json"); err != nil {
		t.Fatal(err)
	}
	if err := databaseConnectionCheckHandler(cfg, db, &server.Server{})(ctx); err == nil {
		t.Fatal("database connection check accepted corrupt saved state")
	}
}

func TestDiskCheckHandlerChecksDeduplicatedVolumesWhenEnabled(t *testing.T) {
	root := t.TempDir()
	dataDir, logDir, backupDir := filepath.Join(root, "data"), filepath.Join(root, "logs"), filepath.Join(root, "backups")
	for _, directory := range []string{dataDir, logDir, backupDir} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("DATA_DIR", dataDir)
	t.Setenv("LOG_DIR", logDir)
	t.Setenv("BACKUP_DIR", backupDir)
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open SQLite database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cfg := &config.Config{}
	cfg.Server.DiskLowNotification.Enabled = true
	cfg.Server.DiskLowNotification.ThresholdPercent = 101
	if err := diskCheckHandler(cfg, db, &server.Server{})(context.Background()); err != nil {
		t.Fatalf("enabled disk notification check below threshold = %v", err)
	}
}

func TestStartupNotificationHelpersSkipWhenDeliveryIsNotConfigured(t *testing.T) {
	ctx := context.Background()
	notifyMaintenanceOperator(ctx, nil, "maintenance_entered", nil)
	notifyMaintenanceOperator(ctx, &config.Config{}, "maintenance_entered", nil)
	cfg := &config.Config{}
	cfg.Server.Email.Enabled = true
	cfg.Server.Maintenance.NotifyOnExit = true
	cfg.Server.Email.NotificationEmailDefaults = map[string]bool{"build_failed": true}
	notifyMaintenanceOperator(ctx, cfg, "maintenance_entered", nil)
	notifyMaintenanceRecovered(ctx, cfg, time.Now(), "healthy", "self_healing")
	notifyLifecycleEmail(ctx, cfg, "build_failed", nil)
	notifyLifecycleEmail(ctx, cfg, "disabled", nil)
	if err := notifySSLExpiry(ctx, nil, nil, nil, ssl.Certificate{}); err != nil {
		t.Fatalf("SSL expiry check with missing dependencies = %v", err)
	}
}
