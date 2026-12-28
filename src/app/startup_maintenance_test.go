package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
)

func TestRoleMigrationFailureEntersMaintenanceAndRecovers(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TMPDIR", root)
	t.Setenv("LOG_DIR", filepath.Join(root, "logs"))
	t.Setenv("BACKUP_DIR", filepath.Join(root, "backups"))
	dsn := filepath.Join(root, "server.db")
	cfg := &config.Config{
		Server: config.ServerSettings{
			Host: "127.0.0.1", Mode: "production", AdminPath: "administration", APIVersion: "v1",
			Maintenance: config.MaintenanceConfig{RetryInterval: 100 * time.Millisecond, NotifyOnEnter: false, NotifyOnExit: false},
		},
		Database: config.DatabaseConfig{Type: "sqlite", DSN: dsn, MaxConns: 2, MaxIdleConn: 1},
	}
	initial, err := database.New(context.Background(), cfg.Database)
	if err != nil {
		t.Fatalf("create valid database fixture: %v", err)
	}
	if err := initial.Close(); err != nil {
		t.Fatalf("close valid database fixture: %v", err)
	}
	usersPath := filepath.Join(root, database.UsersDatabase)
	usersDB, err := sql.Open("sqlite", usersPath)
	if err != nil {
		t.Fatalf("open users database fixture: %v", err)
	}
	if _, err := usersDB.Exec(`DROP TABLE server_roles`); err != nil {
		_ = usersDB.Close()
		t.Fatalf("drop valid role catalogue: %v", err)
	}
	if _, err := usersDB.Exec(`CREATE TABLE server_roles (id INTEGER PRIMARY KEY)`); err != nil {
		_ = usersDB.Close()
		t.Fatalf("create invalid role catalogue: %v", err)
	}
	if err := usersDB.Close(); err != nil {
		t.Fatalf("close invalid users database fixture: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().(*net.TCPAddr)
	cfg.Server.Port = address.Port
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		db      *database.Database
		servers *http.Server
		err     error
	}
	done := make(chan result, 1)
	go func() {
		db, runtimeServer, _, _, err := openDatabaseWithMaintenance(ctx, cfg, listener)
		done <- result{db: db, servers: runtimeServer, err: err}
	}()

	client := &http.Client{Timeout: time.Second}
	endpoint := "http://" + address.String() + "/server/healthz"
	deadline := time.Now().Add(5 * time.Second)
	maintenanceVisible := false
	for time.Now().Before(deadline) {
		request, requestErr := http.NewRequest(http.MethodGet, endpoint, nil)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		request.Header.Set("Accept", "application/json")
		response, requestErr := client.Do(request)
		if requestErr == nil {
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil {
				t.Fatalf("read migration maintenance response: %v", readErr)
			}
			if response.StatusCode == http.StatusServiceUnavailable && strings.Contains(string(body), `"status":"maintenance"`) {
				maintenanceVisible = true
				break
			}
		}
		select {
		case completed := <-done:
			t.Fatalf("startup left maintenance before role schema repair: %v", completed.err)
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !maintenanceVisible {
		t.Fatal("role migration failure did not expose startup maintenance health")
	}

	usersDB, err = sql.Open("sqlite", usersPath)
	if err != nil {
		t.Fatalf("reopen users database for repair: %v", err)
	}
	if _, err := usersDB.Exec(`DROP TABLE server_roles`); err != nil {
		_ = usersDB.Close()
		t.Fatalf("remove invalid role catalogue: %v", err)
	}
	if err := usersDB.Close(); err != nil {
		t.Fatalf("close repaired users database: %v", err)
	}

	select {
	case recovered := <-done:
		if recovered.err != nil || recovered.db == nil || recovered.servers == nil {
			t.Fatalf("startup recovery result = database %v, servers %v, error %v", recovered.db != nil, recovered.servers != nil, recovered.err)
		}
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), time.Second)
		defer shutdownCancel()
		if err := recovered.servers.Shutdown(shutdownCtx); err != nil {
			t.Errorf("shut down recovered HTTP server: %v", err)
		}
		if err := recovered.db.Close(); err != nil {
			t.Errorf("close recovered database: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("startup did not recover after the role schema was repaired")
	}
}

func TestDatabaseStartupMaintenanceRetriesExhaustsCleansAndShutsDown(t *testing.T) {
	root := t.TempDir()
	logDirectory := filepath.Join(root, "logs")
	backupDirectory := filepath.Join(root, "backups")
	tempOrgDirectory := filepath.Join(root, paths.ProjectOrg, paths.InternalName, "runs")
	for _, directory := range []string{logDirectory, backupDirectory, tempOrgDirectory} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TMPDIR", root)
	t.Setenv("LOG_DIR", logDirectory)
	t.Setenv("BACKUP_DIR", backupDirectory)
	oldLog := filepath.Join(logDirectory, "server.log.1.gz")
	if err := os.WriteFile(oldLog, []byte("expired log"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTempDir := filepath.Join(tempOrgDirectory, paths.InternalName+"-maintenance-test")
	if err := os.Mkdir(oldTempDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldTemp := filepath.Join(oldTempDir, "expired.tmp")
	if err := os.WriteFile(oldTemp, []byte("expired temp"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-8 * 24 * time.Hour)
	for _, path := range []string{oldLog, oldTemp} {
		if err := os.Chtimes(path, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}

	previousVolumeSpace := maintenanceVolumeSpace
	maintenanceVolumeSpace = func(string) (int64, int64, error) { return 100, 0, nil }
	t.Cleanup(func() { maintenanceVolumeSpace = previousVolumeSpace })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().(*net.TCPAddr)
	cfg := &config.Config{
		Server: config.ServerSettings{
			Host: "127.0.0.1", Port: address.Port, Mode: "production", AdminPath: "administration", APIVersion: "v1",
			Maintenance: config.MaintenanceConfig{
				RetryInterval: 20 * time.Millisecond, MaxAttempts: 1, DiskThreshold: 90,
				LogRetentionDays: 1, NotifyOnEnter: false, NotifyOnExit: false,
			},
			Logs: config.LoggingConfig{Audit: config.LogKindConfig{Enabled: true, Rotate: "daily", Keep: "30d"}},
		},
		Database: config.DatabaseConfig{Type: "unsupported-test-driver"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct{ err error }
	done := make(chan result, 1)
	go func() {
		_, _, _, _, err := openDatabaseWithMaintenance(ctx, cfg, listener)
		done <- result{err: err}
	}()

	client := &http.Client{Timeout: 200 * time.Millisecond}
	endpoint := "http://" + address.String() + "/server/healthz"
	deadline := time.Now().Add(3 * time.Second)
	exhausted := false
	for time.Now().Before(deadline) {
		request, requestErr := http.NewRequest(http.MethodGet, endpoint, nil)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		request.Header.Set("Accept", "application/json")
		response, requestErr := client.Do(request)
		if requestErr == nil {
			var health struct {
				Maintenance struct {
					SelfHealing struct {
						Attempts  int  `json:"attempts"`
						Exhausted bool `json:"exhausted"`
					} `json:"self_healing"`
				} `json:"maintenance"`
			}
			decodeErr := json.NewDecoder(response.Body).Decode(&health)
			_ = response.Body.Close()
			if response.StatusCode != http.StatusServiceUnavailable || decodeErr != nil {
				t.Fatalf("maintenance health response = %d, decode error %v", response.StatusCode, decodeErr)
			}
			if health.Maintenance.SelfHealing.Attempts == 1 && health.Maintenance.SelfHealing.Exhausted {
				if response.Header.Get("Retry-After") != "" {
					t.Fatalf("exhausted health response retained Retry-After: %q", response.Header.Get("Retry-After"))
				}
				exhausted = true
				break
			}
		}
		select {
		case completed := <-done:
			t.Fatalf("maintenance server exited before exhaustion: %v", completed.err)
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !exhausted {
		t.Fatal("database recovery did not report exhausted after the configured retry")
	}
	if _, err := os.Stat(oldLog); !os.IsNotExist(err) {
		t.Fatalf("disk-pressure cleanup retained expired log: %v", err)
	}
	if _, err := os.Stat(oldTemp); err != nil {
		t.Fatalf("disk-pressure cleanup unexpectedly removed scheduled temp run: %v", err)
	}
	cancel()
	select {
	case completed := <-done:
		if !errors.Is(completed.err, context.Canceled) {
			t.Fatalf("maintenance shutdown error = %v, want context.Canceled", completed.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("maintenance server did not stop after cancellation")
	}
	if _, err := client.Get(endpoint); err == nil {
		t.Fatal("maintenance HTTP listener remained available after shutdown")
	}
	auditData, err := os.ReadFile(filepath.Join(logDirectory, "audit.log"))
	if err != nil {
		t.Fatalf("read maintenance audit log: %v", err)
	}
	for _, action := range []string{"server.maintenance_entered", "server.disk_pressure_cleanup", "server.self_healing_exhausted"} {
		if !strings.Contains(string(auditData), action) {
			t.Errorf("audit log does not contain %s", action)
		}
	}
}
