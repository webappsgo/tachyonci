package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestMaintenanceAdminRecoveryWritesAuditEvent(t *testing.T) {
	setupMaintenanceTestConfig(t)
	appConfig, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	if !appConfig.Server.Logs.Audit.Enabled {
		t.Fatal("audit logging must be enabled for the recovery audit test")
	}
	ctx := context.Background()
	db, err := database.New(ctx, appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	store := admin.NewSetupTokenStore(paths.ConfigDir())
	token, _, err := store.Ensure(0)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	service := admin.NewService(db, users.NewService(db), store)
	if _, err := service.CreatePrimary(ctx, token, admin.CreateRequest{Username: "primary-admin", Password: "Correct-Horse-4Battery"}); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(writer, "credentials\nRECOVER PRIMARY ADMIN\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = reader
	t.Cleanup(func() {
		os.Stdin = oldStdin
		_ = reader.Close()
	})
	captureCLIOutput(t, func() {
		if err := runAdminRecoveryWithTTY(true); err != nil {
			t.Fatalf("runAdminRecoveryWithTTY(true) error = %v", err)
		}
	})

	db, err = database.New(ctx, appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var actor, action, resource, details string
	var success bool
	err = db.QueryRow(ctx, `SELECT username, action, resource, details, success FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1`, "security.admin_recovery").Scan(&actor, &action, &resource, &details, &success)
	if err != nil {
		t.Fatalf("read administrator recovery audit event: %v", err)
	}
	if actor != "cli:root" || action != "security.admin_recovery" || resource != "admin" || details != "scope=password_api" || !success {
		t.Fatalf("administrator recovery audit event = (%q, %q, %q, %q, %t)", actor, action, resource, details, success)
	}
	if _, err := os.Stat(filepath.Join(paths.ConfigDir(), "setup_token.txt")); err != nil {
		t.Fatalf("pending recovery token hash was not stored: %v", err)
	}
}

func TestMaintenanceAdminMFARecoveryIsSeparateAndAudited(t *testing.T) {
	setupMaintenanceTestConfig(t)
	appConfig, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := database.New(ctx, appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	store := admin.NewSetupTokenStore(paths.ConfigDir())
	setupToken, _, err := store.Ensure(0)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	service := admin.NewService(db, users.NewService(db), store)
	primary, err := service.CreatePrimary(ctx, setupToken, admin.CreateRequest{Username: "primary-admin", Password: "Correct-Horse-4Battery"})
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO totp_secrets (user_type, user_id, secret, state, created_at) VALUES ('admin', ?, 'encrypted-mfa', 'active', 1)`, primary.ID); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(writer, "mfa\nRESET PRIMARY ADMIN MFA\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = reader
	t.Cleanup(func() {
		os.Stdin = oldStdin
		_ = reader.Close()
	})
	output := captureCLIOutput(t, func() {
		if err := runAdminRecoveryWithTTY(true); err != nil {
			t.Fatalf("MFA recovery error = %v", err)
		}
	})
	if strings.Contains(output, "Setup token (shown once):") || !strings.Contains(output, "MFA methods were reset") {
		t.Fatalf("MFA recovery output disclosed a credential token or omitted completion: %q", output)
	}
	db, err = database.New(ctx, appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var passwordHash, details string
	if err := db.QueryRow(ctx, `SELECT password FROM admins WHERE id = ?`, primary.ID).Scan(&passwordHash); err != nil {
		t.Fatal(err)
	}
	var secretCount int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'admin' AND user_id = ?`, primary.ID).Scan(&secretCount); err != nil {
		t.Fatal(err)
	}
	if secretCount != 0 || passwordHash == "" {
		t.Fatalf("MFA reset changed credential or left MFA state: count=%d password-empty=%t", secretCount, passwordHash == "")
	}
	var action, resource string
	if err := db.QueryRow(ctx, `SELECT action, resource, details FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1`, "security.admin_recovery").Scan(&action, &resource, &details); err != nil {
		t.Fatal(err)
	}
	if action != "security.admin_recovery" || resource != "admin" || details != "scope=mfa" {
		t.Fatalf("MFA recovery audit event = (%q, %q, %q)", action, resource, details)
	}
}
