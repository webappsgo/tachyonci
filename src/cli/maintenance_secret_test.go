package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestSecretRotationRequiresSupportedName(t *testing.T) {
	err := runMaintenanceSecret([]string{"rotate", "cookie_signing_key"})
	if err == nil || !strings.Contains(err.Error(), "unsupported secret rotation") {
		t.Fatalf("runMaintenanceSecret() error = %v, want unsupported secret rotation", err)
	}
}

func TestSecretRotationConfirmationIsExact(t *testing.T) {
	if err := confirmSecretRotation("installation_secret", "installation_secret "); err == nil {
		t.Fatal("accepted non-exact confirmation")
	}
	if err := confirmSecretRotation("encryption_key", "wrong"); err == nil {
		t.Fatal("accepted a different secret name as confirmation")
	}
}

func TestSecretRotationHealthRejectsClusterSQLite(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := checkCLIRotationHealth(ctx, db, &config.ServerConfig{}); err != nil {
		t.Fatalf("healthy local database rejected: %v", err)
	}
	appConfig := &config.ServerConfig{}
	appConfig.Cluster.Enabled = true
	if err := checkCLIRotationHealth(ctx, db, appConfig); err == nil || !strings.Contains(err.Error(), "shared remote database") {
		t.Fatalf("cluster SQLite health error = %v, want shared remote database error", err)
	}
}

func TestNewCLIRotationServiceRequiresDependencies(t *testing.T) {
	if _, err := newCLIRotationService(nil, nil, nil); err == nil {
		t.Fatal("newCLIRotationService() accepted missing dependencies")
	}
}

func TestLogCLIRotationAttemptAuditsSanitizedReasonAndFailure(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service := audit.NewService(audit.NewSQLRepositoryWithDatabase(db), &audit.Config{Enabled: true})
	reason := "planned rotation\nwith safe reason"
	if err := logCLIRotationAttempt(ctx, service, "encryption_key", "cli:root", reason, false, nil); err != nil {
		t.Fatal(err)
	}
	operationErr := errors.New("rotation failed")
	if err := logCLIRotationAttempt(ctx, service, "installation_secret", "cli:root", reason, false, operationErr); !errors.Is(err, operationErr) {
		t.Fatalf("logCLIRotationAttempt() error = %v, want operation failure", err)
	}
	rows, err := db.Query(ctx, "SELECT action, details, success FROM audit_log ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close audit rows: %v", err)
		}
	})
	wantActions := []string{"security.encryption_key_rotated", "security.installation_secret_rotated"}
	for index, wantAction := range wantActions {
		if !rows.Next() {
			t.Fatalf("missing audit event %q", wantAction)
		}
		var action, details string
		var success bool
		if err := rows.Scan(&action, &details, &success); err != nil {
			t.Fatal(err)
		}
		if action != wantAction || success || strings.ContainsAny(details, "\r\n\x00") || !strings.Contains(details, "reason=planned rotation with safe reason") {
			t.Errorf("audit event %d = %q, %q, %t", index, action, details, success)
		}
		if index == 1 && !strings.Contains(details, "outcome=failed") {
			t.Errorf("failed audit event details = %q, want outcome=failed", details)
		}
	}
	if rows.Next() {
		t.Fatal("unexpected extra audit event")
	}
}

func TestSanitizeRotationAuditText(t *testing.T) {
	if got := sanitizeRotationAuditText("  first\nsecond\r\nthird\x00 "); got != "first second  third " {
		t.Fatalf("sanitizeRotationAuditText() = %q", got)
	}
}
