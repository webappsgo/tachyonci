package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestParsePGPMaintenanceOptions(t *testing.T) {
	options, err := parsePGPMaintenanceOptions([]string{"--confirm", "EXPORT PGP KEY", "--reason", "scheduled key archive", "--output", "private.asc"})
	if err != nil {
		t.Fatal(err)
	}
	if options.confirm != "EXPORT PGP KEY" || options.reason != "scheduled key archive" || options.output != "private.asc" {
		t.Fatalf("unexpected parsed options: %+v", options)
	}
	if _, err := parsePGPMaintenanceOptions([]string{"--token", "secret"}); err == nil {
		t.Fatal("accepted token as a command-line argument")
	}
}

func TestValidatePGPActionInputs(t *testing.T) {
	valid := pgpMaintenanceOptions{confirm: "DELETE PGP KEY", reason: "remove compromised key"}
	if err := validatePGPActionInputs(valid, "DELETE PGP KEY"); err != nil {
		t.Fatalf("valid sensitive action inputs rejected: %v", err)
	}
	for _, invalid := range []pgpMaintenanceOptions{
		{confirm: "DELETE", reason: valid.reason},
		{confirm: valid.confirm, reason: "short"},
		{confirm: valid.confirm, reason: string(make([]rune, 501))},
	} {
		if err := validatePGPActionInputs(invalid, "DELETE PGP KEY"); err == nil {
			t.Errorf("accepted invalid inputs: %+v", invalid)
		}
	}
}

func TestRunMaintenancePGPRejectsInvalidCommandsBeforeLoadingRuntime(t *testing.T) {
	for _, parts := range [][]string{nil, {"unknown"}, {"export"}, {"export", "public"}, {"import"}, {"delete", "--unknown", "value"}, {"export", "private", "--output"}} {
		err := runMaintenancePGP(parts)
		if err == nil {
			t.Errorf("runMaintenancePGP(%q) unexpectedly succeeded", parts)
		}
	}
}

func TestMaintenanceCommandArgsReturnsArgumentsAfterMaintenanceCommand(t *testing.T) {
	previous := os.Args
	os.Args = []string{"tachyonci", "--maintenance", "pgp", "export", "private", "--output", "key.asc"}
	t.Cleanup(func() { os.Args = previous })
	got := maintenanceCommandArgs("export")
	if strings.Join(got, " ") != "export private --output key.asc" {
		t.Fatalf("maintenanceCommandArgs() = %q", got)
	}
}

func TestValidatePGPTokenFileOwnerAcceptsCallerOwnedFile(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(filename, []byte("opaque-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filename)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateTokenFileOwner(info); err != nil {
		t.Fatalf("caller-owned token file was rejected: %v", err)
	}
}

func TestAllowPGPActionEnforcesActorAndPrivateExportLimits(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	actor := pgpCLIActor{id: "cli:test"}
	for i := 0; i < 5; i++ {
		allowed, err := allowPGPAction(ctx, db, actor, "delete", now)
		if err != nil || !allowed {
			t.Fatalf("sensitive action %d = %v, %v; want allowed", i+1, allowed, err)
		}
	}
	if allowed, err := allowPGPAction(ctx, db, actor, "delete", now); err != nil || allowed {
		t.Fatalf("sixth sensitive action = %v, %v; want rate limited", allowed, err)
	}
	exportActor := pgpCLIActor{id: "cli:export"}
	if allowed, err := allowPGPAction(ctx, db, exportActor, "export", now); err != nil || !allowed {
		t.Fatalf("first private export = %v, %v; want allowed", allowed, err)
	}
	if allowed, err := allowPGPAction(ctx, db, exportActor, "export", now); err != nil || allowed {
		t.Fatalf("second private export = %v, %v; want rate limited", allowed, err)
	}
	if allowed, err := allowPGPAction(ctx, nil, actor, "delete", now); err == nil || allowed {
		t.Fatalf("missing rate-limit database = %v, %v; want error", allowed, err)
	}
}

func TestRecordPGPActionWritesSanitizedAuditDetails(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service := audit.NewService(audit.NewSQLRepositoryWithDatabase(db), &audit.Config{Enabled: true})
	actor := pgpCLIActor{id: "cli:root"}
	if err := recordPGPAction(ctx, service, actor, "export", "line one\nline two\r\n", true, nil); err != nil {
		t.Fatal(err)
	}
	var action, details, actorID string
	if err := db.QueryRow(ctx, "SELECT action, details, actor_id FROM audit_log WHERE action = ?", "security.private_key_exported").Scan(&action, &details, &actorID); err != nil {
		t.Fatal(err)
	}
	if action != "security.private_key_exported" || actorID != actor.id || strings.ContainsAny(details, "\r\n") || !strings.Contains(details, "line one line two") {
		t.Fatalf("unexpected PGP audit event: action=%q details=%q actor=%q", action, details, actorID)
	}
	actionErr := errors.New("key file unavailable")
	if err := recordPGPAction(ctx, service, actor, "delete", "confirmed deletion", false, actionErr); !errors.Is(err, actionErr) {
		t.Fatalf("recordPGPAction() returned %v, want action error", err)
	}
}

func TestWriteSensitiveFileCreatesExclusiveOwnerOnlyOutput(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "nested", "private.asc")
	if err := writeSensitiveFile(filename, []byte("private-key")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filename)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %04o; want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(filename)
	if err != nil || string(data) != "private-key" {
		t.Fatalf("private key contents = %q, %v", data, err)
	}
	if err := writeSensitiveFile(filename, []byte("replacement")); err == nil {
		t.Fatal("existing private key output was overwritten")
	}
	if err := writeSensitiveFile(".", nil); err == nil {
		t.Fatal("empty private key output path was accepted")
	}
}

func TestNewPGPAuditServiceUsesDatabaseRepositoryWhenFileAuditDisabled(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service, err := newPGPAuditService(&config.ServerConfig{}, db)
	if err != nil || service == nil {
		t.Fatalf("newPGPAuditService() = %v, %v", service, err)
	}
}

func TestRunMaintenancePGPDeleteRevokesMetadataAndAuditsAction(t *testing.T) {
	if !isElevated() {
		t.Skip("the destructive maintenance command requires the elevated CLI actor")
	}
	setupMaintenanceTestConfig(t)
	ctx := context.Background()
	appConfig, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.New(ctx, appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSecurityPGPKeyMetadata(ctx); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO security_pgp_key_metadata (id, fingerprint, created_at, expires_at, revoked) VALUES (1, ?, ?, ?, FALSE)", "0123456789ABCDEF0123456789ABCDEF01234567", "2026-01-01T00:00:00Z", "2028-01-01T00:00:00Z"); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := runMaintenancePGP([]string{"delete", "--confirm", "DELETE PGP KEY", "--reason", "remove compromised key"}); err != nil {
		t.Fatalf("runMaintenancePGP(delete) error = %v", err)
	}
	db, err = database.New(ctx, appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var revoked bool
	if err := db.QueryRow(ctx, "SELECT revoked FROM security_pgp_key_metadata WHERE id = 1").Scan(&revoked); err != nil || !revoked {
		t.Fatalf("PGP metadata revoked = %v, error = %v", revoked, err)
	}
	var actor, action, details string
	var success bool
	if err := db.QueryRow(ctx, "SELECT username, action, details, success FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1", "security.keypair_deleted").Scan(&actor, &action, &details, &success); err != nil {
		t.Fatal(err)
	}
	if actor != "cli:root" || action != "security.keypair_deleted" || !strings.HasPrefix(details, "source=local reason=remove compromised key") || !success {
		t.Fatalf("unexpected PGP delete audit event: actor=%q action=%q details=%q success=%v", actor, action, details, success)
	}
}

func TestRunMaintenancePGPExportAndImportFailuresAreAudited(t *testing.T) {
	if !isElevated() {
		t.Skip("the sensitive maintenance commands require the elevated CLI actor")
	}
	setupMaintenanceTestConfig(t)
	if err := runMaintenancePGP([]string{"export", "private", "--confirm", "EXPORT PGP KEY", "--reason", "scheduled private archive", "--output", filepath.Join(t.TempDir(), "private.asc")}); err == nil {
		t.Fatal("export without a stored private key unexpectedly succeeded")
	}
	if err := runMaintenancePGP([]string{"import", filepath.Join(t.TempDir(), "missing.asc"), "--confirm", "IMPORT PGP KEY", "--reason", "replace compromised key"}); err == nil {
		t.Fatal("import with a missing private-key file unexpectedly succeeded")
	}
	ctx := context.Background()
	appConfig, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.New(ctx, appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, expected := range []string{"security.private_key_exported", "security.keypair_imported"} {
		var success bool
		if err := db.QueryRow(ctx, "SELECT success FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1", expected).Scan(&success); err != nil || success {
			t.Fatalf("audit result for %s = %v, %v; want recorded failure", expected, success, err)
		}
	}
}
