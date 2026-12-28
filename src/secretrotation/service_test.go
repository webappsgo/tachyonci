package secretrotation

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestRotationValidationAndIntentRoundTrip(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	service := &Service{DB: db, Audit: func(context.Context, string, map[string]any) error { return nil }}
	cases := []struct {
		name   string
		actor  string
		source string
		reason string
		want   string
	}{
		{name: "unsupported", actor: "admin", source: "local", reason: "planned key rotation", want: "unsupported"},
		{name: "encryption_key", actor: " ", source: "local", reason: "planned key rotation", want: "actor"},
		{name: "encryption_key", actor: "admin", source: "local", reason: "short", want: "reason"},
		{name: "encryption_key", actor: "admin", source: "local", reason: strings.Repeat("x", 501), want: "reason"},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			err := service.validate(tc.name, tc.actor, tc.source, tc.reason)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validate() error = %v, want text %q", err, tc.want)
			}
		})
	}
	if err := service.validate("encryption_key", " admin ", "local", " rotate key safely "); err != nil {
		t.Fatalf("validate() rejected valid rotation: %v", err)
	}
	if err := (&Service{}).validate("encryption_key", "admin", "local", "planned key rotation"); err == nil {
		t.Fatal("validate() accepted an unavailable service")
	}
	if err := (&Service{DB: db}).validate("encryption_key", "admin", "local", "planned key rotation"); err == nil {
		t.Fatal("validate() accepted a missing audit recorder")
	}

	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.FixedZone("test", -5*60*60))
	intent, encoded, err := newIntent(" admin ", " local ", " rotate key safely ", now)
	if err != nil {
		t.Fatal(err)
	}
	if intent.Actor != "admin" || intent.Source != "local" || intent.Reason != "rotate key safely" || intent.StartedAt.Location() != time.UTC || intent.Rotation == "" {
		t.Fatalf("newIntent() returned unexpected values: %+v", intent)
	}
	var decoded rotationIntent
	if err := json.Unmarshal([]byte(encoded), &decoded); err != nil || decoded != intent {
		t.Fatalf("encoded intent did not round-trip: %+v, %v", decoded, err)
	}
	if got, err := parseIntent(encoded); err != nil || got != intent {
		t.Fatalf("parseIntent() = %+v, %v; want %+v", got, err, intent)
	}
	for _, invalid := range []string{"{", `{"actor":"admin"}`, `{"actor":"admin","source":"local","reason":"short","started_at":"2026-12-18T12:00:00Z","rotation_id":"r"}`} {
		if _, err := parseIntent(invalid); err == nil {
			t.Errorf("parseIntent(%q) unexpectedly succeeded", invalid)
		}
	}
}

func TestRotationHealthAndCompletionPersistAuditBeforeClearingIntent(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	intent, encoded, err := newIntent("admin", "local", "planned key rotation", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.BeginAppSecretRotationIntent(ctx, "encryption_key", encoded, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := db.CommitAppSecretRotationPrevious(ctx, "encryption_key", "wrapped-key", encoded, time.Hour, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	service := &Service{DB: db}
	if err := service.healthy(ctx); err != nil {
		t.Fatalf("healthy() rejected a reachable database: %v", err)
	}
	if err := (&Service{DB: db, CheckHealthy: func(context.Context) error { return context.DeadlineExceeded }}).healthy(ctx); err == nil || !strings.Contains(err.Error(), "cluster is degraded") {
		t.Fatalf("healthy() with degraded cluster error = %v", err)
	}
	var eventName string
	service.Audit = func(_ context.Context, event string, fields map[string]any) error {
		eventName = event
		if fields["actor"] != intent.Actor || fields["source"] != intent.Source || fields["reason"] != intent.Reason || fields["recovered"] != true {
			t.Errorf("audit fields = %#v", fields)
		}
		return nil
	}
	if err := service.recordAndComplete(ctx, "encryption_key", "security.encryption_key_rotated", intent, encoded, true); err != nil {
		t.Fatalf("recordAndComplete() error = %v", err)
	}
	if eventName != "security.encryption_key_rotated" {
		t.Fatalf("audit event = %q", eventName)
	}
	values, err := db.GetAppSecretValues(ctx, "encryption_key_rotation_audit", "encryption_key_previous")
	if err != nil || values["encryption_key_rotation_audit"] != "" || values["encryption_key_previous"] != "wrapped-key" {
		t.Fatalf("rotation completion values = %#v, %v", values, err)
	}
}

func TestRotateInstallationSecretPersistsPreviousValueAndAuditsCompletion(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	oldSecret, _, err := db.GetOrCreateAppSecret(ctx, "installation_secret", 32)
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var audited bool
	service := &Service{
		DB: db, ConfigDir: configDir, Now: func() time.Time { return now },
		Audit: func(_ context.Context, event string, fields map[string]any) error {
			audited = true
			if event != "security.installation_secret_rotated" || fields["actor"] != "admin" || fields["source"] != "local" || fields["reason"] != "scheduled installation secret rotation" || fields["recovered"] != false {
				t.Errorf("rotation audit = %q, %#v", event, fields)
			}
			return nil
		},
	}
	if err := service.RotateInstallationSecret(ctx, "admin", "local", "scheduled installation secret rotation"); err != nil {
		t.Fatalf("RotateInstallationSecret() error = %v", err)
	}
	if !audited {
		t.Fatal("successful installation-secret rotation was not audited")
	}
	current, found, err := db.GetAppSecretRecord(ctx, "installation_secret")
	if err != nil || !found || current.Version != 2 {
		t.Fatalf("current installation secret = %+v, found %t, error %v", current, found, err)
	}
	if current.Value == base64.StdEncoding.EncodeToString(oldSecret) {
		t.Fatal("installation secret rotation reused the previous value")
	}
	values, err := db.GetAppSecretValues(ctx, "installation_secret_previous", "installation_secret_previous_until", "installation_secret_rotation_audit")
	if err != nil || values["installation_secret_previous"] != base64.StdEncoding.EncodeToString(oldSecret) || values["installation_secret_rotation_audit"] != "" {
		t.Fatalf("installation secret rotation state = %#v, %v", values, err)
	}
	until, err := time.Parse(time.RFC3339Nano, values["installation_secret_previous_until"])
	if err != nil || !until.Equal(now.Add(installationSecretGrace)) {
		t.Fatalf("previous installation-secret expiry = %q, %v", values["installation_secret_previous_until"], err)
	}
	if err := service.RotateInstallationSecret(ctx, "admin", "local", "scheduled installation secret rotation"); err == nil || !strings.Contains(err.Error(), "previous") {
		t.Fatalf("second rotation error = %v, want active grace-period refusal", err)
	}
}

func TestRecoverInstallationSecretRotationRetainsIntentWhenAuditFails(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, _, err := db.GetOrCreateAppSecret(ctx, "installation_secret", 32); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	intent, encoded, err := newIntent("admin", "local", "recover installation secret rotation", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.RotateAppSecretWithValue(ctx, "installation_secret", []byte(strings.Repeat("n", 32)), 1, installationSecretGrace, encoded, now); err != nil {
		t.Fatal(err)
	}
	service := &Service{DB: db, ConfigDir: t.TempDir(), Audit: func(_ context.Context, event string, fields map[string]any) error {
		if event != "security.installation_secret_rotated" || fields["actor"] != intent.Actor || fields["recovered"] != true {
			t.Errorf("recovery audit = %q, %#v", event, fields)
		}
		return errors.New("audit store unavailable")
	}}
	if err := service.RecoverInstallationSecretRotation(ctx); err == nil || !strings.Contains(err.Error(), "audit") {
		t.Fatalf("RecoverInstallationSecretRotation() error = %v, want audit failure", err)
	}
	values, err := db.GetAppSecretValues(ctx, "installation_secret_rotation_audit")
	if err != nil || values["installation_secret_rotation_audit"] != encoded {
		t.Fatalf("failed recovery did not preserve its intent: %#v, %v", values, err)
	}
}

func TestRecoverEncryptionKeyRotationNoIntentAndStagedKeyRequiresIntent(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	service := &Service{DB: db, ConfigDir: configDir, Audit: func(context.Context, string, map[string]any) error { return nil }}
	if err := service.RecoverEncryptionKeyRotation(ctx); err != nil {
		t.Fatalf("recovery without an intent or staged key failed: %v", err)
	}
	current := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	next := "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU="
	secrets := "server:\n  security:\n    encryption_key: " + current + "\n    encryption_key_version: 1\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secrets), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := config.StageEncryptionKeyRotation(current, next, 2, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := service.RecoverEncryptionKeyRotation(ctx); err == nil || !strings.Contains(err.Error(), "staged encryption key") {
		t.Fatalf("orphan staged-key recovery error = %v", err)
	}
}

func TestRotateEncryptionKeyRequiresRuntimeCallbacks(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service := &Service{DB: db, Audit: func(context.Context, string, map[string]any) error { return nil }}
	if err := service.RotateEncryptionKey(ctx, "admin", "local", "planned encryption key rotation"); err == nil || !strings.Contains(err.Error(), "runtime encryption-key reconfiguration") {
		t.Fatalf("RotateEncryptionKey() error = %v", err)
	}
}

func TestRotateEncryptionKeyPersistsStagePreviousValueAndAudit(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	current := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	secrets := "server:\n  security:\n    encryption_key: " + current + "\n    encryption_key_version: 1\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secrets), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var appliedKey string
	var reencrypted bool
	var audited bool
	service := &Service{
		DB: db, ConfigDir: configDir, EncryptionKey: current, EncryptionVersion: 1,
		Now: func() time.Time { return now },
		ApplyEncryptionKey: func(key string, version int) error {
			appliedKey = key
			if version != 2 {
				t.Errorf("applied encryption-key version = %d, want 2", version)
			}
			return nil
		},
		ReencryptDependents: func(_ context.Context, oldKey, newKey string) error {
			reencrypted = true
			if oldKey != current || newKey != appliedKey || newKey == oldKey {
				t.Errorf("re-encryption keys = %q -> %q", oldKey, newKey)
			}
			return nil
		},
		Audit: func(_ context.Context, event string, fields map[string]any) error {
			audited = true
			if event != "security.encryption_key_rotated" || fields["actor"] != "admin" || fields["source"] != "local" || fields["reason"] != "scheduled encryption key rotation" || fields["recovered"] != false {
				t.Errorf("encryption-key audit = %q, %#v", event, fields)
			}
			return nil
		},
	}
	if err := service.RotateEncryptionKey(ctx, "admin", "local", "scheduled encryption key rotation"); err != nil {
		t.Fatalf("RotateEncryptionKey() error = %v", err)
	}
	if !reencrypted || !audited || appliedKey == "" || service.EncryptionKey != appliedKey || service.EncryptionVersion != 2 {
		t.Fatalf("rotation callbacks/state: reencrypted=%t audited=%t key-applied=%t key-state=%t version=%d", reencrypted, audited, appliedKey != "", service.EncryptionKey == appliedKey, service.EncryptionVersion)
	}
	active, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil || !strings.Contains(string(active), appliedKey) || strings.Contains(string(active), current) || strings.Contains(string(active), "encryption_key_version: 1") {
		t.Fatalf("active secrets after rotation = %s, error %v", active, err)
	}
	if _, err := os.Stat(filepath.Join(configDir, "secrets.yml.new")); !os.IsNotExist(err) {
		t.Fatalf("staged secrets file remains after rotation: %v", err)
	}
	values, err := db.GetAppSecretValues(ctx, "encryption_key_previous", "encryption_key_previous_until", "encryption_key_rotation_audit")
	if err != nil || values["encryption_key_previous"] == "" || values["encryption_key_previous"] == current || values["encryption_key_rotation_audit"] != "" {
		t.Fatalf("encryption-key rotation state = %#v, %v", values, err)
	}
	previous, err := config.UnwrapPreviousEncryptionKey(values["encryption_key_previous"], appliedKey)
	if err != nil || previous != current {
		t.Fatalf("wrapped previous encryption key = %q, %v", previous, err)
	}
	until, err := time.Parse(time.RFC3339Nano, values["encryption_key_previous_until"])
	if err != nil || !until.Equal(now.Add(encryptionKeyGrace)) {
		t.Fatalf("previous encryption-key expiry = %q, %v", values["encryption_key_previous_until"], err)
	}
}

func TestRecoverEncryptionKeyRotationCompletesStagedIntent(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	current := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	next := "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU="
	secrets := "server:\n  security:\n    encryption_key: " + current + "\n    encryption_key_version: 1\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secrets), 0o600); err != nil {
		t.Fatal(err)
	}
	startedAt := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	intent, encodedIntent, err := newIntent("admin", "local", "recover staged encryption key", startedAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.BeginAppSecretRotationIntent(ctx, "encryption_key", encodedIntent, startedAt); err != nil {
		t.Fatal(err)
	}
	if err := config.StageEncryptionKeyRotation(current, next, 2, startedAt); err != nil {
		t.Fatal(err)
	}
	var applied, reencrypted, audited bool
	service := &Service{
		DB: db, ConfigDir: configDir, EncryptionKey: current, EncryptionVersion: 1,
		ApplyEncryptionKey: func(key string, version int) error {
			applied = true
			if key != next || version != 2 {
				t.Errorf("recovered runtime key = %q at version %d", key, version)
			}
			return nil
		},
		ReencryptDependents: func(_ context.Context, oldKey, newKey string) error {
			reencrypted = true
			if oldKey != current || newKey != next {
				t.Errorf("recovered re-encryption keys = %q -> %q", oldKey, newKey)
			}
			return nil
		},
		Audit: func(_ context.Context, event string, fields map[string]any) error {
			audited = true
			if event != "security.encryption_key_rotated" || fields["actor"] != intent.Actor || fields["source"] != intent.Source || fields["reason"] != intent.Reason || fields["recovered"] != true {
				t.Errorf("recovery audit = %q, %#v", event, fields)
			}
			return nil
		},
	}
	if err := service.RecoverEncryptionKeyRotation(ctx); err != nil {
		t.Fatalf("RecoverEncryptionKeyRotation() error = %v", err)
	}
	if !applied || !reencrypted || !audited || service.EncryptionKey != next || service.EncryptionVersion != 2 {
		t.Fatalf("recovery callbacks/state: applied=%t reencrypted=%t audited=%t key=%q version=%d", applied, reencrypted, audited, service.EncryptionKey, service.EncryptionVersion)
	}
	active, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil || !strings.Contains(string(active), next) || strings.Contains(string(active), current) {
		t.Fatalf("recovered active secrets = %s, error %v", active, err)
	}
	values, err := db.GetAppSecretValues(ctx, "encryption_key_previous", "encryption_key_rotation_audit")
	if err != nil || values["encryption_key_previous"] == "" || values["encryption_key_rotation_audit"] != "" {
		t.Fatalf("recovery state = %#v, %v", values, err)
	}
}
