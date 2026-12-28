package database

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestRotateAppSecretIsAtomicAndRefusesSecondRotationDuringOverlap(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := (&SQLiteDriver{}).Migrate(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	db := &Database{primary: sqlDB, dbType: "sqlite"}
	initial, _, err := db.InitializeGeneratedAppSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	oldValue := base64.StdEncoding.EncodeToString(initial["cookie_signing_key"])
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	if _, err := sqlDB.ExecContext(ctx, "UPDATE app_secrets SET updated_at = ? WHERE name = ?", now.Add(-100*24*time.Hour).Format(time.RFC3339Nano), "cookie_signing_key"); err != nil {
		t.Fatal(err)
	}
	current, found, err := db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if err != nil || !found {
		t.Fatalf("GetAppSecretRecord() = (%+v, %t, %v)", current, found, err)
	}
	intent := `{"actor":"system","reason":"scheduled","source":"local","started_at":"2026-12-15T12:00:00Z","rotation_id":"test-rotation"}`
	newKey, err := db.RotateAppSecret(ctx, "cookie_signing_key", 32, current.Version, 7*24*time.Hour, intent, now)
	if err != nil {
		t.Fatalf("RotateAppSecret() error = %v", err)
	}
	if len(newKey) != 32 || strings.EqualFold(oldValue, base64.StdEncoding.EncodeToString(newKey)) {
		t.Fatal("rotation did not install a distinct 32-byte key")
	}
	values, err := db.GetAppSecretValues(ctx, "cookie_signing_key", "cookie_signing_key_previous", "cookie_signing_key_previous_until", "cookie_signing_key_rotation_audit")
	if err != nil {
		t.Fatal(err)
	}
	if values["cookie_signing_key_previous"] != oldValue || values["cookie_signing_key"] != base64.StdEncoding.EncodeToString(newKey) || values["cookie_signing_key_rotation_audit"] != intent {
		t.Fatalf("rotation key ring and intent were not committed together: %#v", values)
	}
	var version int64
	var updatedAt string
	if err := sqlDB.QueryRowContext(ctx, "SELECT version, updated_at FROM app_secrets WHERE name = ?", "cookie_signing_key").Scan(&version, &updatedAt); err != nil {
		t.Fatal(err)
	}
	if version != current.Version+1 || updatedAt != now.Format(time.RFC3339Nano) {
		t.Fatalf("rotated metadata = (%d, %q), want version %d at %q", version, updatedAt, current.Version+1, now.Format(time.RFC3339Nano))
	}
	if _, err := db.RotateAppSecret(ctx, "cookie_signing_key", 32, version, 7*24*time.Hour, intent, now.Add(time.Minute)); err == nil {
		t.Fatal("second rotation replaced a previous key still inside its overlap")
	}
	after, _, err := db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if err != nil || after.Version != version || values["cookie_signing_key_rotation_audit"] != intent {
		t.Fatalf("refused rotation changed committed state: record=%+v error=%v", after, err)
	}
}

func TestEncryptionKeyRotationIntentAndPreviousValueAreSeparateDurableSteps(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := (&SQLiteDriver{}).Migrate(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	db := &Database{primary: sqlDB, dbType: "sqlite"}
	intent := `{"actor":"cli:root","reason":"operator rotation","source":"local","started_at":"2026-12-18T12:00:00Z","rotation_id":"rotation-1"}`
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	if err := db.BeginAppSecretRotationIntent(ctx, "encryption_key", intent, now); err != nil {
		t.Fatalf("BeginAppSecretRotationIntent() error = %v", err)
	}
	if value, found, err := db.GetAppSecretValue(ctx, "encryption_key_rotation_audit"); err != nil || !found || value != intent {
		t.Fatalf("persisted rotation intent = (%q, %t, %v)", value, found, err)
	}
	if err := db.CommitAppSecretRotationPrevious(ctx, "encryption_key", "enc:v1:wrapped-old-key", intent, 30*24*time.Hour, now); err != nil {
		t.Fatalf("CommitAppSecretRotationPrevious() error = %v", err)
	}
	values, err := db.GetAppSecretValues(ctx, "encryption_key_previous", "encryption_key_previous_until", "encryption_key_rotation_audit")
	if err != nil {
		t.Fatal(err)
	}
	if values["encryption_key_previous"] != "enc:v1:wrapped-old-key" || values["encryption_key_rotation_audit"] != intent || values["encryption_key_previous_until"] != now.Add(30*24*time.Hour).Format(time.RFC3339Nano) {
		t.Fatalf("persisted previous-key rotation state = %#v", values)
	}
	if err := db.BeginAppSecretRotationIntent(ctx, "encryption_key", "another intent", now.Add(time.Minute)); err == nil {
		t.Fatal("BeginAppSecretRotationIntent() allowed a second active rotation")
	}
}
