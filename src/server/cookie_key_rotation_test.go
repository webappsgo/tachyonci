package server

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/node"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestCookieSigningKeyRotationDueNotDueAndPeerKeyRefresh(t *testing.T) {
	ctx := context.Background()
	srv := newRouterIntegrationServer(t)
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), &audit.Config{Enabled: true})
	account, err := srv.userService.Register(ctx, &users.CreateUserRequest{
		Username: "rotation-user", Email: "rotation-user@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	peer, err := users.NewAuthManager(srv.config.EncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	peer.SetSessionDatabase(srv.db)
	oldToken, err := peer.GenerateToken(account)
	if err != nil {
		t.Fatal(err)
	}
	ctxNow := time.Now().UTC()
	if _, err := srv.db.Exec(ctx, "UPDATE app_secrets SET updated_at = ? WHERE name = ?", ctxNow.Add(-100*24*time.Hour).Format(time.RFC3339Nano), "cookie_signing_key"); err != nil {
		t.Fatal(err)
	}
	before, found, err := srv.db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if err != nil || !found {
		t.Fatalf("read prior key record: found=%t error=%v", found, err)
	}
	if err := srv.rotateCookieSigningKeyIfDue(ctx, ctxNow); err != nil {
		t.Fatalf("rotate due cookie signing key: %v", err)
	}
	after, found, err := srv.db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if err != nil || !found || after.Version != before.Version+1 {
		t.Fatalf("rotated key record = (%+v, %t, %v), want version %d", after, found, err, before.Version+1)
	}
	if _, err := peer.ValidateToken(oldToken); err != nil {
		t.Fatalf("peer manager rejected old-key cookie during overlap: %v", err)
	}
	newToken, err := srv.authManager.GenerateToken(account)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.ValidateToken(newToken); err != nil {
		t.Fatalf("peer manager did not observe the rotated current key: %v", err)
	}
	if err := srv.rotateCookieSigningKeyIfDue(ctx, ctxNow.Add(time.Minute)); err != nil {
		t.Fatalf("second cleanup after completed rotation: %v", err)
	}
	unchanged, found, err := srv.db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if err != nil || !found || unchanged.Version != after.Version {
		t.Fatalf("not-due cleanup changed key version: record=%+v found=%t err=%v", unchanged, found, err)
	}
	if _, found, err := srv.db.GetAppSecretValue(ctx, "cookie_signing_key_rotation_audit"); err != nil || found {
		t.Fatalf("completed audit intent remains: found=%t error=%v", found, err)
	}
	if _, err := srv.db.Exec(ctx, "UPDATE app_secrets SET updated_at = ? WHERE name = ?", ctxNow.Add(-100*24*time.Hour).Format(time.RFC3339Nano), "cookie_signing_key"); err != nil {
		t.Fatal(err)
	}
	if err := srv.ScheduledCookieKeyRotation(ctx); err != nil {
		t.Fatalf("scheduled rotation with an active previous value: %v", err)
	}
	waiting, found, err := srv.db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if err != nil || !found || waiting.Version != after.Version {
		t.Fatalf("scheduled rotation changed the key while overlap was active: before=%+v after=%+v found=%t err=%v", after, waiting, found, err)
	}
}

func TestCookieSigningKeyRotationNotDueDoesNotChangeVersion(t *testing.T) {
	ctx := context.Background()
	srv := newRouterIntegrationServer(t)
	before, found, err := srv.db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if err != nil || !found {
		t.Fatalf("read key record: found=%t error=%v", found, err)
	}
	if err := srv.rotateCookieSigningKeyIfDue(ctx, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	after, found, err := srv.db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if err != nil || !found || after.Version != before.Version {
		t.Fatalf("not-due check changed key version: before=%+v after=%+v found=%t err=%v", before, after, found, err)
	}
}

func TestCookieSigningKeyRotationTreatsUnparseableTimestampAsDue(t *testing.T) {
	ctx := context.Background()
	srv := newRouterIntegrationServer(t)
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), &audit.Config{Enabled: true})
	before, found, err := srv.db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if err != nil || !found {
		t.Fatalf("read key record: found=%t error=%v", found, err)
	}
	const invalidTimestamp = "not-a-timestamp"
	if _, err := srv.db.Exec(ctx, "UPDATE app_secrets SET updated_at = ? WHERE name = ?", invalidTimestamp, "cookie_signing_key"); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	record, found, err := srv.db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if err == nil || !found || record.Version != before.Version || record.UpdatedAtRaw != invalidTimestamp {
		t.Fatalf("invalid timestamp read = (%+v, %t, %v), want found row and parse error", record, found, err)
	}
	if err := srv.rotateCookieSigningKeyIfDue(ctx, time.Now().UTC()); err != nil {
		t.Fatalf("rotate key with unparseable timestamp: %v", err)
	}
	if count := strings.Count(logs.String(), "unparseable application secret timestamp treated as due"); count != 1 {
		t.Fatalf("unparseable timestamp warning count = %d, want 1; logs=%q", count, logs.String())
	}
	after, found, err := srv.db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if err != nil || !found || after.Version != before.Version+1 || after.UpdatedAtRaw == invalidTimestamp {
		t.Fatalf("rotated key record = (%+v, %t, %v), want incremented version and canonical timestamp", after, found, err)
	}
}

func TestCSRFSigningKeyRotationScheduleAndReplacement(t *testing.T) {
	ctx := context.Background()
	srv := newRouterIntegrationServer(t)
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), &audit.Config{Enabled: true})
	oldToken, err := srv.csrfManager.GenerateToken("session")
	if err != nil {
		t.Fatal(err)
	}
	before, found, err := srv.db.GetAppSecretRecord(ctx, "csrf_token_secret")
	if err != nil || !found {
		t.Fatalf("read CSRF key record: found=%t error=%v", found, err)
	}
	if err := srv.rotateCSRFTokenSecretIfDue(ctx, before.UpdatedAt.Add(csrfTokenSecretRotationAge-time.Minute)); err != nil {
		t.Fatalf("check CSRF key before due date: %v", err)
	}
	unchanged, found, err := srv.db.GetAppSecretRecord(ctx, "csrf_token_secret")
	if err != nil || !found || unchanged.Version != before.Version {
		t.Fatalf("not-due check changed CSRF key version: before=%+v after=%+v found=%t err=%v", before, unchanged, found, err)
	}
	dueAt := before.UpdatedAt.Add(csrfTokenSecretRotationAge + time.Minute)
	if err := srv.rotateCSRFTokenSecretIfDue(ctx, dueAt); err != nil {
		t.Fatalf("rotate due CSRF key: %v", err)
	}
	after, found, err := srv.db.GetAppSecretRecord(ctx, "csrf_token_secret")
	if err != nil || !found || after.Version != before.Version+1 {
		t.Fatalf("scheduled CSRF rotation record = (%+v, %t, %v), want version %d", after, found, err, before.Version+1)
	}
	if !srv.csrfManager.ValidateToken("another-session", oldToken) {
		t.Fatal("previous CSRF key rejected during grace period")
	}
	secondAt := dueAt.Add(time.Minute)
	if err := srv.rotateCSRFTokenSecret(ctx, secondAt, "admin", "password changed", "admin-password-change"); err != nil {
		t.Fatalf("replace CSRF key during active grace period: %v", err)
	}
	if srv.csrfManager.ValidateToken("session", oldToken) {
		t.Fatal("token signed by replaced previous CSRF key remained valid")
	}
	newToken, err := srv.csrfManager.GenerateToken("session")
	if err != nil {
		t.Fatal(err)
	}
	if !srv.csrfManager.ValidateToken("session", newToken) {
		t.Fatal("token signed by current CSRF key rejected")
	}
	if _, found, err := srv.db.GetAppSecretValue(ctx, "csrf_token_secret_rotation_audit"); err != nil || found {
		t.Fatalf("completed CSRF audit intent remains: found=%t error=%v", found, err)
	}
}

func TestCookieSigningKeyRotationRefusesDegradedClusterNodes(t *testing.T) {
	versions := map[string]int{"installation_secret": 1, "cookie_signing_key": 1, "csrf_token_secret": 1}
	err := checkCookieRotationClusterNodes([]*node.Node{{ID: "node-degraded", Status: "degraded"}}, versions)
	if err == nil || !strings.Contains(err.Error(), "node-degraded") {
		t.Fatalf("degraded node rotation check error = %v, want node-specific refusal", err)
	}
	if err := checkCookieRotationClusterNodes([]*node.Node{{ID: "node-healthy", Status: "healthy", LastHeartbeat: time.Now().UTC(), InstallationSecretVersion: 1, CookieSigningKeyVersion: 1, CSRFTokenSecretVersion: 1}}, versions); err != nil {
		t.Fatalf("healthy cluster node blocked rotation: %v", err)
	}
}

func TestCookieSigningKeyRotationExcludesHealthyNodesWithStaleSecretVersions(t *testing.T) {
	nodeEntry := &node.Node{
		ID: "node-stale", Status: "healthy", LastHeartbeat: time.Now().UTC(),
		InstallationSecretVersion: 1, CookieSigningKeyVersion: 2, CSRFTokenSecretVersion: 1,
	}
	versions := map[string]int{"installation_secret": 1, "cookie_signing_key": 3, "csrf_token_secret": 1}
	err := checkCookieRotationClusterNodes([]*node.Node{nodeEntry}, versions)
	if err == nil || !strings.Contains(err.Error(), "node-stale") || !strings.Contains(err.Error(), "cookie_signing_key") {
		t.Fatalf("stale node rotation check error = %v, want node and secret-specific refusal", err)
	}
}
