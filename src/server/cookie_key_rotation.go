package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/node"
)

const (
	cookieSigningKeyRotationAge = 90 * 24 * time.Hour
	cookieSigningKeyOverlap     = 7 * 24 * time.Hour
	csrfTokenSecretRotationAge  = 180 * 24 * time.Hour
	csrfTokenSecretOverlap      = time.Hour
)

func currentClusterSecretVersions(ctx context.Context, db *database.Database) (map[string]int, error) {
	versions := make(map[string]int, 3)
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		record, found, err := db.GetAppSecretRecord(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("read current %s version: %w", name, err)
		}
		if !found || record.Version < 1 {
			return nil, fmt.Errorf("current %s version is missing", name)
		}
		versions[name] = int(record.Version)
	}
	return versions, nil
}

type secretRotationIntent struct {
	Actor    string    `json:"actor"`
	Reason   string    `json:"reason"`
	Source   string    `json:"source"`
	Started  time.Time `json:"started_at"`
	Rotation string    `json:"rotation_id"`
}

func (s *Server) rotateCookieSigningKeyIfDue(ctx context.Context, now time.Time) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("cookie signing key rotation requires the shared database")
	}
	record, found, err := s.db.GetAppSecretRecord(ctx, "cookie_signing_key")
	if !found {
		if err != nil {
			return err
		}
		err = fmt.Errorf("cookie signing key row is missing")
		return err
	}
	invalidTimestamp := err != nil
	if !invalidTimestamp && now.UTC().Sub(record.UpdatedAt) < cookieSigningKeyRotationAge {
		return nil
	}
	if err := s.checkSecretRotationHealth(ctx); err != nil {
		return err
	}
	if s.authManager == nil || s.adminSessions == nil {
		return fmt.Errorf("cookie signing key rotation cannot refresh session managers")
	}
	rotationID := make([]byte, 16)
	if _, err := rand.Read(rotationID); err != nil {
		return fmt.Errorf("generate cookie signing key rotation identifier: %w", err)
	}
	intent := secretRotationIntent{
		Actor: "scheduler", Reason: "scheduled 90-day rotation", Source: "local",
		Started: now.UTC(), Rotation: base64.RawURLEncoding.EncodeToString(rotationID),
	}
	intentJSON, err := json.Marshal(intent)
	if err != nil {
		return fmt.Errorf("encode cookie signing key rotation intent: %w", err)
	}
	newKey, err := s.db.RotateAppSecret(ctx, "cookie_signing_key", 32, record.Version, cookieSigningKeyOverlap, string(intentJSON), now)
	if err != nil {
		return fmt.Errorf("rotate cookie signing key: %w", err)
	}
	s.authManager.SetCookieSigningKey(newKey)
	s.adminSessions.SetCookieSigningKey(newKey)
	if err := s.authManager.RefreshCookieSigningKeys(); err != nil {
		return fmt.Errorf("refresh user cookie signing key ring after rotation: %w", err)
	}
	if err := s.adminSessions.RefreshCookieSigningKeys(); err != nil {
		return fmt.Errorf("refresh administrator cookie signing key ring after rotation: %w", err)
	}
	s.recordClusterSecretVersion("cookie_signing_key", int(record.Version+1))
	if err := s.completeCookieSigningKeyRotationAudit(ctx, false); err != nil {
		return err
	}
	if invalidTimestamp {
		slog.Warn("unparseable application secret timestamp treated as due", "row", "cookie_signing_key", "updated_at", record.UpdatedAtRaw)
	}
	return nil
}

func (s *Server) completeCookieSigningKeyRotationAudit(ctx context.Context, recovered bool) error {
	encoded, found, err := s.db.GetAppSecretValue(ctx, "cookie_signing_key_rotation_audit")
	if err != nil || !found {
		return err
	}
	var intent secretRotationIntent
	if err := json.Unmarshal([]byte(encoded), &intent); err != nil || intent.Rotation == "" || intent.Started.IsZero() {
		return fmt.Errorf("cookie signing key rotation audit intent is invalid")
	}
	event := &audit.AuditEvent{
		Timestamp: intent.Started.UTC(), Username: intent.Actor, ActorType: "system",
		Action: "security.cookie_signing_key_rotated", Category: "security", Severity: "info",
		Resource: "cookie_signing_key", Details: fmt.Sprintf("reason=%s source=%s rotation_id=%s recovered=%t", intent.Reason, intent.Source, intent.Rotation, recovered), Success: true,
	}
	if s.auditService == nil {
		return fmt.Errorf("audit service is unavailable while completing cookie signing key rotation")
	}
	if err := s.auditService.Log(ctx, event); err != nil {
		return fmt.Errorf("write cookie signing key rotation audit event: %w", err)
	}
	if err := s.db.DeleteAppSecretValue(ctx, "cookie_signing_key_rotation_audit"); err != nil {
		return fmt.Errorf("clear cookie signing key rotation audit intent: %w", err)
	}
	return nil
}

func (s *Server) rotateCSRFTokenSecretIfDue(ctx context.Context, now time.Time) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("CSRF signing-key rotation requires the shared database")
	}
	if err := s.db.RetireExpiredAppSecretPrevious(ctx, "csrf_token_secret", now); err != nil {
		return fmt.Errorf("retire previous CSRF signing key: %w", err)
	}
	if err := s.completeCSRFTokenSecretRotationAudit(ctx, true); err != nil {
		return err
	}
	record, found, err := s.db.GetAppSecretRecord(ctx, "csrf_token_secret")
	if err != nil || !found {
		if err == nil {
			err = fmt.Errorf("CSRF signing-key row is missing")
		}
		return err
	}
	if now.UTC().Sub(record.UpdatedAt) < csrfTokenSecretRotationAge {
		return nil
	}
	return s.rotateCSRFTokenSecret(ctx, now, "scheduler", "scheduled 180-day rotation", "scheduler")
}

func (s *Server) rotateCSRFTokenSecret(ctx context.Context, now time.Time, actor, reason, source string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("CSRF signing-key rotation requires the shared database")
	}
	if err := s.checkSecretRotationHealth(ctx); err != nil {
		return fmt.Errorf("CSRF signing-key rotation refused: %w", err)
	}
	record, found, err := s.db.GetAppSecretRecord(ctx, "csrf_token_secret")
	if err != nil || !found {
		if err == nil {
			err = fmt.Errorf("CSRF signing-key row is missing")
		}
		return err
	}
	rotationID := make([]byte, 16)
	if _, err := rand.Read(rotationID); err != nil {
		return fmt.Errorf("generate CSRF signing-key rotation identifier: %w", err)
	}
	intent := secretRotationIntent{
		Actor: actor, Reason: reason, Source: source,
		Started: now.UTC(), Rotation: base64.RawURLEncoding.EncodeToString(rotationID),
	}
	intentJSON, err := json.Marshal(intent)
	if err != nil {
		return fmt.Errorf("encode CSRF signing-key rotation intent: %w", err)
	}
	if _, err := s.db.RotateAppSecret(ctx, "csrf_token_secret", 32, record.Version, csrfTokenSecretOverlap, string(intentJSON), now); err != nil {
		return fmt.Errorf("rotate CSRF signing key: %w", err)
	}
	if s.csrfManager == nil {
		return fmt.Errorf("CSRF signing-key manager is unavailable after rotation")
	}
	if err := s.csrfManager.RefreshSecretRing(); err != nil {
		return fmt.Errorf("refresh CSRF signing-key ring after rotation: %w", err)
	}
	s.recordClusterSecretVersion("csrf_token_secret", int(record.Version+1))
	return s.completeCSRFTokenSecretRotationAudit(ctx, false)
}

func (s *Server) completeCSRFTokenSecretRotationAudit(ctx context.Context, recovered bool) error {
	encoded, found, err := s.db.GetAppSecretValue(ctx, "csrf_token_secret_rotation_audit")
	if err != nil || !found {
		return err
	}
	var intent secretRotationIntent
	if err := json.Unmarshal([]byte(encoded), &intent); err != nil || intent.Rotation == "" || intent.Started.IsZero() {
		return fmt.Errorf("CSRF signing-key rotation audit intent is invalid")
	}
	if s.auditService == nil {
		return fmt.Errorf("audit service is unavailable while completing CSRF signing-key rotation")
	}
	event := &audit.AuditEvent{
		Timestamp: intent.Started.UTC(), Username: intent.Actor, ActorType: "system",
		Action: "security.csrf_token_secret_rotated", Category: "security", Severity: "info",
		Resource: "csrf_token_secret", Details: fmt.Sprintf("reason=%s source=%s rotation_id=%s recovered=%t", intent.Reason, intent.Source, intent.Rotation, recovered), Success: true,
	}
	if err := s.auditService.Log(ctx, event); err != nil {
		return fmt.Errorf("write CSRF signing-key rotation audit event: %w", err)
	}
	if err := s.db.DeleteAppSecretValue(ctx, "csrf_token_secret_rotation_audit"); err != nil {
		return fmt.Errorf("clear CSRF signing-key rotation audit intent: %w", err)
	}
	return nil
}

func (s *Server) retireCookieSigningKeyOverlap(ctx context.Context, now time.Time) error {
	if s == nil || s.db == nil {
		return nil
	}
	if err := s.db.RetireExpiredAppSecretPrevious(ctx, "cookie_signing_key", now); err != nil {
		return err
	}
	if s.authManager != nil {
		if err := s.authManager.RefreshCookieSigningKeys(); err != nil {
			return err
		}
	}
	if s.adminSessions != nil {
		if err := s.adminSessions.RefreshCookieSigningKeys(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) checkSecretRotationHealth(ctx context.Context) error {
	if err := s.db.Ping(ctx); err != nil {
		return fmt.Errorf("automatic cookie signing key rotation refused: database is unavailable: %w", err)
	}
	if s.config == nil || !s.config.Cluster.Enabled {
		return nil
	}
	if !isRemoteDatabaseDialect(s.db.Dialect()) {
		return fmt.Errorf("automatic cookie signing key rotation refused: cluster requires a shared remote database")
	}
	if s.nodeService == nil {
		return fmt.Errorf("automatic cookie signing key rotation refused: cluster node health is unavailable")
	}
	clusterNodes, err := s.nodeService.List(ctx)
	if err != nil {
		return fmt.Errorf("automatic cookie signing key rotation refused: cluster node health could not be read: %w", err)
	}
	versions, err := currentClusterSecretVersions(ctx, s.db)
	if err != nil {
		return fmt.Errorf("automatic cookie signing key rotation refused: cluster secret versions could not be read: %w", err)
	}
	return checkCookieRotationClusterNodes(clusterNodes, versions)
}

func checkCookieRotationClusterNodes(clusterNodes []*node.Node, currentVersions map[string]int) error {
	now := time.Now().UTC()
	for _, clusterNode := range clusterNodes {
		if clusterNode.Status == "degraded" {
			return fmt.Errorf("automatic cookie signing key rotation refused: node %s is degraded", clusterNode.ID)
		}
		if clusterNode.Status != "healthy" || clusterNode.LastHeartbeat.IsZero() || !clusterNode.LastHeartbeat.After(now.Add(-90*time.Second)) {
			continue
		}
		for name, current := range currentVersions {
			var reported int
			switch name {
			case "installation_secret":
				reported = clusterNode.InstallationSecretVersion
			case "cookie_signing_key":
				reported = clusterNode.CookieSigningKeyVersion
			case "csrf_token_secret":
				reported = clusterNode.CSRFTokenSecretVersion
			default:
				continue
			}
			if reported < current {
				return fmt.Errorf("automatic cookie signing key rotation refused: node %s has stale %s version %d (current %d)", clusterNode.ID, name, reported, current)
			}
		}
	}
	return nil
}
