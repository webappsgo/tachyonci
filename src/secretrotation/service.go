package secretrotation

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/securitykey"
)

const (
	installationSecretGrace = 7 * 24 * time.Hour
	encryptionKeyGrace      = 30 * 24 * time.Hour
)

// AuditRecorder persists a security event using the application's audit store.
type AuditRecorder func(context.Context, string, map[string]any) error

// Service coordinates root-secret rotation across durable storage and local files.
type Service struct {
	DB                  *database.Database
	ConfigDir           string
	EncryptionKey       string
	EncryptionVersion   int
	ClusterEnabled      bool
	NodeID              string
	Audit               AuditRecorder
	CheckHealthy        func(context.Context) error
	ApplyEncryptionKey  func(string, int) error
	ReencryptDependents func(context.Context, string, string) error
	Now                 func() time.Time
}

type rotationIntent struct {
	Actor     string    `json:"actor"`
	Reason    string    `json:"reason"`
	Source    string    `json:"source"`
	StartedAt time.Time `json:"started_at"`
	Rotation  string    `json:"rotation_id"`
}

// RotateInstallationSecret replaces the cluster root secret and re-encrypts
// the local PGP private key before activating the new secret.
func (s *Service) RotateInstallationSecret(ctx context.Context, actor, source, reason string) error {
	if err := s.validate("installation_secret", actor, source, reason); err != nil {
		return err
	}
	if err := s.healthy(ctx); err != nil {
		return err
	}
	now := s.now()
	current, found, err := s.DB.GetAppSecretRecord(ctx, "installation_secret")
	if err != nil {
		return fmt.Errorf("read installation secret for rotation: %w", err)
	}
	if !found {
		return fmt.Errorf("installation secret is missing")
	}
	oldKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(current.Value))
	if err != nil || len(oldKey) != 32 {
		return fmt.Errorf("stored installation secret is invalid")
	}
	nextKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, nextKey); err != nil {
		return fmt.Errorf("generate installation secret: %w", err)
	}
	manager, err := securitykey.NewManager(s.configDir(), oldKey)
	if err != nil {
		return err
	}
	privatePath := filepath.Join(s.configDir(), "security", "pgp.priv.asc.enc")
	var nextManager *securitykey.Manager
	var encryptedPrivate, public []byte
	if _, statErr := os.Stat(privatePath); statErr == nil {
		if err := manager.StageInstallationSecretRekey(nextKey); err != nil {
			return fmt.Errorf("stage security keypair re-encryption: %w", err)
		}
		nextManager, err = securitykey.NewManager(s.configDir(), nextKey)
		if err != nil {
			_ = manager.DiscardInstallationSecretRekey()
			return err
		}
		encryptedPrivate, err = nextManager.StagedEncryptedPrivateKey()
		if err != nil {
			_ = manager.DiscardInstallationSecretRekey()
			return fmt.Errorf("read staged security private key: %w", err)
		}
		public, err = os.ReadFile(filepath.Join(s.configDir(), "security", "pgp.pub.asc"))
		if err != nil {
			_ = manager.DiscardInstallationSecretRekey()
			return fmt.Errorf("read security public key: %w", err)
		}
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("inspect security private key: %w", statErr)
	}
	intent, encodedIntent, err := newIntent(actor, source, reason, now)
	if err != nil {
		_ = manager.DiscardInstallationSecretRekey()
		return err
	}
	var installed []byte
	if len(encryptedPrivate) > 0 {
		installed, err = s.DB.RotateInstallationSecretWithPGP(ctx, nextKey, current.Version, installationSecretGrace, encodedIntent, now, encryptedPrivate, public)
	} else {
		installed, err = s.DB.RotateAppSecretWithValue(ctx, "installation_secret", nextKey, current.Version, installationSecretGrace, encodedIntent, now)
	}
	if err != nil {
		_ = manager.DiscardInstallationSecretRekey()
		return err
	}
	if nextManager == nil {
		nextManager, err = securitykey.NewManager(s.configDir(), installed)
		if err != nil {
			return fmt.Errorf("prepare rotated security key manager: %w", err)
		}
	}
	if _, err := nextManager.PromoteInstallationSecretRekey(); err != nil {
		return fmt.Errorf("activate re-encrypted security private key: %w", err)
	}
	return s.recordAndComplete(ctx, "installation_secret", "security.installation_secret_rotated", intent, encodedIntent, false)
}

// RotateEncryptionKey stages the new config key, persists its wrapped previous
// value, and atomically promotes the staged secrets file.
func (s *Service) RotateEncryptionKey(ctx context.Context, actor, source, reason string) error {
	if err := s.validate("encryption_key", actor, source, reason); err != nil {
		return err
	}
	if s.ApplyEncryptionKey == nil || s.ReencryptDependents == nil {
		return fmt.Errorf("runtime encryption-key reconfiguration is unavailable")
	}
	if err := s.healthy(ctx); err != nil {
		return err
	}
	if s.EncryptionVersion < 1 {
		return fmt.Errorf("current encryption-key version is invalid")
	}
	now := s.now()
	next, err := config.GenerateEncryptionKey()
	if err != nil {
		return err
	}
	intent, encodedIntent, err := newIntent(actor, source, reason, now)
	if err != nil {
		return err
	}
	if err := s.DB.BeginAppSecretRotationIntent(ctx, "encryption_key", encodedIntent, now); err != nil {
		return err
	}
	if err := config.StageEncryptionKeyRotation(s.EncryptionKey, next, s.EncryptionVersion+1, now); err != nil {
		return err
	}
	wrappedPrevious, err := config.WrapPreviousEncryptionKey(s.EncryptionKey, next)
	if err != nil {
		return err
	}
	if s.ClusterEnabled {
		if strings.TrimSpace(s.NodeID) == "" {
			return fmt.Errorf("cluster node identity is unavailable")
		}
		clusterEnvelope, err := config.EncodeClusterEncryptionKeyRotation(next, s.EncryptionKey, s.EncryptionVersion+1)
		if err != nil {
			return err
		}
		if err := s.DB.CommitEncryptionKeyRotation(ctx, wrappedPrevious, encodedIntent, clusterEnvelope, s.NodeID, int64(s.EncryptionVersion+1), encryptionKeyGrace, now); err != nil {
			return err
		}
	} else if err := s.DB.CommitAppSecretRotationPrevious(ctx, "encryption_key", wrappedPrevious, encodedIntent, encryptionKeyGrace, now); err != nil {
		return err
	}
	if err := config.PromoteEncryptionKeyRotation(); err != nil {
		return err
	}
	if err := s.ApplyEncryptionKey(next, s.EncryptionVersion+1); err != nil {
		return fmt.Errorf("apply rotated encryption key to runtime services: %w", err)
	}
	if err := s.ReencryptDependents(ctx, s.EncryptionKey, next); err != nil {
		return fmt.Errorf("re-encrypt dependent data: %w", err)
	}
	s.EncryptionKey = next
	s.EncryptionVersion++
	return s.recordAndComplete(ctx, "encryption_key", "security.encryption_key_rotated", intent, encodedIntent, false)
}

// RecoverInstallationSecretRotation resumes the PGP private-key promotion and
// audit completion after the shared app_secrets transaction has committed.
func (s *Service) RecoverInstallationSecretRotation(ctx context.Context) error {
	values, err := s.DB.GetAppSecretValues(ctx, "installation_secret_rotation_audit", "installation_secret_previous")
	if err != nil {
		return err
	}
	encodedIntent, hasIntent := values["installation_secret_rotation_audit"]
	if !hasIntent {
		return nil
	}
	intent, err := parseIntent(encodedIntent)
	if err != nil {
		return err
	}
	current, found, err := s.DB.GetAppSecretRecord(ctx, "installation_secret")
	if err != nil {
		return fmt.Errorf("read installation secret during recovery: %w", err)
	}
	if !found {
		return fmt.Errorf("installation secret is missing during recovery")
	}
	secret, err := base64.StdEncoding.DecodeString(strings.TrimSpace(current.Value))
	if err != nil || len(secret) != 32 {
		return fmt.Errorf("stored installation secret is invalid")
	}
	manager, err := securitykey.NewManager(s.configDir(), secret)
	if err != nil {
		return err
	}
	if _, err := manager.PromoteInstallationSecretRekey(); err != nil {
		return fmt.Errorf("recover staged security private key: %w", err)
	}
	return s.recordAndComplete(ctx, "installation_secret", "security.installation_secret_rotated", intent, encodedIntent, true)
}

// RecoverEncryptionKeyRotation completes a previously staged file operation.
func (s *Service) RecoverEncryptionKeyRotation(ctx context.Context) error {
	values, err := s.DB.GetAppSecretValues(ctx, "encryption_key_rotation_audit", "encryption_key_previous")
	if err != nil {
		return err
	}
	encodedIntent, hasIntent := values["encryption_key_rotation_audit"]
	if !hasIntent {
		_, staged, err := config.ValidateEncryptionKeyRotationStage()
		if err != nil {
			return err
		}
		if staged {
			return fmt.Errorf("staged encryption key has no durable rotation intent")
		}
		return nil
	}
	intent, err := parseIntent(encodedIntent)
	if err != nil {
		return err
	}
	stage, staged, err := config.ValidateEncryptionKeyRotationStage()
	if err != nil {
		return err
	}
	_, hasPrevious := values["encryption_key_previous"]
	if !staged && !hasPrevious {
		return s.DB.AbortAppSecretRotationIntent(ctx, "encryption_key", encodedIntent)
	}
	if staged {
		if !hasPrevious {
			wrappedPrevious, err := config.WrapPreviousEncryptionKey(s.EncryptionKey, stage.Key)
			if err != nil {
				return err
			}
			if s.ClusterEnabled {
				if strings.TrimSpace(s.NodeID) == "" {
					return fmt.Errorf("cluster node identity is unavailable during recovery")
				}
				clusterEnvelope, err := config.EncodeClusterEncryptionKeyRotation(stage.Key, s.EncryptionKey, stage.Version)
				if err != nil {
					return err
				}
				if err := s.DB.CommitEncryptionKeyRotation(ctx, wrappedPrevious, encodedIntent, clusterEnvelope, s.NodeID, int64(stage.Version), encryptionKeyGrace, intent.StartedAt); err != nil {
					return err
				}
			} else if err := s.DB.CommitAppSecretRotationPrevious(ctx, "encryption_key", wrappedPrevious, encodedIntent, encryptionKeyGrace, intent.StartedAt); err != nil {
				return err
			}
		}
		if err := config.PromoteEncryptionKeyRotation(); err != nil {
			return err
		}
	}
	newKey := s.EncryptionKey
	oldKey := s.EncryptionKey
	if staged {
		newKey = stage.Key
	} else if wrapped, found := values["encryption_key_previous"]; found {
		oldKey, err = config.UnwrapPreviousEncryptionKey(wrapped, newKey)
		if err != nil {
			return err
		}
	}
	if s.ApplyEncryptionKey != nil && staged {
		if err := s.ApplyEncryptionKey(stage.Key, stage.Version); err != nil {
			return fmt.Errorf("apply recovered encryption key to runtime services: %w", err)
		}
	}
	if s.ReencryptDependents != nil {
		if err := s.ReencryptDependents(ctx, oldKey, newKey); err != nil {
			return fmt.Errorf("resume dependent data re-encryption: %w", err)
		}
	} else {
		return fmt.Errorf("dependent data re-encryption is unavailable")
	}
	s.EncryptionKey = newKey
	if staged {
		s.EncryptionVersion = stage.Version
	}
	return s.recordAndComplete(ctx, "encryption_key", "security.encryption_key_rotated", intent, encodedIntent, true)
}

func (s *Service) recordAndComplete(ctx context.Context, name, event string, intent rotationIntent, encodedIntent string, recovered bool) error {
	if s.Audit == nil {
		return fmt.Errorf("security audit recorder is unavailable")
	}
	fields := map[string]any{
		"actor": intent.Actor, "source": intent.Source, "reason": intent.Reason,
		"ip_address": intent.Source, "rotation_id": intent.Rotation, "recovered": recovered,
	}
	if err := s.Audit(ctx, event, fields); err != nil {
		return fmt.Errorf("record secret rotation audit event: %w", err)
	}
	return s.DB.CompleteAppSecretRotationIntent(ctx, name, encodedIntent)
}

func (s *Service) validate(name, actor, source, reason string) error {
	if s == nil || s.DB == nil {
		return fmt.Errorf("secret rotation service is unavailable")
	}
	if name != "installation_secret" && name != "encryption_key" {
		return fmt.Errorf("unsupported secret rotation")
	}
	if strings.TrimSpace(actor) == "" || strings.TrimSpace(source) == "" || len(strings.TrimSpace(reason)) < 10 || len(strings.TrimSpace(reason)) > 500 {
		return fmt.Errorf("secret rotation requires an actor, source and a reason of 10 to 500 characters")
	}
	if s.Audit == nil {
		return fmt.Errorf("security audit recorder is unavailable")
	}
	return nil
}

func (s *Service) healthy(ctx context.Context) error {
	if err := s.DB.Ping(ctx); err != nil {
		return fmt.Errorf("secret rotation requires a reachable primary database: %w", err)
	}
	if s.CheckHealthy != nil {
		if err := s.CheckHealthy(ctx); err != nil {
			return fmt.Errorf("secret rotation is unavailable while the cluster is degraded: %w", err)
		}
	}
	return nil
}

func (s *Service) configDir() string {
	if s.ConfigDir != "" {
		return s.ConfigDir
	}
	return paths.ConfigDir()
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func newIntent(actor, source, reason string, now time.Time) (rotationIntent, string, error) {
	rotationID := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, rotationID); err != nil {
		return rotationIntent{}, "", fmt.Errorf("generate secret rotation id: %w", err)
	}
	intent := rotationIntent{
		Actor: strings.TrimSpace(actor), Reason: strings.TrimSpace(reason), Source: strings.TrimSpace(source),
		StartedAt: now.UTC(), Rotation: base64.RawURLEncoding.EncodeToString(rotationID),
	}
	encoded, err := json.Marshal(intent)
	if err != nil {
		return rotationIntent{}, "", err
	}
	return intent, string(encoded), nil
}

func parseIntent(encoded string) (rotationIntent, error) {
	var intent rotationIntent
	if err := json.Unmarshal([]byte(encoded), &intent); err != nil || intent.Actor == "" || intent.Source == "" || len(intent.Reason) < 10 || intent.StartedAt.IsZero() || intent.Rotation == "" {
		return rotationIntent{}, fmt.Errorf("stored secret rotation intent is invalid")
	}
	return intent, nil
}
