package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	artifacts "github.com/webappsgo/tachyonci/src/artifact"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
)

const privacyCleanupReferenceContext = "privacy_cleanup_outbox.reference_enc"

type privacyCleanupItem struct {
	id          string
	requestID   string
	subjectRef  string
	targetKind  string
	target      string
	action      string
	reference   string
	attempts    int
	lastErrCode string
}

func (s *Server) drainPrivacyCleanupOutbox(ctx context.Context) error {
	query := "SELECT id, request_id, subject_ref, target_kind, target, action, reference_enc, attempts, COALESCE(last_error_code, '') FROM privacy_cleanup_outbox WHERE next_attempt_at <= ? ORDER BY next_attempt_at, id LIMIT 100"
	if s.db.GetType() == "mssql" || s.db.GetType() == "sqlserver" {
		query = "SELECT TOP (100) id, request_id, subject_ref, target_kind, target, action, reference_enc, attempts, COALESCE(last_error_code, '') FROM privacy_cleanup_outbox WHERE next_attempt_at <= ? ORDER BY next_attempt_at, id"
	}
	query, err := resolveServerSQL(query, s.db.GetType())
	if err != nil {
		return fmt.Errorf("read privacy cleanup outbox: %w", err)
	}
	items := make([]privacyCleanupItem, 0, 100)
	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		for rows.Next() {
			var item privacyCleanupItem
			var encrypted string
			if err := rows.Scan(&item.id, &item.requestID, &item.subjectRef, &item.targetKind, &item.target, &item.action, &encrypted, &item.attempts, &item.lastErrCode); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan privacy cleanup outbox: %w", err)
			}
			item.reference, err = config.DecryptSensitiveValue(encrypted, s.config.EncryptionKey, privacyCleanupReferenceContext)
			if err != nil {
				item.reference = ""
			}
			items = append(items, item)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read privacy cleanup outbox rows: %w", err)
		}
		return rows.Close()
	})
	if err != nil {
		return fmt.Errorf("read privacy cleanup outbox: %w", err)
	}
	for _, item := range items {
		cleanupErr := s.performPrivacyCleanup(ctx, item)
		if cleanupErr != nil {
			if err := s.retryPrivacyCleanup(ctx, item, cleanupErr); err != nil {
				return err
			}
			continue
		}
		if err := s.completePrivacyCleanup(ctx, item); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) performPrivacyCleanup(ctx context.Context, item privacyCleanupItem) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	registration, registered := database.OwnershipRegistrationFor(strings.SplitN(item.target, ".", 2)[0])
	if !registered || registration.ReferenceColumn == "" || item.targetKind != registration.TargetKind || item.target != registration.Table+"."+registration.ReferenceColumn || item.action != registration.ReferenceAction {
		return fmt.Errorf("unsupported privacy cleanup target %q", item.target)
	}
	if item.reference == "" {
		return fmt.Errorf("privacy cleanup reference is unreadable")
	}
	if registration.ReferenceAction == "delete-avatar-files" {
		return s.removePrivacyAvatarFiles(item.reference)
	}
	if registration.ReferenceAction == "delete-artifact-object" {
		return s.removePrivacyArtifactObject(ctx, item.reference)
	}
	if registration.ReferenceAction == "delete-audit-mirror-rows" {
		return s.removePrivacyAuditMirrorRows(ctx, item.reference)
	}
	if registration.ReferenceAction != "delete-export-file" {
		return fmt.Errorf("unsupported privacy cleanup action %q", item.action)
	}
	cleanPath := filepath.Clean(item.reference)
	if cleanPath != item.reference || filepath.Dir(cleanPath) != filepath.Join(filepath.Dir(s.userExportPath("placeholder"))) {
		return fmt.Errorf("privacy cleanup file reference is outside the export directory")
	}
	requestID := strings.TrimSuffix(filepath.Base(cleanPath), ".json.enc")
	if !validDataRequestID(requestID) || cleanPath != s.userExportPath(requestID) {
		return fmt.Errorf("privacy cleanup file reference is invalid")
	}
	if err := os.Remove(cleanPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove privacy export file: %w", err)
	}
	return nil
}

func (s *Server) removePrivacyAuditMirrorRows(ctx context.Context, reference string) error {
	userID, err := strconv.Atoi(reference)
	if err != nil || userID < 1 {
		return fmt.Errorf("audit mirror cleanup reference is invalid")
	}
	return s.db.WriteForTable(ctx, "audit_log", func(tx *sql.Tx) error {
		query, err := resolveServerSQL("DELETE FROM audit_log WHERE user_id = ?", s.db.GetType())
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, query, userID); err != nil {
			return fmt.Errorf("delete audit mirror rows from server database: %w", err)
		}
		return nil
	})
}

func (s *Server) removePrivacyArtifactObject(ctx context.Context, encoded string) error {
	var reference privacyArtifactCleanupReference
	if err := json.Unmarshal([]byte(encoded), &reference); err != nil {
		return fmt.Errorf("decode artifact cleanup reference: %w", err)
	}
	if reference.StorageType == "" || reference.StoragePath == "" {
		return fmt.Errorf("artifact cleanup reference is incomplete")
	}
	var remaining int
	query, err := resolveServerSQL("SELECT COUNT(*) FROM artifacts WHERE storage_type = ? AND storage_path = ? AND storage_connection_id = ?", s.db.GetType())
	if err != nil {
		return fmt.Errorf("resolve artifact reference query: %w", err)
	}
	if err := s.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, reference.StorageType, reference.StoragePath, reference.StorageConnectionID).Scan(&remaining)
	}); err != nil {
		return fmt.Errorf("check remaining artifact references: %w", err)
	}
	if remaining > 0 {
		return nil
	}
	var storage artifacts.Storage
	if reference.StorageConnectionID == "" {
		if reference.StorageType != "local" {
			return fmt.Errorf("artifact storage provider %q has no connection credentials", reference.StorageType)
		}
		storage = artifacts.NewLocalStorage(filepath.Join(paths.DataDir(), "artifacts"))
	} else {
		if reference.Credentials == nil {
			return fmt.Errorf("artifact storage provider credentials are unavailable")
		}
		credentials := reference.Credentials
		bucket := credentials.Details["bucket"]
		switch credentials.Provider {
		case "s3":
			storage = artifacts.NewS3Storage(bucket, credentials.Details["region"], credentials.Credentials["access_key"], credentials.Credentials["secret_key"])
		case "s3_compatible":
			storage = artifacts.NewS3StorageWithEndpoint(bucket, credentials.Details["region"], credentials.Credentials["access_key"], credentials.Credentials["secret_key"], credentials.Details["endpoint"], credentials.Details["path_style"] == "true")
		case "gcs":
			storage = artifacts.NewGCSStorage(bucket, credentials.Credentials["service_account_json"])
		case "azure_blob":
			storage = artifacts.NewAzureStorage(bucket, credentials.Credentials["account_name"], credentials.Credentials["account_key"])
		default:
			return fmt.Errorf("unsupported artifact storage provider %q", credentials.Provider)
		}
	}
	if err := storage.Delete(ctx, reference.StoragePath); err != nil {
		return fmt.Errorf("delete artifact storage object: %w", err)
	}
	return nil
}

func (s *Server) removePrivacyAvatarFiles(reference string) error {
	cleanPath := filepath.Clean(reference)
	dir := filepath.Join(paths.DataDir(), "uploads", "avatars")
	if cleanPath != reference || filepath.Dir(cleanPath) != dir {
		return fmt.Errorf("privacy avatar reference is outside the avatar directory")
	}
	name := filepath.Base(cleanPath)
	if !strings.HasPrefix(name, "user_") || !strings.HasSuffix(name, "_original.png") {
		return fmt.Errorf("privacy avatar reference is invalid")
	}
	userID, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(name, "user_"), "_original.png"))
	if err != nil || userID < 1 || cleanPath != s.userAvatarFilePath(userID) {
		return fmt.Errorf("privacy avatar reference is invalid")
	}
	for _, variant := range append([]string{"original"}, []string{"256", "128", "64", "32"}...) {
		if err := os.Remove(filepath.Join(dir, avatarFileName(userID, variant))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove privacy avatar file: %w", err)
		}
	}
	return nil
}

func (s *Server) retryPrivacyCleanup(ctx context.Context, item privacyCleanupItem, cleanupErr error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	attempt := item.attempts + 1
	errorCode := "cleanup_retry"
	delay := time.Duration(attempt) * time.Minute
	if attempt >= 3 {
		errorCode = "cleanup_failed"
		delay = 24 * time.Hour
	}
	err := s.db.WriteForTable(ctx, "privacy_cleanup_outbox", func(tx *sql.Tx) error {
		updateQuery, err := resolveServerSQL("UPDATE privacy_cleanup_outbox SET attempts = attempts + 1, next_attempt_at = ?, last_error_code = ?, updated_at = ? WHERE id = ? AND attempts = ?", s.db.GetType())
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, updateQuery, now+int64(delay.Seconds()), errorCode, now, item.id, item.attempts)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed == 0 {
			return err
		}
		requestQuery, err := resolveServerSQL("UPDATE privacy_requests SET error_code = ?, updated_at = ? WHERE id = ? AND status = 'processing'", s.db.GetType())
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, requestQuery, errorCode, now, item.requestID)
		return err
	})
	if err != nil {
		return fmt.Errorf("record privacy cleanup retry for %q: %w", item.target, err)
	}
	if attempt >= 3 && item.lastErrCode != "cleanup_failed" {
		slog.Error("privacy cleanup remains pending after bounded retries", "store_or_provider", item.targetKind, "target", item.target)
	}
	return nil
}

func (s *Server) completePrivacyCleanup(ctx context.Context, item privacyCleanupItem) error {
	now := time.Now().UTC().Unix()
	return s.db.WriteForTable(ctx, "privacy_cleanup_outbox", func(tx *sql.Tx) error {
		deleteQuery, err := resolveServerSQL("DELETE FROM privacy_cleanup_outbox WHERE id = ?", s.db.GetType())
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, deleteQuery, item.id); err != nil {
			return err
		}
		completeQuery, err := resolveServerSQL("UPDATE privacy_requests SET status = 'completed', error_code = NULL, active_key = ?, status_expires_at = ?, finished_at = ?, updated_at = ? WHERE id = ? AND status = 'processing' AND NOT EXISTS (SELECT 1 FROM privacy_cleanup_outbox WHERE request_id = ?)", s.db.GetType())
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, completeQuery, item.subjectRef+":delete:"+item.requestID, now+int64((30*24*time.Hour).Seconds()), now, now, item.requestID, item.requestID)
		return err
	})
}
