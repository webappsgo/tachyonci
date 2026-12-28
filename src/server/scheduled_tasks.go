package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	credentials "github.com/webappsgo/tachyonci/src/credential"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/identity"
	"github.com/webappsgo/tachyonci/src/infrastructure"
	"github.com/webappsgo/tachyonci/src/paths"
)

func (s *Server) readScheduledRows(ctx context.Context, query string, args []any, consume func(*sql.Rows) error) error {
	resolved, err := resolveServerSQL(query, s.db.GetType())
	if err != nil {
		return err
	}
	return s.db.Read(ctx, func(read database.ReadQuerier) (readErr error) {
		rows, err := read.Query(resolved, args...)
		if err != nil {
			return err
		}
		defer func() {
			if err := rows.Close(); readErr == nil && err != nil {
				readErr = err
			}
		}()
		return consume(rows)
	})
}

func (s *Server) readScheduledRow(ctx context.Context, query string, args []any, scan func(*sql.Row) error) error {
	resolved, err := resolveServerSQL(query, s.db.GetType())
	if err != nil {
		return err
	}
	return s.db.Read(ctx, func(read database.ReadQuerier) error {
		return scan(read.QueryRow(resolved, args...))
	})
}

func (s *Server) writeScheduledTable(ctx context.Context, table, query string, args ...any) (sql.Result, error) {
	resolved, err := resolveServerSQL(query, s.db.GetType())
	if err != nil {
		return nil, err
	}
	var result sql.Result
	err = s.db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(ctx, resolved, args...)
		return err
	})
	return result, err
}

// ScheduledSecurityCleanup removes expired audit records through the built-in scheduler.
func (s *Server) ScheduledSecurityCleanup(ctx context.Context) error {
	if s.auditService == nil {
		return fmt.Errorf("audit service is unavailable")
	}
	_, err := s.auditService.Cleanup(ctx)
	if err != nil {
		return err
	}
	if s.authLifecycle != nil {
		if err := s.authLifecycle.CleanupExpired(ctx); err != nil {
			return fmt.Errorf("clean up authentication lifecycle tokens: %w", err)
		}
	}
	if s.userService != nil {
		lockoutConfig := s.userService.AccountLockoutConfig()
		lockoutWindow := lockoutConfig.PermanentWindow
		if lockoutConfig.SoftWindow > lockoutWindow {
			lockoutWindow = lockoutConfig.SoftWindow
		}
		if lockoutConfig.HardWindow > lockoutWindow {
			lockoutWindow = lockoutConfig.HardWindow
		}
		if lockoutWindow <= 0 {
			return fmt.Errorf("account lockout retention window is invalid")
		}
		if err := s.userService.CleanupLoginFailures(ctx, time.Now().UTC().Add(-lockoutWindow)); err != nil {
			return fmt.Errorf("clean up expired account login failures: %w", err)
		}
	}
	if err := s.cleanupUserReauthProofs(ctx, time.Now().UTC()); err != nil {
		return err
	}
	if err := removeRetiredPGPKey(filepath.Join(paths.ConfigDir(), "security"), time.Now().UTC()); err != nil {
		return fmt.Errorf("remove expired retired PGP key: %w", err)
	}
	if s.db != nil {
		retentionDays := s.config.Server.Notifications.RetentionDays
		if retentionDays < 1 {
			retentionDays = 30
		}
		notificationCutoff := time.Now().UTC().AddDate(0, 0, -retentionDays)
		for _, table := range []string{"admin_notifications", "user_notifications"} {
			if _, err := s.writeScheduledTable(ctx, table, "DELETE FROM "+table+" WHERE created_at < ?", notificationCutoff); err != nil {
				return fmt.Errorf("expire %s: %w", table, err)
			}
		}
		cutoff := time.Now().UTC().Add(-30 * 24 * time.Hour).Unix()
		if _, err := s.writeScheduledTable(ctx, "learned_origins", "DELETE FROM learned_origins WHERE observed_at < ?", cutoff); err != nil {
			return fmt.Errorf("expire learned origins: %w", err)
		}
		capQuery := "DELETE FROM learned_origins WHERE host NOT IN (SELECT host FROM learned_origins ORDER BY observed_at DESC LIMIT 1000)"
		if s.db.GetType() == "mysql" {
			capQuery = "DELETE FROM learned_origins WHERE host NOT IN (SELECT host FROM (SELECT host FROM learned_origins ORDER BY observed_at DESC LIMIT 1000) AS recent_origins)"
		}
		if _, err := s.writeScheduledTable(ctx, "learned_origins", capQuery); err != nil {
			return fmt.Errorf("limit learned origins: %w", err)
		}
		activityCutoff := time.Now().UTC().Add(-90 * 24 * time.Hour).Unix()
		activityQuery, err := resolveServerSQL("DELETE FROM user_activity WHERE created_at < ?", s.db.GetType())
		if err != nil {
			return fmt.Errorf("resolve user activity cleanup: %w", err)
		}
		if err := s.db.WriteForTable(ctx, "user_activity", func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, activityQuery, activityCutoff)
			return err
		}); err != nil {
			return fmt.Errorf("expire user activity events: %w", err)
		}
		aggregateCutoff := time.Now().UTC().AddDate(-13, 0, 0).Format("2006-01-02")
		aggregateQuery, err := resolveServerSQL("DELETE FROM user_api_daily_counts WHERE activity_date < ?", s.db.GetType())
		if err != nil {
			return fmt.Errorf("resolve user API aggregate cleanup: %w", err)
		}
		if err := s.db.WriteForTable(ctx, "user_api_daily_counts", func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, aggregateQuery, aggregateCutoff)
			return err
		}); err != nil {
			return fmt.Errorf("expire user API request aggregates: %w", err)
		}
		now := time.Now().UTC()
		if err := s.completeCookieSigningKeyRotationAudit(ctx, true); err != nil {
			return err
		}
		if err := s.retireCookieSigningKeyOverlap(ctx, now); err != nil {
			return fmt.Errorf("retire previous cookie signing key: %w", err)
		}
	}
	return nil
}

// ScheduledCookieKeyRotation rotates the cookie signing key when its durable age reaches the policy limit.
func (s *Server) ScheduledCookieKeyRotation(ctx context.Context) error {
	if s == nil || s.db == nil {
		slog.Warn("scheduled cookie signing key rotation failed", "error", "shared database is unavailable")
		return nil
	}
	if err := s.completeCookieSigningKeyRotationAudit(ctx, true); err != nil {
		slog.Warn("scheduled cookie signing key rotation failed", "error", err)
	}
	if _, found, err := s.db.GetAppSecretValue(ctx, "cookie_signing_key_previous"); err != nil {
		slog.Warn("scheduled cookie signing key rotation failed", "error", err)
	} else if !found {
		if err := s.rotateCookieSigningKeyIfDue(ctx, time.Now().UTC()); err != nil {
			slog.Warn("scheduled cookie signing key rotation failed", "error", err)
		}
	}
	if err := s.rotateCSRFTokenSecretIfDue(ctx, time.Now().UTC()); err != nil {
		slog.Warn("scheduled cookie signing key rotation failed", "error", err)
	}
	return nil
}

// ScheduledSAMLKeyRotation rotates or recovers generated SAML SP certificates.
func (s *Server) ScheduledSAMLKeyRotation(ctx context.Context) error {
	return s.rotateSAMLProviders(ctx, time.Now().UTC())
}

func (s *Server) rotateSAMLProviders(ctx context.Context, now time.Time) error {
	if s == nil || s.identityProviders == nil {
		return fmt.Errorf("SAML identity provider registry is unavailable")
	}
	var failures []error
	for _, provider := range s.identityProviders.List(identity.ProviderSAML) {
		if provider.SAML == nil {
			continue
		}
		changed, err := identity.RotateSAMLSPKeypair(provider.SAML, now)
		if err != nil {
			failures = append(failures, fmt.Errorf("rotate SAML SP certificate for provider %q: %w", provider.Name, err))
			continue
		}
		if changed {
			if err := s.updateIdentityProvider(provider); err != nil {
				failures = append(failures, fmt.Errorf("persist SAML SP certificate rotation for provider %q: %w", provider.Name, err))
			}
		}
	}
	return errors.Join(failures...)
}

// ScheduledUserDataRequests advances deletion requests after their cooling-off period.
func (s *Server) ScheduledPrivacyRequestWorker(ctx context.Context) error {
	if err := s.processQueuedUserExports(ctx); err != nil {
		return err
	}
	if err := s.drainPrivacyCleanupOutbox(ctx); err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	type deletion struct {
		requestID  string
		userID     int
		subjectRef string
	}
	var requests []deletion
	err := s.readScheduledRows(ctx, "SELECT id, user_id, subject_ref FROM privacy_requests WHERE kind = 'delete' AND status = 'queued' AND run_after <= ? ORDER BY created_at LIMIT 100", []any{now}, func(rows *sql.Rows) error {
		for rows.Next() {
			var request deletion
			if err := rows.Scan(&request.requestID, &request.userID, &request.subjectRef); err != nil {
				return fmt.Errorf("read queued deletion request: %w", err)
			}
			requests = append(requests, request)
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("read queued deletion requests: %w", err)
	}
	for _, request := range requests {
		if err := s.processUserDeletion(ctx, request.requestID, request.userID); err != nil {
			finished := time.Now().UTC().Unix()
			var attempts int
			if readErr := s.readScheduledRow(ctx, "SELECT attempts FROM privacy_requests WHERE id = ?", []any{request.requestID}, func(row *sql.Row) error { return row.Scan(&attempts) }); readErr != nil {
				return fmt.Errorf("read deletion request attempts: %w", readErr)
			}
			if attempts < 3 {
				_, updateErr := s.writeScheduledTable(ctx, "privacy_requests", "UPDATE privacy_requests SET status = 'queued', attempts = attempts + 1, run_after = ?, error_code = 'deletion_retry', updated_at = ? WHERE id = ? AND status = 'queued'", finished+int64(time.Minute.Seconds())*int64(attempts+1), finished, request.requestID)
				if updateErr != nil {
					return fmt.Errorf("schedule deletion retry: %w", updateErr)
				}
				continue
			}
			_, updateErr := s.writeScheduledTable(ctx, "privacy_requests", "UPDATE privacy_requests SET status = 'failed', error_code = 'worker_lost', active_key = ?, status_expires_at = ?, finished_at = ?, updated_at = ? WHERE id = ? AND status = 'queued'", request.subjectRef+":delete:"+request.requestID, finished+int64((30*24*time.Hour).Seconds()), finished, finished, request.requestID)
			if updateErr != nil {
				return fmt.Errorf("record deletion request failure: %w", updateErr)
			}
			return fmt.Errorf("process deletion request: %w", err)
		}
	}
	return s.drainPrivacyCleanupOutbox(ctx)
}

func (s *Server) ScheduledUserDataRequests(ctx context.Context) error {
	if err := s.ScheduledPrivacyRequestWorker(ctx); err != nil {
		return err
	}
	return s.ScheduledPrivacyRequestCleanup(ctx)
}

func (s *Server) ScheduledPrivacyRequestCleanup(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.expireUserExports(ctx); err != nil {
		return err
	}
	if err := s.cleanupExpiredUserExportFiles(ctx); err != nil {
		return err
	}
	if _, err := s.writeScheduledTable(ctx, "privacy_requests", "DELETE FROM privacy_requests WHERE status IN ('ready', 'completed', 'cancelled', 'failed', 'expired') AND status_expires_at < ?", time.Now().UTC().Unix()); err != nil {
		return err
	}
	return s.purgeModeratedUsers(ctx, time.Now().UTC())
}

func (s *Server) purgeModeratedUsers(ctx context.Context, now time.Time) error {
	ids := make([]int, 0)
	err := s.readScheduledRows(ctx, "SELECT id FROM users WHERE account_status = 'deleted' AND purge_after <= ? ORDER BY purge_after, id LIMIT 100", []any{now.Unix()}, func(rows *sql.Rows) error {
		for rows.Next() {
			var id int
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("read user due for purge: %w", err)
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("read users due for purge: %w", err)
	}
	for _, id := range ids {
		if err := s.removeUserExportFiles(ctx, id); err != nil {
			return err
		}
		err := s.db.WriteForTable(ctx, "privacy_requests", func(tx *sql.Tx) error {
			for _, statement := range []struct {
				sql   string
				label string
			}{
				{"DELETE FROM tokens WHERE owner_type = 'user' AND owner_id = ?", "API tokens"},
				{"DELETE FROM user_sessions WHERE user_id = ?", "sessions"},
				{"DELETE FROM user_activity WHERE user_id = ?", "login activity"},
				{"DELETE FROM user_api_daily_counts WHERE user_id = ?", "API activity"},
				{"UPDATE privacy_requests SET user_id = NULL WHERE user_id = ?", "data request ownership"},
				{"DELETE FROM privacy_subjects WHERE user_id = ?", "privacy subject mapping"},
			} {
				query, err := resolveServerSQL(statement.sql, s.db.GetType())
				if err != nil {
					return fmt.Errorf("resolve purged user's %s table: %w", statement.label, err)
				}
				if _, err := tx.ExecContext(ctx, query, id); err != nil {
					return fmt.Errorf("remove purged user's %s: %w", statement.label, err)
				}
			}
			deleteUser, err := resolveServerSQL("DELETE FROM users WHERE id = ? AND account_status = 'deleted' AND purge_after <= ?", s.db.GetType())
			if err != nil {
				return fmt.Errorf("resolve user purge table: %w", err)
			}
			result, err := tx.ExecContext(ctx, deleteUser, id, now.Unix())
			if err != nil {
				return fmt.Errorf("purge soft-deleted user: %w", err)
			}
			if count, err := result.RowsAffected(); err != nil {
				return fmt.Errorf("read purged user count: %w", err)
			} else if count != 1 {
				return nil
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("purge user data: %w", err)
		}
	}
	return nil
}

func (s *Server) removeUserExportFiles(ctx context.Context, userID int) error {
	ids := make([]string, 0)
	err := s.readScheduledRows(ctx, "SELECT id FROM privacy_requests WHERE user_id = ? AND kind = 'export'", []any{userID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("read purged user's export files: %w", err)
	}
	for _, id := range ids {
		if !validDataRequestID(id) {
			continue
		}
		if err := os.Remove(s.userExportPath(id)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove purged user's export file: %w", err)
		}
	}
	return nil
}

func (s *Server) cleanupExpiredUserExportFiles(ctx context.Context) error {
	ids := make([]string, 0)
	err := s.readScheduledRows(ctx, "SELECT id FROM privacy_requests WHERE kind = 'export' AND status = 'expired' ORDER BY updated_at LIMIT 100", nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("read expired export files: %w", err)
	}
	for _, id := range ids {
		if !validDataRequestID(id) {
			continue
		}
		if err := os.Remove(s.userExportPath(id)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove expired export file: %w", err)
		}
	}
	return nil
}

func (s *Server) processQueuedUserExports(ctx context.Context) error {
	staleCutoff := time.Now().UTC().Add(-15 * time.Minute).Unix()
	type exportRequest struct {
		requestID  string
		userID     int
		subjectRef string
		attempts   int
	}
	requests := make([]exportRequest, 0)
	err := s.readScheduledRows(ctx, "SELECT id, user_id, subject_ref, attempts FROM privacy_requests WHERE kind = 'export' AND (status = 'queued' OR (status = 'processing' AND claimed_at <= ?)) AND run_after <= ? ORDER BY created_at LIMIT 100", []any{staleCutoff, time.Now().UTC().Unix()}, func(rows *sql.Rows) error {
		for rows.Next() {
			var request exportRequest
			if err := rows.Scan(&request.requestID, &request.userID, &request.subjectRef, &request.attempts); err != nil {
				return fmt.Errorf("read queued export request: %w", err)
			}
			requests = append(requests, request)
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("read queued export requests: %w", err)
	}
	for _, request := range requests {
		now := time.Now().UTC().Unix()
		claimed, err := s.writeScheduledTable(ctx, "privacy_requests", "UPDATE privacy_requests SET status = 'processing', claimed_at = ?, claimed_by = ?, attempts = attempts + 1, updated_at = ? WHERE id = ? AND kind = 'export' AND (status = 'queued' OR (status = 'processing' AND claimed_at <= ?))", now, s.config.Cluster.NodeID, now, request.requestID, staleCutoff)
		if err != nil {
			return fmt.Errorf("claim export request: %w", err)
		}
		if count, _ := claimed.RowsAffected(); count != 1 {
			continue
		}
		user, err := s.userService.GetByID(ctx, request.userID)
		if err == nil {
			var data map[string]any
			data, err = s.userExportData(ctx, user)
			if err == nil {
				var payload []byte
				payload, err = json.Marshal(data)
				if err == nil {
					err = s.storeUserExport(request.requestID, request.userID, payload)
				}
			}
		}
		if err != nil {
			_ = os.Remove(s.userExportPath(request.requestID))
			finished := time.Now().UTC().Unix()
			if request.attempts+1 < 3 {
				_, updateErr := s.writeScheduledTable(ctx, "privacy_requests", "UPDATE privacy_requests SET status = 'queued', run_after = ?, claimed_at = NULL, claimed_by = NULL, error_code = 'export_retry', updated_at = ? WHERE id = ? AND status = 'processing'", finished+int64(time.Minute.Seconds())*int64(request.attempts+1), finished, request.requestID)
				if updateErr != nil {
					return fmt.Errorf("schedule export retry: %w", updateErr)
				}
				continue
			}
			_, updateErr := s.writeScheduledTable(ctx, "privacy_requests", "UPDATE privacy_requests SET status = 'failed', error_code = 'export_failed', active_key = ?, status_expires_at = ?, finished_at = ?, updated_at = ? WHERE id = ? AND status = 'processing'", request.subjectRef+":export:"+request.requestID, finished+int64((30*24*time.Hour).Seconds()), finished, finished, request.requestID)
			if updateErr != nil {
				return fmt.Errorf("record export failure: %w", updateErr)
			}
			continue
		}
		finished := time.Now().UTC().Unix()
		info, statErr := os.Stat(s.userExportPath(request.requestID))
		if statErr != nil {
			return fmt.Errorf("stat generated export: %w", statErr)
		}
		if _, err := s.writeScheduledTable(ctx, "privacy_requests", "UPDATE privacy_requests SET status = 'ready', error_code = NULL, file_path = ?, file_size = ?, active_key = ?, status_expires_at = ?, finished_at = ?, updated_at = ? WHERE id = ? AND status = 'processing'", s.userExportPath(request.requestID), info.Size(), request.subjectRef+":export:"+request.requestID, finished+int64((30*24*time.Hour).Seconds()), finished, finished, request.requestID); err != nil {
			_ = os.Remove(s.userExportPath(request.requestID))
			return fmt.Errorf("complete export request: %w", err)
		}
	}
	return nil
}

const userExportEncryptionContext = "privacy_requests.file_path"

func (s *Server) storeUserExport(requestID string, userID int, payload []byte) error {
	if !validDataRequestID(requestID) {
		return fmt.Errorf("invalid export request ID")
	}
	plaintext := fmt.Sprintf("casci-user-export:v1:%d:%s:", userID, requestID) + string(payload)
	ciphertext, err := config.EncryptSensitiveValue(plaintext, s.config.EncryptionKey, userExportEncryptionContext)
	if err != nil {
		return err
	}
	dir := filepath.Join(paths.DataDir(), "exports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, ".export-*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(temp.Name()) }()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.WriteString(ciphertext); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), s.userExportPath(requestID))
}

func (s *Server) readUserExport(requestID string, userID int) ([]byte, error) {
	if !validDataRequestID(requestID) {
		return nil, sql.ErrNoRows
	}
	ciphertext, err := os.ReadFile(s.userExportPath(requestID))
	if err != nil {
		return nil, err
	}
	plaintext, err := config.DecryptSensitiveValue(string(ciphertext), s.config.EncryptionKey, userExportEncryptionContext)
	if err != nil {
		plaintext, err = credentials.NewEncryptor(s.config.EncryptionKey).Decrypt(string(ciphertext))
	}
	if err != nil {
		return nil, err
	}
	prefix := fmt.Sprintf("casci-user-export:v1:%d:%s:", userID, requestID)
	if !strings.HasPrefix(plaintext, prefix) {
		return nil, fmt.Errorf("export owner binding is invalid")
	}
	return []byte(strings.TrimPrefix(plaintext, prefix)), nil
}

func (s *Server) userExportPath(requestID string) string {
	return filepath.Join(paths.DataDir(), "exports", requestID+".json.enc")
}

func validDataRequestID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for _, char := range value {
		if char != '-' && (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

func (s *Server) expireUserExports(ctx context.Context) error {
	cutoff := time.Now().UTC().Add(-7 * 24 * time.Hour).Unix()
	type expiredExport struct{ id, subjectRef string }
	ids := make([]expiredExport, 0)
	err := s.readScheduledRows(ctx, "SELECT id, subject_ref FROM privacy_requests WHERE kind = 'export' AND status = 'ready' AND updated_at < ? ORDER BY updated_at LIMIT 100", []any{cutoff}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item expiredExport
			if err := rows.Scan(&item.id, &item.subjectRef); err != nil {
				return err
			}
			ids = append(ids, item)
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("read expired exports: %w", err)
	}
	for _, item := range ids {
		id := item.id
		if !validDataRequestID(id) {
			continue
		}
		if err := os.Remove(s.userExportPath(id)); err != nil && !os.IsNotExist(err) {
			return err
		}
		finished := time.Now().UTC().Unix()
		if _, err := s.writeScheduledTable(ctx, "privacy_requests", "UPDATE privacy_requests SET status = 'expired', active_key = ?, status_expires_at = ?, finished_at = ?, updated_at = ? WHERE id = ? AND status = 'ready'", item.subjectRef+":export:"+id, finished+int64((30*24*time.Hour).Seconds()), finished, finished, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) processUserDeletion(ctx context.Context, requestID string, userID int) error {
	cleanupRegistration, ok := database.OwnershipRegistrationFor("privacy_requests")
	if !ok || cleanupRegistration.ReferenceColumn == "" || cleanupRegistration.TargetKind == "" || cleanupRegistration.ReferenceAction == "" {
		return fmt.Errorf("privacy request cleanup reference is not registered")
	}
	auditRegistration, ok := database.OwnershipRegistrationFor("audit_log")
	if !ok || auditRegistration.Database != database.ServerDatabase || auditRegistration.ReferenceColumn != "user_id" || auditRegistration.TargetKind != "database" || auditRegistration.ReferenceAction != "delete-audit-mirror-rows" {
		return fmt.Errorf("audit mirror cleanup reference is not registered")
	}
	var auditRows int
	if err := s.readScheduledRow(ctx, "SELECT COUNT(*) FROM audit_log WHERE user_id = ?", []any{userID}, func(row *sql.Row) error { return row.Scan(&auditRows) }); err != nil {
		return fmt.Errorf("read audit mirror rows before account deletion: %w", err)
	}
	cleanupTarget := cleanupRegistration.Table + "." + cleanupRegistration.ReferenceColumn
	now := time.Now().UTC().Unix()
	type exportToExpire struct{ id, subjectRef, filePath string }
	var exportIDs []exportToExpire
	err := s.db.WriteForTable(ctx, "privacy_requests", func(tx *sql.Tx) error {
		query := "UPDATE privacy_requests SET status = 'processing', claimed_at = ?, claimed_by = ?, attempts = attempts + 1, updated_at = ? WHERE id = ? AND user_id = ? AND status = 'queued' AND run_after <= ?"
		values := []any{now, s.config.Cluster.NodeID, now, requestID, userID, now}
		query, err := resolveServerSQL(query, s.db.GetType())
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, query, values...)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count == 0 {
			return sql.ErrNoRows
		}
		exportQuery, err := resolveServerSQL("SELECT id, subject_ref, COALESCE(file_path, '') FROM privacy_requests WHERE user_id = ? AND kind = 'export' AND status IN ('queued', 'processing', 'ready')", s.db.GetType())
		if err != nil {
			return err
		}
		exportRows, err := tx.QueryContext(ctx, exportQuery, userID)
		if err != nil {
			return err
		}
		for exportRows.Next() {
			var exportID exportToExpire
			if err := exportRows.Scan(&exportID.id, &exportID.subjectRef, &exportID.filePath); err != nil {
				_ = exportRows.Close()
				return err
			}
			exportIDs = append(exportIDs, exportID)
		}
		if err := exportRows.Err(); err != nil {
			_ = exportRows.Close()
			return err
		}
		if err := exportRows.Close(); err != nil {
			return err
		}
		for _, exportID := range exportIDs {
			if exportID.filePath != "" {
				if filepath.Clean(exportID.filePath) != s.userExportPath(exportID.id) {
					return fmt.Errorf("privacy export %q has an invalid cleanup path", exportID.id)
				}
				reference, err := config.EncryptSensitiveValue(exportID.filePath, s.config.EncryptionKey, "privacy_cleanup_outbox.reference_enc")
				if err != nil {
					return fmt.Errorf("encrypt privacy export cleanup reference: %w", err)
				}
				outboxID := make([]byte, 16)
				if _, err := rand.Read(outboxID); err != nil {
					return fmt.Errorf("create privacy cleanup identifier: %w", err)
				}
				insertOutbox, err := resolveServerSQL("INSERT INTO privacy_cleanup_outbox (id, request_id, subject_ref, target_kind, target, action, reference_enc, attempts, next_attempt_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)", s.db.GetType())
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, insertOutbox, hex.EncodeToString(outboxID), requestID, exportID.subjectRef, cleanupRegistration.TargetKind, cleanupTarget, cleanupRegistration.ReferenceAction, reference, now, now, now); err != nil {
					return fmt.Errorf("queue privacy export cleanup: %w", err)
				}
			}
			updateQuery, err := resolveServerSQL("UPDATE privacy_requests SET status = 'expired', active_key = ?, status_expires_at = ?, finished_at = ?, updated_at = ?, user_id = NULL, file_path = NULL, file_size = NULL WHERE id = ?", s.db.GetType())
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, updateQuery, exportID.subjectRef+":export:"+exportID.id, now+int64((30*24*time.Hour).Seconds()), now, now, exportID.id); err != nil {
				return err
			}
		}
		avatarRegistration, registered := database.OwnershipRegistrationFor("user_avatar_settings")
		if !registered || avatarRegistration.ReferenceColumn == "" || avatarRegistration.TargetKind == "" || avatarRegistration.ReferenceAction == "" {
			return fmt.Errorf("user avatar cleanup reference is not registered")
		}
		var avatarSubjectRef string
		if err := tx.QueryRowContext(ctx, bindServerSQL("SELECT subject_ref FROM privacy_requests WHERE id = ?", s.db.GetType()), requestID).Scan(&avatarSubjectRef); err != nil {
			return err
		}
		if auditRows > 0 {
			reference, err := config.EncryptSensitiveValue(strconv.Itoa(userID), s.config.EncryptionKey, privacyCleanupReferenceContext)
			if err != nil {
				return fmt.Errorf("encrypt audit mirror cleanup reference: %w", err)
			}
			outboxID := make([]byte, 16)
			if _, err := rand.Read(outboxID); err != nil {
				return fmt.Errorf("create privacy cleanup identifier: %w", err)
			}
			insert, err := resolveServerSQL("INSERT INTO privacy_cleanup_outbox (id, request_id, subject_ref, target_kind, target, action, reference_enc, attempts, next_attempt_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)", s.db.GetType())
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, insert, hex.EncodeToString(outboxID), requestID, avatarSubjectRef, auditRegistration.TargetKind, auditRegistration.Table+"."+auditRegistration.ReferenceColumn, auditRegistration.ReferenceAction, reference, now, now, now); err != nil {
				return fmt.Errorf("queue audit mirror cleanup: %w", err)
			}
		}
		avatarQuery, err := resolveServerSQL("SELECT "+avatarRegistration.ReferenceColumn+" FROM user_avatar_settings WHERE user_id = ? AND avatar_type = 'upload'", s.db.GetType())
		if err != nil {
			return err
		}
		avatarRows, err := tx.QueryContext(ctx, avatarQuery, userID)
		if err != nil {
			return err
		}
		var avatarPaths []string
		for avatarRows.Next() {
			var avatarPath string
			if err := avatarRows.Scan(&avatarPath); err != nil {
				_ = avatarRows.Close()
				return err
			}
			avatarPaths = append(avatarPaths, avatarPath)
		}
		if err := avatarRows.Err(); err != nil {
			_ = avatarRows.Close()
			return err
		}
		if err := avatarRows.Close(); err != nil {
			return err
		}
		for _, avatarPath := range avatarPaths {
			if avatarPath == "" {
				avatarPath = s.userAvatarFilePath(userID)
			}
			reference, err := config.EncryptSensitiveValue(avatarPath, s.config.EncryptionKey, privacyCleanupReferenceContext)
			if err != nil {
				return fmt.Errorf("encrypt privacy avatar cleanup reference: %w", err)
			}
			outboxID := make([]byte, 16)
			if _, err := rand.Read(outboxID); err != nil {
				return fmt.Errorf("create privacy cleanup identifier: %w", err)
			}
			insertOutbox, err := resolveServerSQL("INSERT INTO privacy_cleanup_outbox (id, request_id, subject_ref, target_kind, target, action, reference_enc, attempts, next_attempt_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)", s.db.GetType())
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, insertOutbox, hex.EncodeToString(outboxID), requestID, avatarSubjectRef, avatarRegistration.TargetKind, avatarRegistration.Table+"."+avatarRegistration.ReferenceColumn, avatarRegistration.ReferenceAction, reference, now, now, now); err != nil {
				return fmt.Errorf("queue privacy avatar cleanup: %w", err)
			}
		}
		if err := s.queueUserArtifactCleanup(ctx, tx, userID, requestID, avatarSubjectRef, now); err != nil {
			return err
		}
		deleteArtifacts, err := resolveServerSQL("DELETE FROM artifacts WHERE build_id IN (SELECT b.id FROM builds b JOIN projects p ON p.id = b.project_id WHERE p.user_id = ?)", s.db.GetType())
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, deleteArtifacts, userID); err != nil {
			return fmt.Errorf("delete owned artifact records: %w", err)
		}
		if err := deleteRegisteredUserSubjectRows(ctx, tx, s.db.GetType(), userID); err != nil {
			return err
		}
		deleteQuery := "DELETE FROM users WHERE id = ?"
		if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
			deleteQuery = "DELETE FROM users WHERE id = $1"
		}
		deleteQuery, err = resolveServerSQL(deleteQuery, s.db.GetType())
		if err != nil {
			return err
		}
		deleted, err := tx.ExecContext(ctx, deleteQuery, userID)
		if err != nil {
			return err
		}
		count, err = deleted.RowsAffected()
		if err != nil || count == 0 {
			return sql.ErrNoRows
		}
		var subjectRef string
		subjectQuery, err := resolveServerSQL("SELECT subject_ref FROM privacy_requests WHERE id = ?", s.db.GetType())
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, subjectQuery, requestID).Scan(&subjectRef); err != nil {
			return err
		}
		clearOwners, err := resolveServerSQL("UPDATE privacy_requests SET user_id = NULL WHERE user_id = ?", s.db.GetType())
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, clearOwners, userID); err != nil {
			return err
		}
		pendingCleanupQuery, err := resolveServerSQL("SELECT COUNT(*) FROM privacy_cleanup_outbox WHERE request_id = ?", s.db.GetType())
		if err != nil {
			return err
		}
		var pendingCleanup int
		if err := tx.QueryRowContext(ctx, pendingCleanupQuery, requestID).Scan(&pendingCleanup); err != nil {
			return err
		}
		if pendingCleanup == 0 {
			completeQuery, err := resolveServerSQL("UPDATE privacy_requests SET status = 'completed', active_key = ?, status_expires_at = ?, finished_at = ?, updated_at = ? WHERE id = ?", s.db.GetType())
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, completeQuery, subjectRef+":delete:"+requestID, now+int64((30*24*time.Hour).Seconds()), now, now, requestID); err != nil {
				return err
			}
		}
		removeSubject, err := resolveServerSQL("DELETE FROM privacy_subjects WHERE subject_ref = ? AND user_id = ?", s.db.GetType())
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, removeSubject, subjectRef, userID)
		return err
	})
	if err != nil {
		return err
	}
	return s.drainPrivacyCleanupOutbox(ctx)
}

type privacyArtifactCleanupReference struct {
	StorageType         string                             `json:"storage_type"`
	StoragePath         string                             `json:"storage_path"`
	StorageConnectionID string                             `json:"storage_connection_id,omitempty"`
	Credentials         *infrastructure.StorageCredentials `json:"credentials,omitempty"`
}

func (s *Server) queueUserArtifactCleanup(ctx context.Context, tx *sql.Tx, userID int, requestID, subjectRef string, now int64) error {
	registration, registered := database.OwnershipRegistrationFor("artifacts")
	if !registered || registration.ReferenceColumn != "storage_path" || registration.TargetKind != "provider" || registration.ReferenceAction != "delete-artifact-object" {
		return fmt.Errorf("artifact cleanup reference is not registered")
	}
	query, err := resolveServerSQL("SELECT DISTINCT a.storage_type, a.storage_path, a.storage_connection_id FROM artifacts a JOIN builds b ON b.id = a.build_id JOIN projects p ON p.id = b.project_id WHERE p.user_id = ? ORDER BY a.storage_type, a.storage_path, a.storage_connection_id", s.db.GetType())
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, query, userID)
	if err != nil {
		return fmt.Errorf("read owned artifact references: %w", err)
	}
	var references []privacyArtifactCleanupReference
	for rows.Next() {
		var reference privacyArtifactCleanupReference
		if err := rows.Scan(&reference.StorageType, &reference.StoragePath, &reference.StorageConnectionID); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read owned artifact reference: %w", err)
		}
		references = append(references, reference)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read owned artifact references: %w", err)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for index := range references {
		reference := &references[index]
		if reference.StorageType == "" || reference.StoragePath == "" {
			return fmt.Errorf("owned artifact has an incomplete storage reference")
		}
		if reference.StorageConnectionID != "" {
			if s.infrastructureService == nil {
				return fmt.Errorf("artifact storage connection service is unavailable")
			}
			credentials, err := s.infrastructureService.GetStorageCredentialsInTx(ctx, tx, userID, reference.StorageConnectionID)
			if err != nil {
				return fmt.Errorf("read artifact storage provider credentials: %w", err)
			}
			reference.Credentials = credentials
		} else if reference.StorageType != "local" {
			return fmt.Errorf("artifact provider %q has no owned storage connection", reference.StorageType)
		}
		encoded, err := json.Marshal(reference)
		if err != nil {
			return fmt.Errorf("encode artifact cleanup reference: %w", err)
		}
		encrypted, err := config.EncryptSensitiveValue(string(encoded), s.config.EncryptionKey, privacyCleanupReferenceContext)
		if err != nil {
			return fmt.Errorf("encrypt artifact cleanup reference: %w", err)
		}
		outboxID := make([]byte, 16)
		if _, err := rand.Read(outboxID); err != nil {
			return fmt.Errorf("create privacy cleanup identifier: %w", err)
		}
		insert, err := resolveServerSQL("INSERT INTO privacy_cleanup_outbox (id, request_id, subject_ref, target_kind, target, action, reference_enc, attempts, next_attempt_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)", s.db.GetType())
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, insert, hex.EncodeToString(outboxID), requestID, subjectRef, registration.TargetKind, registration.Table+"."+registration.ReferenceColumn, registration.ReferenceAction, encrypted, now, now, now); err != nil {
			return fmt.Errorf("queue artifact provider cleanup: %w", err)
		}
	}
	return nil
}

func deleteRegisteredUserSubjectRows(ctx context.Context, tx *sql.Tx, dialect string, userID int) error {
	for _, registration := range database.OwnershipRegistry() {
		if registration.Database != database.UsersDatabase || registration.Legacy || registration.OwnerColumn != "user_id" {
			continue
		}
		if registration.Table == "privacy_requests" || registration.Table == "privacy_subjects" {
			continue
		}
		query, err := resolveServerSQL("DELETE FROM "+registration.Table+" WHERE "+registration.OwnerColumn+" = ?", dialect)
		if err != nil {
			return fmt.Errorf("resolve registered user data deletion for %q: %w", registration.Table, err)
		}
		if _, err := tx.ExecContext(ctx, query, userID); err != nil {
			return fmt.Errorf("delete registered user data from %q: %w", registration.Table, err)
		}
	}
	return nil
}

func removeRetiredPGPKey(securityDir string, now time.Time) error {
	keyPath := filepath.Join(securityDir, "pgp.priv.old.asc.enc")
	info, err := os.Lstat(keyPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("retired PGP key is not a regular file")
	}
	if now.Sub(info.ModTime()) < 30*24*time.Hour {
		return nil
	}
	return os.Remove(keyPath)
}

// ScheduledLogRotation applies configured rotation and retention policies to every log.
func (s *Server) ScheduledLogRotation(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	logs := s.config.Server.Logs
	policies := []struct {
		name   string
		policy config.LogKindConfig
	}{
		{name: "access.log", policy: logs.Access},
		{name: "server.log", policy: logs.Server},
		{name: "error.log", policy: logs.Error},
		{name: "audit.log", policy: logs.Audit},
		{name: "security.log", policy: logs.Security},
		{name: "debug.log", policy: logs.Debug},
	}
	now := time.Now().UTC()
	for _, item := range policies {
		if !item.policy.Enabled {
			continue
		}
		if err := RotateConfiguredLog(paths.LogDir(), item.name, item.policy, now); err != nil {
			return fmt.Errorf("rotate %s: %w", item.name, err)
		}
	}
	if s.auditService != nil {
		if err := s.auditService.Rotate(ctx, now); err != nil {
			return fmt.Errorf("rotate audit ledger: %w", err)
		}
	}
	return nil
}
