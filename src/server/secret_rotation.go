package server

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/notification"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/privacy"
	"github.com/webappsgo/tachyonci/src/secretrotation"
	"github.com/webappsgo/tachyonci/src/securitykey"
)

func (s *Server) initializeSecretRotation(ctx context.Context) error {
	graceKey := ""
	service := &secretrotation.Service{
		DB: s.db, ConfigDir: paths.ConfigDir(), EncryptionKey: s.config.EncryptionKey,
		EncryptionVersion: s.config.EncryptionKeyVersion, ClusterEnabled: s.config.Cluster.Enabled,
		NodeID: s.config.Cluster.NodeID,
		CheckHealthy: func(ctx context.Context) error {
			if !s.config.Cluster.Enabled {
				return nil
			}
			if !isRemoteDatabaseDialect(s.db.Dialect()) {
				return fmt.Errorf("cluster rotation requires the shared remote database")
			}
			if s.nodeService == nil {
				return fmt.Errorf("cluster node health is unavailable")
			}
			clusterNodes, err := s.nodeService.List(ctx)
			if err != nil {
				return fmt.Errorf("cluster node health could not be read: %w", err)
			}
			versions, err := currentClusterSecretVersions(ctx, s.db)
			if err != nil {
				return fmt.Errorf("cluster secret versions could not be read: %w", err)
			}
			return checkCookieRotationClusterNodes(clusterNodes, versions)
		},
		Audit: func(ctx context.Context, action string, fields map[string]any) error {
			if s.auditService == nil {
				return fmt.Errorf("security audit service is unavailable")
			}
			actor, _ := fields["actor"].(string)
			reason, _ := fields["reason"].(string)
			source, _ := fields["source"].(string)
			return s.auditService.LogAction(ctx, 0, actor, action, "app_secrets", 0,
				fmt.Sprintf("source=%s reason=%s", source, auditSafeText(reason)), true, nil)
		},
		ApplyEncryptionKey: func(key string, version int) error {
			s.config.EncryptionKey = key
			s.config.EncryptionKeyVersion = version
			previous := graceKey
			if previous == "" {
				previous = s.secretRotation.EncryptionKey
			}
			if s.credentialService != nil {
				if err := s.credentialService.SetEncryptionKeys(key, previous); err != nil {
					return err
				}
			}
			if s.infrastructureService != nil {
				if err := s.infrastructureService.SetEncryptionKeys(key, previous); err != nil {
					return err
				}
			}
			if s.adminService != nil {
				if err := s.adminService.SetEncryptionKeys(key, previous); err != nil {
					return err
				}
			}
			if s.userTOTPService != nil {
				if err := s.userTOTPService.SetEncryptionKeys(key, previous); err != nil {
					return err
				}
			}
			if s.authManager != nil {
				if err := s.authManager.SetJWTSigningKeys(key, previous); err != nil {
					return err
				}
			}
			if s.adminSessions != nil {
				if err := s.adminSessions.SetSessionSigningKeys(key, previous); err != nil {
					return err
				}
			}
			if s.securityReportService != nil {
				if err := s.securityReportService.SetEncryptionKeys(key, previous); err != nil {
					return err
				}
			}
			return nil
		},
		ReencryptDependents: s.reencryptAtRestData,
	}
	s.secretRotation = service
	_, staged, err := config.ValidateEncryptionKeyRotationStage()
	if err != nil {
		return err
	}
	values, err := s.db.GetAppSecretValues(ctx, "encryption_key_previous", "encryption_key_previous_until")
	if err != nil {
		return fmt.Errorf("load previous encryption key for grace reads: %w", err)
	}
	if wrapped := values["encryption_key_previous"]; wrapped != "" && !staged {
		until, parseErr := time.Parse(time.RFC3339Nano, values["encryption_key_previous_until"])
		if parseErr != nil {
			return fmt.Errorf("previous encryption-key expiry is invalid")
		}
		if time.Now().UTC().Before(until) {
			graceKey, err = config.UnwrapPreviousEncryptionKey(wrapped, service.EncryptionKey)
			if err != nil {
				return err
			}
			if err := service.ApplyEncryptionKey(service.EncryptionKey, service.EncryptionVersion); err != nil {
				return err
			}
		}
	}
	if err := service.RecoverInstallationSecretRotation(ctx); err != nil {
		return err
	}
	if err := s.reloadInstallationSecretRing(ctx); err != nil {
		return err
	}
	return service.RecoverEncryptionKeyRotation(ctx)
}

func (s *Server) reloadInstallationSecretRing(ctx context.Context) error {
	current, found, err := s.db.GetAppSecretRecord(ctx, "installation_secret")
	if err != nil {
		return fmt.Errorf("reload installation secret: %w", err)
	}
	if !found {
		return fmt.Errorf("installation secret is unavailable")
	}
	secret, err := base64.StdEncoding.DecodeString(strings.TrimSpace(current.Value))
	if err != nil || len(secret) != 32 {
		return fmt.Errorf("installation secret is invalid")
	}
	values, err := s.db.GetAppSecretValues(ctx, "installation_secret_previous", "installation_secret_previous_until")
	if err != nil {
		return fmt.Errorf("reload previous installation secret: %w", err)
	}
	var previous []byte
	var previousUntil time.Time
	if values["installation_secret_previous"] != "" {
		previousUntil, err = time.Parse(time.RFC3339Nano, values["installation_secret_previous_until"])
		if err != nil {
			return fmt.Errorf("previous installation-secret expiry is invalid")
		}
		if time.Now().UTC().Before(previousUntil) {
			previous, err = base64.StdEncoding.DecodeString(strings.TrimSpace(values["installation_secret_previous"]))
			if err != nil || len(previous) != 32 {
				return fmt.Errorf("previous installation secret is invalid")
			}
		} else {
			previousUntil = time.Time{}
		}
	}
	s.installationSecretMu.Lock()
	for i := range s.installationSecret {
		s.installationSecret[i] = 0
	}
	for i := range s.installationSecretPrevious {
		s.installationSecretPrevious[i] = 0
	}
	s.installationSecret = append([]byte(nil), secret...)
	s.installationSecretPrevious = append([]byte(nil), previous...)
	s.installationSecretPreviousUntil = previousUntil
	s.installationSecretMu.Unlock()
	s.securityKeyManager, err = securitykey.NewManager(paths.ConfigDir(), secret)
	if err != nil {
		return fmt.Errorf("reload installation-secret security key manager: %w", err)
	}
	s.loginLimiter = newLoginRateLimiterWithPolicy(s.config.Server.IPBlock, s.config.Server.RateLimit.AuthFailures, secret)
	s.requestLimiter = newRequestRateLimiter(secret)
	s.clusterSecretVersionsMu.Lock()
	s.clusterSecretVersions["installation_secret"] = int(current.Version)
	s.clusterSecretVersionsMu.Unlock()
	s.refreshSyslogSecrets(ctx, nil)
	return nil
}

func auditSafeText(value string) string {
	return strings.NewReplacer("\n", " ", "\r", " ").Replace(value)
}

func (s *Server) currentInstallationSecret() []byte {
	s.installationSecretMu.RLock()
	defer s.installationSecretMu.RUnlock()
	return append([]byte(nil), s.installationSecret...)
}

func (s *Server) installationSecretRing(now time.Time) (current, previous []byte) {
	s.installationSecretMu.RLock()
	defer s.installationSecretMu.RUnlock()
	current = append([]byte(nil), s.installationSecret...)
	if len(s.installationSecretPrevious) == 32 && now.UTC().Before(s.installationSecretPreviousUntil) {
		previous = append([]byte(nil), s.installationSecretPrevious...)
	}
	return current, previous
}

func (s *Server) reencryptAtRestData(ctx context.Context, oldKey, newKey string) error {
	if err := s.db.ReencryptPrivacyCleanupReferences(ctx, oldKey, newKey); err != nil {
		return err
	}
	if err := privacy.ReencryptExportFiles(ctx, s.db, filepath.Join(paths.DataDir(), "exports"), oldKey, newKey); err != nil {
		return err
	}
	if s.credentialService != nil {
		if err := s.credentialService.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
			return err
		}
	}
	if s.infrastructureService != nil {
		if err := s.infrastructureService.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
			return err
		}
	}
	if err := notification.NewDatabaseSQLRepository(s.db, oldKey).ReencryptAtRest(ctx, oldKey, newKey); err != nil {
		return err
	}
	if s.userTOTPService != nil {
		if err := s.userTOTPService.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
			return err
		}
	}
	if s.adminService != nil {
		if err := s.adminService.ReencryptTOTPAtRest(ctx, oldKey, newKey); err != nil {
			return err
		}
	}
	if s.securityReportService != nil {
		if err := s.securityReportService.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) handleAdminEncryptionKey(w http.ResponseWriter, r *http.Request, account *UserContext) {
	if r.Method == http.MethodPost {
		s.handleAdminSecretRotation(w, r, account, "encryption_key")
		return
	}
	lang := requestPageLanguage(r)
	data := AdminSectionPageData{
		PageData:                  PageData{Title: i18n.T(lang, "admin_security_section.encryption_title"), Active: "security-encryption", User: account, NoIndex: true},
		Description:               i18n.T(lang, "admin_security_section.encryption_description"),
		SecurityEncryptionSection: true,
		SecurityEncryptionSaved:   r.URL.Query().Get("saved") == "1",
		SecurityEncryptionFailed:  r.URL.Query().Get("failed") == "1",
		EncryptionVersion:         s.config.EncryptionKeyVersion,
	}
	if version, rotatedAt, err := config.EncryptionKeyRotationMetadata(); err != nil {
		data.Error = i18n.T(lang, "admin_security_section.encryption_metadata_unavailable")
	} else {
		data.EncryptionVersion = version
		data.EncryptionRotatedAt = rotatedAt
	}
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	s.populatePageData(&data.PageData, r)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Encryption key page could not be rendered", err)
	}
}

func (s *Server) handleAdminSecretRotation(w http.ResponseWriter, r *http.Request, account *UserContext, name string) {
	r = r.WithContext(context.WithValue(r.Context(), httpRequestContextKey{}, r))
	base := "/server/" + s.config.Server.AdminPath + "/security/"
	if name == "installation_secret" {
		base += "keypair"
	} else {
		base += "encryption"
	}
	redirect := func(ok bool) {
		state := "failed=1"
		if ok {
			state = "saved=1"
		}
		http.Redirect(w, r, base+"?"+state, http.StatusSeeOther)
	}
	event := "security." + name + "_rotated"
	fail := func(reason string) {
		_ = s.logKeypairAction(r.Context(), account, event, reason, false)
		redirect(false)
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil || s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		fail("")
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if account == nil || account.ID < 1 || s.secretRotation == nil || r.FormValue("confirm") != "ROTATE" || len([]rune(reason)) < 10 || len([]rune(reason)) > 500 || s.adminService == nil {
		fail(reason)
		return
	}
	allowed, err := s.consumeKeypairActionLimit(r.Context(), account.ID, event, time.Now().UTC())
	if err != nil || !allowed {
		fail(reason)
		return
	}
	if _, err := s.adminService.VerifyCurrentPassword(r.Context(), int(account.ID), r.FormValue("password")); err != nil {
		fail(reason)
		return
	}
	request, _ := r.Context().Value(httpRequestContextKey{}).(*http.Request)
	ip := "local"
	if request != nil {
		ip = loginClientAddress(request)
	}
	var rotationErr error
	if name == "installation_secret" {
		rotationErr = s.secretRotation.RotateInstallationSecret(r.Context(), account.Username, ip, reason)
		if rotationErr == nil {
			rotationErr = s.reloadInstallationSecretRing(r.Context())
		}
	} else {
		rotationErr = s.secretRotation.RotateEncryptionKey(r.Context(), account.Username, ip, reason)
	}
	if rotationErr != nil {
		fail(reason)
		return
	}
	redirect(true)
}
