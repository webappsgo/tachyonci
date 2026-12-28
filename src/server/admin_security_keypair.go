package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/securitykey"
)

type securityKeyMetadata struct {
	Fingerprint string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Revoked     bool
}

var errSecurityKeypairExists = errors.New("a security keypair or its metadata already exists")
var errSecurityKeyIdentityUnavailable = errors.New("application name and security contact email are required")

func (s *Server) initializeSecurityKeyMetadata(ctx context.Context) error {
	if s.db == nil || s.securityKeyManager == nil {
		return errors.New("security key storage is unavailable")
	}
	if err := s.db.EnsureSecurityPGPKeyMetadata(ctx); err != nil {
		return err
	}
	if s.config.Cluster.Enabled && s.db.Dialect() != "sqlite" {
		if err := s.syncClusterSecurityKey(ctx, true); err != nil {
			return fmt.Errorf("synchronize clustered security keypair: %w", err)
		}
	}
	metadata, err := s.loadSecurityKeyMetadata(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	fingerprint := ""
	if err == nil {
		fingerprint = metadata.Fingerprint
	}
	_, err = s.securityKeyManager.RecoverStaged(fingerprint)
	return err
}

func (s *Server) syncClusterSecurityKey(ctx context.Context, force bool) error {
	if s == nil || s.db == nil || s.securityKeyManager == nil || s.config == nil || !s.config.Cluster.Enabled || s.db.Dialect() == "sqlite" {
		return nil
	}
	s.securityKeyMu.Lock()
	defer s.securityKeyMu.Unlock()
	privateValue, privateVersion, privateFound, err := s.db.GetVersionedAppSecret(ctx, "pgp_priv_enc")
	if err != nil {
		return err
	}
	publicValue, publicVersion, publicFound, err := s.db.GetVersionedAppSecret(ctx, "pgp_pub")
	if err != nil {
		return err
	}
	if !privateFound && !publicFound {
		if _, err := s.securityKeyManager.PublicKey(); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		public, encryptedPrivate, _, err := s.securityKeyManager.ExportBackupKeyMaterial()
		if err != nil {
			return err
		}
		if err := s.db.WriteForTable(ctx, "app_secrets", func(tx *sql.Tx) error {
			return s.db.SetAppSecretValuesTx(ctx, tx, map[string]string{
				"pgp_priv_enc": base64.StdEncoding.EncodeToString(encryptedPrivate),
				"pgp_pub":      string(public),
			})
		}); err != nil {
			return fmt.Errorf("initialize shared PGP keypair: %w", err)
		}
		privateValue, privateVersion, privateFound, err = s.db.GetVersionedAppSecret(ctx, "pgp_priv_enc")
		if err != nil {
			return err
		}
		publicValue, publicVersion, publicFound, err = s.db.GetVersionedAppSecret(ctx, "pgp_pub")
		if err != nil {
			return err
		}
	}
	if !privateFound || !publicFound {
		return errors.New("shared PGP keypair rows are incomplete")
	}
	if !force && privateVersion == s.clusterPGPPrivateVersion && publicVersion == s.clusterPGPPublicVersion {
		return nil
	}
	if privateValue == "" && publicValue == "" {
		if err := s.securityKeyManager.InstallSharedKeyMaterial(nil, nil, securitykey.KeyInfo{}); err != nil {
			return err
		}
		s.clusterPGPPrivateVersion = privateVersion
		s.clusterPGPPublicVersion = publicVersion
		return nil
	}
	if privateValue == "" || publicValue == "" {
		return errors.New("shared PGP keypair rows contain incomplete key material")
	}
	metadata, err := s.loadSecurityKeyMetadata(ctx)
	if err != nil {
		return fmt.Errorf("load shared PGP key metadata: %w", err)
	}
	encryptedPrivate, err := base64.StdEncoding.DecodeString(privateValue)
	if err != nil {
		return fmt.Errorf("decode shared encrypted PGP private key: %w", err)
	}
	if err := s.securityKeyManager.InstallSharedKeyMaterial(encryptedPrivate, []byte(publicValue), securitykey.KeyInfo{
		Fingerprint: metadata.Fingerprint, CreatedAt: metadata.CreatedAt, ExpiresAt: metadata.ExpiresAt,
	}); err != nil {
		return err
	}
	s.clusterPGPPrivateVersion = privateVersion
	s.clusterPGPPublicVersion = publicVersion
	return nil
}

func (s *Server) runClusterSecurityKeySync(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			checkCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			err := s.syncClusterSecurityKey(checkCtx, false)
			cancel()
			if err != nil {
				log.Printf("WARN: cluster PGP key synchronization failed: %v", err)
			}
		}
	}
}

func (s *Server) loadSecurityKeyMetadata(ctx context.Context) (securityKeyMetadata, error) {
	var metadata securityKeyMetadata
	var createdAt, expiresAt string
	query := bindServerSQL(`SELECT fingerprint, created_at, expires_at, revoked FROM security_pgp_key_metadata WHERE id = 1`, s.db.GetType())
	err := s.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query).Scan(&metadata.Fingerprint, &createdAt, &expiresAt, &metadata.Revoked)
	})
	if err != nil {
		return securityKeyMetadata{}, err
	}
	metadata.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return securityKeyMetadata{}, fmt.Errorf("parse key creation time: %w", err)
	}
	metadata.ExpiresAt, err = time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		return securityKeyMetadata{}, fmt.Errorf("parse key expiry: %w", err)
	}
	return metadata, nil
}

func (s *Server) storeSecurityKeyMetadataTx(ctx context.Context, tx *sql.Tx, info securitykey.KeyInfo) error {
	query := `INSERT INTO security_pgp_key_metadata (id, fingerprint, created_at, expires_at, last_rotated_at, revoked)
		VALUES (1, ?, ?, ?, NULL, FALSE)
		ON CONFLICT (id) DO UPDATE SET fingerprint = excluded.fingerprint, created_at = excluded.created_at, expires_at = excluded.expires_at, last_rotated_at = NULL, revoked = FALSE`
	if strings.Contains(strings.ToLower(s.db.GetType()), "mysql") {
		query = `INSERT INTO security_pgp_key_metadata (id, fingerprint, created_at, expires_at, last_rotated_at, revoked)
			VALUES (1, ?, ?, ?, NULL, FALSE)
			ON DUPLICATE KEY UPDATE fingerprint = VALUES(fingerprint), created_at = VALUES(created_at), expires_at = VALUES(expires_at), last_rotated_at = NULL, revoked = FALSE`
	} else if strings.Contains(strings.ToLower(s.db.GetType()), "mssql") || strings.Contains(strings.ToLower(s.db.GetType()), "sqlserver") {
		query = `MERGE security_pgp_key_metadata WITH (HOLDLOCK) AS target USING (SELECT 1 AS id, @p1 AS fingerprint, @p2 AS created_at, @p3 AS expires_at) AS source ON target.id = source.id WHEN MATCHED THEN UPDATE SET fingerprint = source.fingerprint, created_at = source.created_at, expires_at = source.expires_at, last_rotated_at = NULL, revoked = 0 WHEN NOT MATCHED THEN INSERT (id, fingerprint, created_at, expires_at, last_rotated_at, revoked) VALUES (1, source.fingerprint, source.created_at, source.expires_at, NULL, 0);`
	}
	_, err := tx.ExecContext(ctx, bindServerSQL(query, s.db.GetType()), info.Fingerprint, info.CreatedAt.UTC().Format(time.RFC3339Nano), info.ExpiresAt.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Server) handleAdminSecurityKeypair(w http.ResponseWriter, r *http.Request, account *UserContext) {
	w.Header().Set("Cache-Control", "no-store")
	if strings.HasSuffix(r.URL.Path, "/security/secrets/installation_secret/rotate") {
		s.handleAdminSecretRotation(w, r, account, "installation_secret")
		return
	}
	keypairAction := strings.Contains(strings.TrimPrefix(r.URL.Path, "/server/"+s.config.Server.AdminPath), "/security/keypair/")
	if (keypairAction && r.Method != http.MethodPost) || (!keypairAction && r.Method != http.MethodGet && r.Method != http.MethodHead) {
		if keypairAction {
			w.Header().Set("Allow", http.MethodPost)
		} else {
			w.Header().Set("Allow", "GET, HEAD")
		}
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if keypairAction {
		s.handleAdminSecurityKeypairAction(w, r, account)
		return
	}
	lang := requestPageLanguage(r)
	data := AdminSectionPageData{
		PageData:               PageData{Title: i18n.T(lang, "admin_security_section.keypair_title"), Active: "security-keypair", User: account, NoIndex: true},
		Description:            i18n.T(lang, "admin_security_section.keypair_description"),
		SecurityKeypairSection: true,
		SecurityKeypairSaved:   r.URL.Query().Get("saved") == "1",
		SecurityKeypairFailed:  r.URL.Query().Get("failed") == "1",
	}
	status := http.StatusOK
	if s.securityKeyManager == nil || s.db == nil {
		data.Error = i18n.T(lang, "admin_security_section.key_management_unavailable")
		if r.Method == http.MethodPost {
			status = http.StatusServiceUnavailable
		}
	} else if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
		if err := r.ParseForm(); err != nil || s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = i18n.T(lang, "admin_security_section.keypair_form_invalid")
			status = http.StatusBadRequest
		} else if err := s.generateSecurityKeypair(r.Context(), account); err != nil {
			data.Error = i18n.T(lang, "admin_security_section.keypair_generate_failed")
			status = http.StatusInternalServerError
			if errors.Is(err, errSecurityKeypairExists) {
				status = http.StatusConflict
			} else if errors.Is(err, errSecurityKeyIdentityUnavailable) {
				data.Error = i18n.T(lang, "admin_security_section.identity_required")
				status = http.StatusUnprocessableEntity
			}
		} else {
			http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/security/keypair?saved=1", http.StatusSeeOther)
			return
		}
	}
	if s.securityKeyManager != nil && s.db != nil {
		if err := s.populateSecurityKeypairData(r.Context(), &data); err != nil {
			data.Error = i18n.T(lang, "admin_security_section.metadata_inconsistent")
			data.SecurityKeypairPresent = false
			status = http.StatusServiceUnavailable
		}
	}
	if !data.SecurityKeypairPresent && (strings.TrimSpace(s.config.Server.ApplicationName) == "" || strings.TrimSpace(s.config.Server.Contact.Security.Email) == "") && data.Error == "" {
		data.Error = i18n.T(lang, "admin_security_section.identity_required")
	}
	if r.URL.Query().Get("saved") == "1" {
		data.Notice = i18n.T(lang, "admin_security_section.keypair_action_saved")
	}
	if r.URL.Query().Get("failed") == "1" {
		data.Error = i18n.T(lang, "admin_security_section.keypair_action_failed")
	}
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	s.populatePageData(&data.PageData, r)
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "The security keypair page could not be rendered.", err)
	}
}

func (s *Server) generateSecurityKeypair(ctx context.Context, account *UserContext) error {
	s.securityKeyMu.Lock()
	defer s.securityKeyMu.Unlock()
	if _, err := s.securityKeyManager.PublicKey(); err == nil {
		return errSecurityKeypairExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect existing public key: %w", err)
	}
	if _, err := s.securityKeyManager.DecryptPrivateKey(); err == nil {
		return errSecurityKeypairExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect existing private key: %w", err)
	}
	if metadata, err := s.loadSecurityKeyMetadata(ctx); err == nil {
		if !metadata.Revoked {
			return errSecurityKeypairExists
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("inspect security key metadata: %w", err)
	}
	name := strings.TrimSpace(s.config.Server.ApplicationName)
	email := strings.TrimSpace(s.config.Server.Contact.Security.Email)
	if name == "" || email == "" {
		return errSecurityKeyIdentityUnavailable
	}
	info, err := s.securityKeyManager.Generate(fmt.Sprintf("%s Security <%s>", name, email))
	if err != nil {
		return err
	}
	public, encryptedPrivate, _, err := s.securityKeyManager.ExportBackupKeyMaterial()
	if err != nil {
		_ = s.securityKeyManager.Delete()
		return fmt.Errorf("export generated keypair for synchronization: %w", err)
	}
	if err := s.db.WriteForTable(ctx, "security_pgp_key_metadata", func(tx *sql.Tx) error {
		if err := s.storeSecurityKeyMetadataTx(ctx, tx, info); err != nil {
			return err
		}
		if s.config.Cluster.Enabled && s.db.Dialect() != "sqlite" {
			return s.db.SetAppSecretValuesTx(ctx, tx, map[string]string{
				"pgp_priv_enc": base64.StdEncoding.EncodeToString(encryptedPrivate),
				"pgp_pub":      string(public),
			})
		}
		return nil
	}); err != nil {
		if cleanupErr := s.securityKeyManager.Delete(); cleanupErr != nil {
			return errors.Join(fmt.Errorf("persist key metadata: %w", err), fmt.Errorf("remove uncommitted key files: %w", cleanupErr))
		}
		return fmt.Errorf("persist key metadata: %w", err)
	}
	if s.auditService != nil {
		if err := s.auditService.LogAction(ctx, account.ID, account.Username, "security.keypair_generated", "security_pgp_key_metadata", 1, "project security keypair generated", true, nil); err != nil {
			deleteQuery := bindServerSQL(`DELETE FROM security_pgp_key_metadata WHERE id = 1 AND fingerprint = ?`, s.db.GetType())
			metadataErr := s.db.WriteForTable(ctx, "security_pgp_key_metadata", func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, deleteQuery, info.Fingerprint)
				return err
			})
			keyErr := s.securityKeyManager.Delete()
			return errors.Join(fmt.Errorf("audit keypair generation: %w", err), metadataErr, keyErr)
		}
	}
	return nil
}

func (s *Server) populateSecurityKeypairData(ctx context.Context, data *AdminSectionPageData) error {
	publicKey, err := s.securityKeyManager.PublicKey()
	if errors.Is(err, os.ErrNotExist) {
		if metadata, metadataErr := s.loadSecurityKeyMetadata(ctx); errors.Is(metadataErr, sql.ErrNoRows) || (metadataErr == nil && metadata.Revoked) {
			return nil
		} else if metadataErr != nil {
			return metadataErr
		}
		return errors.New("metadata exists without a public key")
	}
	if err != nil {
		return err
	}
	if len(publicKey) == 0 {
		return errors.New("public key is empty")
	}
	privateKey, err := s.securityKeyManager.DecryptPrivateKey()
	if err != nil {
		return err
	}
	if len(privateKey) == 0 {
		return errors.New("private key is empty")
	}
	fingerprint, err := s.securityKeyManager.Fingerprint()
	if err != nil {
		return err
	}
	metadata, err := s.loadSecurityKeyMetadata(ctx)
	if err != nil {
		return err
	}
	if !strings.EqualFold(metadata.Fingerprint, fingerprint) {
		return errors.New("key fingerprint does not match persisted metadata")
	}
	data.SecurityKeypairPresent = true
	data.SecurityKeyFingerprint = fingerprint
	data.SecurityKeyCreatedAt = metadata.CreatedAt
	data.SecurityKeyExpiresAt = metadata.ExpiresAt
	data.SecurityKeyExpired = !time.Now().UTC().Before(metadata.ExpiresAt)
	return nil
}

func (s *Server) handlePGPPublicKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if s.securityKeyManager == nil {
		http.NotFound(w, r)
		return
	}
	publicKey, err := s.securityKeyManager.PublicKey()
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.public_key_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("Content-Disposition", `attachment; filename="pgp-key.asc"`)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(publicKey)
	}
}
