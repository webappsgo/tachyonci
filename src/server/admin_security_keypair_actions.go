package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/securitykey"
)

func (s *Server) handleAdminSecurityKeypairAction(w http.ResponseWriter, r *http.Request, account *UserContext) {
	r = r.WithContext(context.WithValue(r.Context(), httpRequestContextKey{}, r))
	base := "/server/" + s.config.Server.AdminPath + "/security/keypair"
	action := strings.TrimPrefix(r.URL.Path, base+"/")
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if strings.HasSuffix(r.URL.Path, "/import") {
		if err := r.ParseMultipartForm(2 << 20); err != nil {
			if event := keypairSensitiveEvent(action); event != "" {
				_ = s.logKeypairAction(r.Context(), account, event, "", false)
			}
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		if r.MultipartForm != nil {
			defer func() {
				if err := r.MultipartForm.RemoveAll(); err != nil {
					log.Printf("WARN: keypair import multipart cleanup failed: %v", err)
				}
			}()
		}
	} else if err := r.ParseForm(); err != nil {
		if event := keypairSensitiveEvent(action); event != "" {
			_ = s.logKeypairAction(r.Context(), account, event, "", false)
		}
		s.redirectKeypairAction(w, r, base, false)
		return
	}
	if s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		if event := keypairSensitiveEvent(action); event != "" {
			_ = s.logKeypairAction(r.Context(), account, event, strings.TrimSpace(r.FormValue("reason")), false)
		}
		s.redirectKeypairAction(w, r, base, false)
		return
	}
	if action == "generate" {
		if err := s.generateSecurityKeypair(r.Context(), account); err != nil {
			_ = s.logKeypairAction(r.Context(), account, "security.keypair_generated", "", false)
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		_ = s.securityKeyManager.PublishConfigured(r.Context(), s.config.Server.Security.Keyservers)
		s.redirectKeypairAction(w, r, base, true)
		return
	}
	if action == "publish" {
		err := s.securityKeyManager.PublishConfigured(r.Context(), s.config.Server.Security.Keyservers)
		if logErr := s.logKeypairAction(r.Context(), account, "security.keypair_published", "", err == nil); err == nil {
			err = logErr
		}
		s.redirectKeypairAction(w, r, base, err == nil)
		return
	}
	confirmations := map[string]string{"rotate": "ROTATE PGP KEY", "export": "EXPORT PGP KEY", "import": "IMPORT PGP KEY", "delete": "DELETE PGP KEY"}
	confirmation, sensitive := confirmations[action]
	if !sensitive {
		s.redirectKeypairAction(w, r, base, false)
		return
	}
	eventName := map[string]string{
		"rotate": "security.keypair_rotated", "export": "security.private_key_exported",
		"import": "security.keypair_imported", "delete": "security.keypair_deleted",
	}[action]
	reason := strings.TrimSpace(r.FormValue("reason"))
	if len([]rune(reason)) < 10 || len([]rune(reason)) > 500 || r.FormValue("confirm") != confirmation || s.adminService == nil || account == nil || account.ID < 1 {
		_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
		s.redirectKeypairAction(w, r, base, false)
		return
	}
	allowed, err := s.consumeKeypairActionLimit(r.Context(), account.ID, eventName, time.Now().UTC())
	if err != nil || !allowed {
		_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
		s.redirectKeypairAction(w, r, base, false)
		return
	}
	if _, err := s.adminService.VerifyCurrentPassword(r.Context(), int(account.ID), r.FormValue("password")); err != nil {
		_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
		s.redirectKeypairAction(w, r, r.URL.Path, false)
		return
	}
	s.securityKeyMu.Lock()
	defer s.securityKeyMu.Unlock()
	switch action {
	case "export":
		privateKey, exportErr := s.securityKeyManager.DecryptPrivateKey()
		if exportErr != nil {
			_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		if err := s.logKeypairAction(r.Context(), account, eventName, reason, true); err != nil {
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		w.Header().Set("Content-Type", "application/pgp-keys")
		w.Header().Set("Content-Disposition", `attachment; filename="pgp.priv.asc"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(privateKey)
	case "delete":
		err := s.db.Write(r.Context(), func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(r.Context(), bindServerSQL(`UPDATE security_pgp_key_metadata SET revoked = TRUE WHERE id = 1`, s.db.GetType())); err != nil {
				return err
			}
			if s.config.Cluster.Enabled && s.db.Dialect() != "sqlite" {
				return s.db.SetAppSecretValuesTx(r.Context(), tx, map[string]string{"pgp_priv_enc": "", "pgp_pub": ""})
			}
			return nil
		})
		if err == nil {
			err = s.securityKeyManager.Delete()
		}
		if err != nil {
			_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		if err := s.logKeypairAction(r.Context(), account, eventName, reason, true); err != nil {
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		s.redirectKeypairAction(w, r, base, true)
	case "rotate":
		if err := s.rotateSecurityKeypair(r.Context(), account, reason); err != nil {
			_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		if err := s.logKeypairAction(r.Context(), account, eventName, reason, true); err != nil {
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		s.redirectKeypairAction(w, r, base, true)
	case "import":
		file, _, fileErr := r.FormFile("private_key")
		if fileErr != nil {
			_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		privateKey, readErr := io.ReadAll(io.LimitReader(file, 1<<20+1))
		if closeErr := file.Close(); readErr == nil && closeErr != nil {
			readErr = closeErr
		}
		if readErr != nil || len(privateKey) > 1<<20 {
			_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		expectedIdentity := fmt.Sprintf("%s Security <%s>", strings.TrimSpace(s.config.Server.ApplicationName), strings.TrimSpace(s.config.Server.Contact.Security.Email))
		overrideIdentity := r.FormValue("override_identity") == "1"
		info, importErr := s.securityKeyManager.StageImportPrivateKey(privateKey, expectedIdentity, overrideIdentity)
		var mismatch *securitykey.IdentityMismatchError
		if errors.As(importErr, &mismatch) {
			_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
			if renderErr := s.renderKeypairIdentityReview(w, r, account, mismatch.Expected, mismatch.Found); renderErr != nil {
				s.handleError(w, r, http.StatusInternalServerError, "The key identity review page could not be rendered.", renderErr)
			}
			return
		}
		if importErr != nil {
			_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		oldPrivate, oldErr := s.securityKeyManager.DecryptPrivateKey()
		if errors.Is(oldErr, os.ErrNotExist) {
			oldPrivate = nil
		} else if oldErr != nil {
			_, _ = s.securityKeyManager.RecoverStaged("")
			_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		newPrivate, stagedErr := s.securityKeyManager.StagedPrivateKey()
		if stagedErr != nil {
			_, _ = s.securityKeyManager.RecoverStaged("")
			_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		encryptedPrivate, stagedErr := s.securityKeyManager.StagedEncryptedPrivateKey()
		if stagedErr != nil {
			_, _ = s.securityKeyManager.RecoverStaged("")
			_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		if s.securityReportService == nil {
			_, _ = s.securityKeyManager.RecoverStaged("")
			_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		if err := s.securityReportService.RotateProjectPGPKey(r.Context(), s.db, oldPrivate, newPrivate, encryptedPrivate, info.PublicKey, info.Fingerprint, info.CreatedAt, info.ExpiresAt, time.Now().UTC()); err != nil {
			_, _ = s.securityKeyManager.RecoverStaged("")
			_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		if err := s.securityKeyManager.PromoteStaged(); err != nil {
			_ = s.logKeypairAction(r.Context(), account, eventName, reason, false)
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		if overrideIdentity {
			_ = s.logKeypairAction(r.Context(), account, "security.keypair_identity_override", reason+" expected="+expectedIdentity+" found="+info.Identity, true)
		}
		if err := s.logKeypairAction(r.Context(), account, eventName, reason, true); err != nil {
			s.redirectKeypairAction(w, r, base, false)
			return
		}
		_ = s.securityKeyManager.PublishConfigured(r.Context(), s.config.Server.Security.Keyservers)
		s.redirectKeypairAction(w, r, base, true)
	}
}

func keypairSensitiveEvent(action string) string {
	return map[string]string{
		"rotate": "security.keypair_rotated", "export": "security.private_key_exported",
		"import": "security.keypair_imported", "delete": "security.keypair_deleted",
	}[action]
}

func (s *Server) renderKeypairIdentityReview(w http.ResponseWriter, r *http.Request, account *UserContext, expected, found string) error {
	lang := requestPageLanguage(r)
	data := AdminSectionPageData{
		PageData:    PageData{Title: i18n.T(lang, "admin_security_section.keypair_title"), Active: "security-keypair", User: account, NoIndex: true},
		Description: i18n.T(lang, "admin_security_section.keypair_description"), SecurityKeypairSection: true,
		SecurityKeypairFailed:     r.URL.Query().Get("failed") == "1",
		SecurityKeypairSaved:      r.URL.Query().Get("saved") == "1",
		SecurityKeyIdentityReview: true, SecurityKeyIdentityExpected: expected, SecurityKeyIdentityFound: found,
	}
	if err := s.populateSecurityKeypairData(r.Context(), &data); err != nil {
		return err
	}
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	s.populatePageData(&data.PageData, r)
	w.WriteHeader(http.StatusOK)
	return s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data)
}

func (s *Server) rotateSecurityKeypair(ctx context.Context, account *UserContext, reason string) error {
	if s.securityKeyManager == nil || s.db == nil || s.securityReportService == nil {
		return errors.New("security key rotation dependencies are unavailable")
	}
	oldPrivate, err := s.securityKeyManager.DecryptPrivateKey()
	if err != nil {
		return err
	}
	staged, err := s.securityKeyManager.StageRotation(fmt.Sprintf("%s Security <%s>", strings.TrimSpace(s.config.Server.ApplicationName), strings.TrimSpace(s.config.Server.Contact.Security.Email)))
	if err != nil {
		return err
	}
	newPrivate, err := s.securityKeyManager.StagedPrivateKey()
	if err != nil {
		_, _ = s.securityKeyManager.RecoverStaged(staged.Fingerprint)
		return err
	}
	encryptedPrivate, err := s.securityKeyManager.StagedEncryptedPrivateKey()
	if err != nil {
		_, _ = s.securityKeyManager.RecoverStaged(staged.Fingerprint)
		return err
	}
	now := time.Now().UTC()
	if err := s.securityReportService.RotateProjectPGPKey(ctx, s.db, oldPrivate, newPrivate, encryptedPrivate, staged.PublicKey, staged.Fingerprint, staged.CreatedAt, staged.ExpiresAt, now); err != nil {
		_, _ = s.securityKeyManager.RecoverStaged("")
		return err
	}
	if err := s.securityKeyManager.PromoteStaged(); err != nil {
		return err
	}
	if err := s.securityKeyManager.PublishConfigured(ctx, s.config.Server.Security.Keyservers); err != nil {
		_ = s.logKeypairAction(ctx, account, "security.keyserver_publish_failed", reason, false)
	}
	return nil
}

func (s *Server) ScheduledKeyserverRetry(ctx context.Context) error {
	if s == nil || s.securityKeyManager == nil {
		return nil
	}
	return s.securityKeyManager.RetryKeyservers(ctx, s.config.Server.Security.Keyservers, time.Now().UTC())
}

func (s *Server) consumeKeypairActionLimit(ctx context.Context, actorID int64, action string, now time.Time) (bool, error) {
	if actorID < 1 || s.db == nil {
		return false, errors.New("keypair action rate limit is unavailable")
	}
	allowed, err := s.db.ConsumeActorRateLimit(ctx, fmt.Sprintf("admin:%d", actorID), "pgp_sensitive", 5, now)
	if err != nil || !allowed {
		return allowed, err
	}
	if action == "security.private_key_exported" {
		return s.db.ConsumeActorRateLimit(ctx, fmt.Sprintf("admin:%d", actorID), "pgp_private_export", 1, now)
	}
	return true, nil
}

func (s *Server) logKeypairAction(ctx context.Context, account *UserContext, action, reason string, success bool) error {
	if s.auditService == nil {
		return errors.New("security audit service is unavailable")
	}
	actor, actorID := "unknown", int64(0)
	if account != nil {
		actor, actorID = account.Username, account.ID
	}
	request, _ := ctx.Value(httpRequestContextKey{}).(*http.Request)
	ip := "local"
	if request != nil {
		ip = loginClientAddress(request)
	}
	details := fmt.Sprintf("actor_id=%d ip=%s reason=%s", actorID, ip, strings.ReplaceAll(strings.ReplaceAll(reason, "\n", " "), "\r", " "))
	return s.auditService.LogAction(ctx, actorID, actor, action, "security_pgp_key_metadata", 1, details, success, nil)
}

type httpRequestContextKey struct{}

func (s *Server) redirectKeypairAction(w http.ResponseWriter, r *http.Request, base string, succeeded bool) {
	query := "?failed=1"
	if succeeded {
		query = "?saved=1"
	}
	http.Redirect(w, r, base+query, http.StatusSeeOther)
}
