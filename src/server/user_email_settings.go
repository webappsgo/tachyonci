package server

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

var errEmailChangeDelivery = errors.New("email verification delivery is unavailable")

type userEmailSettingsPageData struct {
	PageData
	AccountEmail         string
	AccountVerified      bool
	NotificationEmail    string
	NotificationVerified bool
	UseAccountEmail      bool
	PendingAccountEmail  string
	PendingNotifyEmail   string
	Error                string
	Notice               string
}

func (s *Server) handleUserEmailSettingsPage(w http.ResponseWriter, r *http.Request) {
	user, ok := regularUser(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	data, err := s.loadUserEmailSettings(r, user)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.settings_unavailable"), err)
		return
	}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "user_email_settings_page.title")
	data.NoIndex = true
	if r.URL.Query().Get("saved") == "1" {
		data.Notice = "user_email_settings_page.updated"
	}
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_email_settings.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "errors.settings_unavailable"), err)
	}
}

func (s *Server) loadUserEmailSettings(r *http.Request, user *users.User) (userEmailSettingsPageData, error) {
	insert := `INSERT INTO user_email_preferences (user_id) VALUES (?) ON CONFLICT(user_id) DO NOTHING`
	switch s.db.Dialect() {
	case "mysql", "mariadb":
		insert = `INSERT IGNORE INTO user_email_preferences (user_id) VALUES (?)`
	case "sqlite":
		insert = `INSERT OR IGNORE INTO user_email_preferences (user_id) VALUES (?)`
	}
	insert, err := resolveServerSQL(insert, s.db.GetType())
	if err != nil {
		return userEmailSettingsPageData{}, err
	}
	if err := s.db.WriteForTable(r.Context(), "user_email_preferences", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(r.Context(), insert, user.ID)
		return err
	}); err != nil {
		return userEmailSettingsPageData{}, err
	}
	var notification string
	var verified, useAccount int
	query, err := resolveServerSQL(`SELECT notification_email, notification_verified, use_account_email FROM user_email_preferences WHERE user_id = ?`, s.db.GetType())
	if err != nil {
		return userEmailSettingsPageData{}, err
	}
	if err := s.db.Read(r.Context(), func(read database.ReadQuerier) error {
		return read.QueryRow(query, user.ID).Scan(&notification, &verified, &useAccount)
	}); err != nil {
		return userEmailSettingsPageData{}, err
	}
	accountVerified, err := s.userEmailVerified(r, user)
	if err != nil {
		return userEmailSettingsPageData{}, err
	}
	data := userEmailSettingsPageData{
		PageData:     PageData{Active: "settings", User: &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}},
		AccountEmail: user.Email, AccountVerified: accountVerified, NotificationEmail: notification,
		NotificationVerified: verified != 0, UseAccountEmail: useAccount != 0,
	}
	pendingQuery, err := resolveServerSQL(`SELECT kind, email FROM user_email_change_tokens WHERE user_id = ? AND expires_at > ? AND used_at IS NULL ORDER BY created_at DESC`, s.db.GetType())
	if err != nil {
		return userEmailSettingsPageData{}, err
	}
	if err := s.db.Read(r.Context(), func(read database.ReadQuerier) error {
		rows, err := read.Query(pendingQuery, user.ID, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		defer func() {
			if err := rows.Close(); err != nil {
				log.Printf("close pending email-change rows: %v", err)
			}
		}()
		for rows.Next() {
			var kind, email string
			if err := rows.Scan(&kind, &email); err != nil {
				return err
			}
			switch kind {
			case "account":
				data.PendingAccountEmail = email
			case "notification":
				data.PendingNotifyEmail = email
			}
		}
		return rows.Err()
	}); err != nil {
		return userEmailSettingsPageData{}, err
	}
	return data, nil
}

func (s *Server) handleUserEmailSettingsAction(w http.ResponseWriter, r *http.Request) {
	user, ok := regularUser(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if r.ParseForm() != nil || !s.validatePrivacyFormCSRF(w, r) {
		return
	}
	if _, err := s.loadUserEmailSettings(r, user); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.settings_unavailable"), err)
		return
	}
	var err error
	switch strings.TrimSuffix(r.URL.Path, "/") {
	case "/users/settings/email/account":
		err = s.requestUserEmailChange(w, r, user, "account", r.FormValue("email"))
	case "/users/settings/email/notification":
		err = s.requestUserEmailChange(w, r, user, "notification", r.FormValue("email"))
	case "/users/settings/email/notification/remove":
		update, resolveErr := resolveServerSQL(`UPDATE user_email_preferences SET notification_email = '', notification_verified = 0, updated_at = ? WHERE user_id = ?`, s.db.GetType())
		if resolveErr != nil {
			err = resolveErr
			break
		}
		removeToken, resolveErr := resolveServerSQL(`DELETE FROM user_email_change_tokens WHERE user_id = ? AND kind = 'notification' AND used_at IS NULL`, s.db.GetType())
		if resolveErr != nil {
			err = resolveErr
			break
		}
		err = s.db.WriteForTable(r.Context(), "user_email_preferences", func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(r.Context(), update, time.Now().UTC().Unix(), user.ID); err != nil {
				return err
			}
			_, err := tx.ExecContext(r.Context(), removeToken, user.ID)
			return err
		})
	case "/users/settings/email/use-account":
		useAccount := r.FormValue("use_account_email") == "on"
		value := 0
		if useAccount {
			value = 1
		}
		update, resolveErr := resolveServerSQL(`UPDATE user_email_preferences SET use_account_email = ?, updated_at = ? WHERE user_id = ?`, s.db.GetType())
		if resolveErr != nil {
			err = resolveErr
			break
		}
		err = s.db.WriteForTable(r.Context(), "user_email_preferences", func(tx *sql.Tx) error {
			_, err := tx.ExecContext(r.Context(), update, value, time.Now().UTC().Unix(), user.ID)
			return err
		})
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		data, loadErr := s.loadUserEmailSettings(r, user)
		if loadErr != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.settings_unavailable"), loadErr)
			return
		}
		data.Error = "user_email_settings_page.error"
		s.populatePageData(&data.PageData, r)
		data.Title = i18n.T(data.Lang, "user_email_settings_page.title")
		data.NoIndex = true
		data.CSRFToken = s.GetCSRFToken(r)
		s.SetCSRFCookie(w, data.CSRFToken, r)
		status := http.StatusBadRequest
		if errors.Is(err, errEmailChangeDelivery) {
			status = http.StatusServiceUnavailable
		}
		w.WriteHeader(status)
		_ = s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_email_settings.tmpl", data)
		return
	}
	http.Redirect(w, r, "/users/settings/email?saved=1", http.StatusSeeOther)
}

func (s *Server) requestUserEmailChange(w http.ResponseWriter, r *http.Request, user *users.User, kind, rawEmail string) error {
	email := strings.TrimSpace(rawEmail)
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email || !strings.Contains(email, "@") {
		return fmt.Errorf("enter a valid email address")
	}
	switch kind {
	case "account":
		if _, err := s.userService.VerifyCurrentPassword(r.Context(), user.ID, r.FormValue("current_password")); err != nil {
			return fmt.Errorf("the current password is incorrect")
		}
		status, err := s.userTOTPService.GetSecurityStatus(r.Context(), user.ID)
		if err != nil {
			return fmt.Errorf("account security status is unavailable")
		}
		verified := !status.TOTPEnabled && len(status.Passkeys) == 0
		if status.TOTPEnabled {
			proof := r.FormValue("totp_code")
			verified = s.userTOTPService.VerifyTOTP(r.Context(), user.ID, proof) || s.userTOTPService.ConsumeRecoveryCode(r.Context(), user.ID, proof)
		} else if len(status.Passkeys) > 0 {
			verified = s.verifyUserReauthPasskey(r, user.ID, r.FormValue("passkey_challenge_id"), json.RawMessage(r.FormValue("passkey_proof")))
		}
		if !verified {
			return fmt.Errorf("a valid second factor is required")
		}
		if existing, lookupErr := s.userService.GetByEmail(r.Context(), email); lookupErr == nil && existing.ID != user.ID {
			return fmt.Errorf("that email address is already in use")
		} else if lookupErr != nil && !errors.Is(lookupErr, users.ErrUserNotFound) {
			return fmt.Errorf("email address availability could not be checked")
		}
	}
	if s.emailMailer == nil || !s.emailMailer.Configured() || s.authLifecycleBaseURL(r) == "" {
		return errEmailChangeDelivery
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return fmt.Errorf("could not create an email verification link")
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	digest := sha256.Sum256([]byte(token))
	now := time.Now().UTC().Unix()
	deleteQuery, err := resolveServerSQL(`DELETE FROM user_email_change_tokens WHERE user_id = ? AND kind = ? AND used_at IS NULL`, s.db.GetType())
	if err != nil {
		return fmt.Errorf("could not replace the pending email change")
	}
	insertQuery, err := resolveServerSQL(`INSERT INTO user_email_change_tokens (token_hash, user_id, kind, email, created_at, expires_at, used_at) VALUES (?, ?, ?, ?, ?, ?, NULL)`, s.db.GetType())
	if err != nil {
		return fmt.Errorf("could not save the pending email change")
	}
	err = s.db.WriteForTable(r.Context(), "user_email_change_tokens", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(r.Context(), deleteQuery, user.ID, kind); err != nil {
			return err
		}
		_, err := tx.ExecContext(r.Context(), insertQuery, hex.EncodeToString(digest[:]), user.ID, kind, email, now, now+int64((48*time.Hour).Seconds()))
		return err
	})
	if err != nil {
		return fmt.Errorf("could not save the pending email change")
	}
	link := s.authLifecycleBaseURL(r) + "/server/auth/verify/" + url.PathEscape(token)
	if err := s.sendAuthLifecycleTemplate(r.Context(), "email_verify", email, map[string]string{"recipient_username": user.Username, "verify_link": link, "expires": "48 hours"}, r); err != nil {
		deleteQuery, queryErr := resolveServerSQL(`DELETE FROM user_email_change_tokens WHERE token_hash = ?`, s.db.GetType())
		if queryErr == nil {
			if writeErr := s.db.WriteForTable(r.Context(), "user_email_change_tokens", func(tx *sql.Tx) error {
				_, err := tx.ExecContext(r.Context(), deleteQuery, hex.EncodeToString(digest[:]))
				return err
			}); writeErr != nil {
				log.Printf("remove undelivered email verification token: %v", writeErr)
			}
		}
		return errEmailChangeDelivery
	}
	return nil
}

func (s *Server) verifyPendingUserEmailChange(r *http.Request, token string) (bool, int, error) {
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	now := time.Now().UTC().Unix()
	var userID int
	var kind, email string
	lookupQuery, err := resolveServerSQL(`SELECT user_id, kind, email FROM user_email_change_tokens WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL`, s.db.GetType())
	if err != nil {
		return true, 0, err
	}
	err = s.db.Read(r.Context(), func(read database.ReadQuerier) error {
		return read.QueryRow(lookupQuery, hash, now).Scan(&userID, &kind, &email)
	})
	if err == sql.ErrNoRows {
		return false, 0, nil
	}
	if err != nil {
		return true, 0, err
	}
	err = s.db.WriteForTable(r.Context(), "user_email_change_tokens", func(tx *sql.Tx) error {
		switch kind {
		case "account":
			query, resolveErr := resolveServerSQL(`UPDATE users SET email = ? WHERE id = ?`, s.db.GetType())
			if resolveErr != nil {
				return resolveErr
			}
			if _, err := tx.ExecContext(r.Context(), query, email, userID); err != nil {
				return err
			}
			query, resolveErr = resolveServerSQL(`INSERT INTO email_verifications (token_hash, user_type, user_id, email, created_at, expires_at, verified_at) VALUES (?, 'user', ?, ?, ?, ?, ?)`, s.db.GetType())
			if resolveErr != nil {
				return resolveErr
			}
			_, err = tx.ExecContext(r.Context(), query, hash, userID, email, now, now+int64((365*24*time.Hour).Seconds()), now)
		case "notification":
			query, resolveErr := resolveServerSQL(`UPDATE user_email_preferences SET notification_email = ?, notification_verified = 1, updated_at = ? WHERE user_id = ?`, s.db.GetType())
			if resolveErr != nil {
				return resolveErr
			}
			_, err = tx.ExecContext(r.Context(), query, email, now, userID)
		default:
			return fmt.Errorf("invalid email change type")
		}
		if err != nil {
			return err
		}
		query, err := resolveServerSQL(`UPDATE user_email_change_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`, s.db.GetType())
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(r.Context(), query, now, hash, now)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return fmt.Errorf("email verification link was already used")
		}
		return nil
	})
	if err != nil {
		return true, userID, err
	}
	s.logAuthAudit(r, "user.email_changed", "user", "", "user", "kind="+kind, int64(userID), true)
	return true, userID, nil
}

func (s *Server) validatePendingUserEmailChange(r *http.Request, token string) (bool, error) {
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	var valid int
	query, err := resolveServerSQL(`SELECT COUNT(*) FROM user_email_change_tokens WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL`, s.db.GetType())
	if err != nil {
		return false, err
	}
	err = s.db.Read(r.Context(), func(read database.ReadQuerier) error {
		return read.QueryRow(query, hash, time.Now().UTC().Unix()).Scan(&valid)
	})
	return valid == 1, err
}
