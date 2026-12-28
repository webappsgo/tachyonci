package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	credentials "github.com/webappsgo/tachyonci/src/credential"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

var (
	ErrInvalidCredentials = errors.New("invalid administrator credentials")
	ErrLoginLocked        = errors.New("administrator login temporarily locked")
	ErrSetupUnavailable   = errors.New("administrator setup is unavailable")
	ErrAdminNotFound      = errors.New("administrator not found")
	ErrAdminSelfManage    = errors.New("an administrator cannot disable or delete their own account")
	ErrPrimaryAdmin       = errors.New("the primary administrator cannot be deleted")
	ErrFinalActiveAdmin   = errors.New("the final active administrator cannot be disabled or deleted")
	ErrAdminStateConflict = errors.New("administrator state transition is not allowed")
	ErrAdminActorInactive = errors.New("an inactive administrator cannot manage accounts")
)

var adminSectionNames = map[string]struct{}{
	"admins": {}, "agents": {}, "announcements": {}, "backup": {}, "branding": {},
	"administrator": {}, "breaches": {}, "cluster": {}, "compliance": {}, "database": {}, "domains": {},
	"email": {}, "footer": {}, "info": {}, "logs": {}, "maintenance": {}, "metrics": {},
	"moderation": {}, "network": {}, "nodes": {}, "notifications": {}, "notify": {},
	"orgs": {}, "pages": {}, "privacy": {}, "reports": {}, "restart": {}, "roles": {},
	"scheduler": {}, "security": {}, "seo": {}, "settings": {}, "setup": {}, "ssl": {},
	"stats": {}, "status": {}, "tracking": {}, "update": {}, "updates": {}, "url": {},
	"users": {}, "web": {},
}

type Service struct {
	repo                *Repository
	password            *users.Service
	token               *SetupTokenStore
	credentialEncryptor *credentials.Encryptor
	setupMu             sync.Mutex
	setupAPITokenMu     sync.Mutex
	loginTokenMu        sync.Mutex
	tokenDeliveryMu     sync.Mutex
	tokenDeliveries     map[string]tokenDelivery
	tokenUseMu          sync.Mutex
	tokenUsePending     map[string]int64
}

func NewService(db *database.Database, passwordService *users.Service, tokenStore *SetupTokenStore) *Service {
	return &Service{repo: NewRepository(db), password: passwordService, token: tokenStore, tokenDeliveries: make(map[string]tokenDelivery)}
}

func (s *Service) Count(ctx context.Context) (int, error) { return s.repo.Count(ctx) }

type AdminLifecycleResult struct {
	Username              string
	Status                string
	Changed               bool
	ActiveSessionsRevoked int64
}

func (s *Service) ChangeAccountStatus(ctx context.Context, actorID int, username, status string) (AdminLifecycleResult, error) {
	username = strings.TrimSpace(username)
	if username == "" || (status != "active" && status != "disabled") {
		return AdminLifecycleResult{}, ErrAdminStateConflict
	}
	target, err := s.repo.GetByUsername(ctx, username)
	if errors.Is(err, sql.ErrNoRows) {
		return AdminLifecycleResult{}, ErrAdminNotFound
	}
	if err != nil {
		return AdminLifecycleResult{}, fmt.Errorf("load administrator lifecycle target: %w", err)
	}
	if target.ID == actorID {
		return AdminLifecycleResult{}, ErrAdminSelfManage
	}
	if status == "active" && !target.Enabled {
		if _, err := s.repo.RevokeSessions(ctx, target.ID); err != nil {
			return AdminLifecycleResult{}, fmt.Errorf("clear administrator sessions before enabling: %w", err)
		}
		if err := s.repo.RevokeTokens(ctx, target.ID); err != nil {
			return AdminLifecycleResult{}, fmt.Errorf("clear administrator tokens before enabling: %w", err)
		}
	}
	targetID, targetName, changed, err := s.repo.ChangeAccountStatus(ctx, actorID, username, status)
	if err != nil {
		return AdminLifecycleResult{}, err
	}
	if status == "disabled" {
		revoked, err := s.repo.RevokeSessions(ctx, targetID)
		if err != nil {
			return AdminLifecycleResult{}, fmt.Errorf("revoke disabled administrator sessions: %w", err)
		}
		if err := s.repo.RevokeTokens(ctx, targetID); err != nil {
			return AdminLifecycleResult{}, fmt.Errorf("revoke disabled administrator tokens: %w", err)
		}
		return AdminLifecycleResult{Username: targetName, Status: status, Changed: changed, ActiveSessionsRevoked: revoked}, nil
	}
	return AdminLifecycleResult{Username: targetName, Status: status, Changed: changed}, nil
}

func (s *Service) DeleteAccount(ctx context.Context, actorID int, username string) (string, bool, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return "", false, ErrAdminNotFound
	}
	name, id, changed, err := s.repo.DeleteAccount(ctx, actorID, username)
	if err != nil || !changed {
		return name, changed, err
	}
	if _, err := s.repo.RevokeSessions(ctx, id); err != nil {
		return name, true, fmt.Errorf("revoke deleted administrator sessions: %w", err)
	}
	if err := s.repo.RevokeTokens(ctx, id); err != nil {
		return name, true, fmt.Errorf("revoke deleted administrator tokens: %w", err)
	}
	return name, true, nil
}

func (s *Service) SetupRequired(ctx context.Context) (bool, error) {
	count, err := s.Count(ctx)
	return count == 0 || s.token.Present(), err
}

func (s *Service) Login(ctx context.Context, username, password string) (*Account, error) {
	return s.LoginFromAllowlistedIP(ctx, username, password, false)
}

func (s *Service) LoginFromAllowlistedIP(ctx context.Context, username, password string, allowlisted bool) (*Account, error) {
	identifier := strings.TrimSpace(username)
	var account *Account
	var err error
	if id, parseErr := strconv.Atoi(identifier); parseErr == nil {
		account, err = s.repo.GetByID(ctx, id)
	} else if strings.Contains(identifier, "@") {
		account, err = s.repo.GetByEmail(ctx, identifier)
	} else {
		account, err = s.repo.GetByUsername(ctx, identifier)
	}
	if err != nil {
		_ = s.password.VerifyUnknownPassword(password)
		return nil, ErrInvalidCredentials
	}
	if s.PrimaryRecoveryPending() {
		primary, primaryErr := s.repo.GetPrimary(ctx)
		if primaryErr == nil && account.ID == primary.ID {
			_ = s.password.VerifyPassword(account.PasswordHash, password)
			return nil, ErrInvalidCredentials
		}
	}
	if !allowlisted {
		lockedUntil, lockErr := s.repo.LoginLockedUntil(ctx, account.ID, time.Now().UTC())
		if lockErr != nil {
			return nil, fmt.Errorf("check administrator account lock: %w", lockErr)
		}
		if !lockedUntil.IsZero() {
			return nil, ErrLoginLocked
		}
	}
	if !account.Enabled || s.password.VerifyPassword(account.PasswordHash, password) != nil {
		if allowlisted {
			return nil, ErrInvalidCredentials
		}
		lockedUntil, updateErr := s.repo.RecordLoginFailureWithConfig(ctx, account.ID, time.Now().UTC(), s.password.AccountLockoutConfig())
		if updateErr != nil {
			return nil, fmt.Errorf("record failed administrator login: %w", updateErr)
		}
		if !lockedUntil.IsZero() {
			return nil, ErrLoginLocked
		}
		return nil, ErrInvalidCredentials
	}
	if err := s.repo.RecordLoginSuccess(ctx, account.ID); err != nil {
		return nil, fmt.Errorf("record administrator login: %w", err)
	}
	account.FailedAttempts = 0
	account.LockedUntil = time.Time{}
	if s.password.PasswordExpired(account.PasswordChangedAt) {
		account.MustChangePassword = true
	}
	return account, nil
}

func (s *Service) GetByID(ctx context.Context, id int) (*Account, error) {
	return s.repo.GetByID(ctx, id)
}

func (s *Service) GetPrimary(ctx context.Context) (*Account, error) {
	return s.repo.GetPrimary(ctx)
}

// ResetPrimaryMFA clears only the primary administrator's MFA enrollment state.
func (s *Service) ResetPrimaryMFA(ctx context.Context) error {
	primary, err := s.repo.GetPrimary(ctx)
	if err != nil {
		return fmt.Errorf("identify primary administrator for MFA reset: %w", err)
	}
	return s.repo.resetMFA(ctx, primary.ID)
}

func (s *Service) GetByUsername(ctx context.Context, username string) (*Account, error) {
	return s.repo.GetByUsername(ctx, username)
}

func (s *Service) GetByEmail(ctx context.Context, email string) (*Account, error) {
	return s.repo.GetByEmail(ctx, strings.TrimSpace(email))
}

func (s *Service) ListLockedAccounts(ctx context.Context) ([]Account, error) {
	return s.repo.ListLocked(ctx, time.Now().UTC())
}

func (s *Service) UnlockAccount(ctx context.Context, id int) error { return s.repo.Unlock(ctx, id) }

// ResetPassword changes an administrator password after the caller validates
// a one-time recovery token.
func (s *Service) ResetPassword(ctx context.Context, id int, newPassword string) error {
	if strings.TrimSpace(newPassword) != newPassword || len(newPassword) < 8 {
		return fmt.Errorf("administrator password must contain at least 8 characters and no surrounding whitespace")
	}
	hash, err := s.password.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("hash administrator password: %w", err)
	}
	return s.password.SetAccountPassword(ctx, "admin", id, newPassword, hash, true)
}

func (s *Service) CreatePasswordResetToken(ctx context.Context, email string, ttl time.Duration) (string, error) {
	account, err := s.repo.GetByEmail(ctx, strings.TrimSpace(email))
	if err != nil || !account.Enabled || account.Email == "" {
		return "", ErrInvalidRecoveryToken
	}
	if ttl <= 0 || ttl > 24*time.Hour {
		ttl = 30 * time.Minute
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(token))
	query := `INSERT INTO password_resets (token_hash, user_type, user_id, created_at, expires_at) VALUES (?, 'admin', ?, ?, ?)`
	if s.repo.db.GetType() == "postgres" || s.repo.db.GetType() == "postgresql" {
		query = `INSERT INTO password_resets (token_hash, user_type, user_id, created_at, expires_at) VALUES ($1, 'admin', $2, $3, $4)`
	}
	now := time.Now().Unix()
	err = s.repo.db.WriteForTable(ctx, "password_resets", func(tx *sql.Tx) error {
		_, err := adminTxExec(ctx, tx, s.repo.db.GetType(), query, hex.EncodeToString(digest[:]), account.ID, now, time.Now().Add(ttl).Unix())
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (s *Service) ResetPasswordWithToken(ctx context.Context, token, newPassword string) error {
	if strings.TrimSpace(newPassword) != newPassword || len(newPassword) < 8 {
		return users.ErrPasswordTooShort
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 {
		return ErrInvalidRecoveryToken
	}
	digest := sha256.Sum256([]byte(token))
	query := `SELECT id, user_id, token_hash FROM password_resets WHERE user_type='admin' AND used_at IS NULL AND expires_at > ?`
	if s.repo.db.GetType() == "postgres" || s.repo.db.GetType() == "postgresql" {
		query = `SELECT id, user_id, token_hash FROM password_resets WHERE user_type='admin' AND used_at IS NULL AND expires_at > $1`
	}
	var tokenID int64
	var adminID int
	err = s.repo.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, time.Now().Unix())
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id int64
			var owner int
			var candidate string
			if err := rows.Scan(&id, &owner, &candidate); err != nil {
				return err
			}
			if subtle.ConstantTimeCompare([]byte(candidate), []byte(hex.EncodeToString(digest[:]))) == 1 {
				tokenID, adminID = id, owner
			}
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	if tokenID == 0 {
		return ErrInvalidRecoveryToken
	}
	hash, err := s.password.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("hash administrator reset password: %w", err)
	}
	now := time.Now().Unix()
	return s.repo.db.WriteForTable(ctx, "password_resets", func(tx *sql.Tx) error {
		consume := `UPDATE password_resets SET used_at=? WHERE id=? AND user_type='admin' AND used_at IS NULL AND expires_at>?`
		if s.repo.db.GetType() == "postgres" || s.repo.db.GetType() == "postgresql" {
			consume = `UPDATE password_resets SET used_at=$1 WHERE id=$2 AND user_type='admin' AND used_at IS NULL AND expires_at>$3`
		}
		result, err := adminTxExec(ctx, tx, s.repo.db.GetType(), consume, now, tokenID, now)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrInvalidRecoveryToken
		}
		var enabled bool
		enabledQuery := `SELECT enabled FROM admins WHERE id = ?`
		if s.repo.db.GetType() == "postgres" || s.repo.db.GetType() == "postgresql" {
			enabledQuery = `SELECT enabled FROM admins WHERE id = $1`
		}
		if err := adminTxQueryRow(ctx, tx, s.repo.db.GetType(), enabledQuery, adminID).Scan(&enabled); err != nil || !enabled {
			return ErrInvalidRecoveryToken
		}
		if err := s.password.SetAccountPasswordTx(ctx, tx, "admin", adminID, newPassword, hash, false); err != nil {
			if strings.Contains(err.Error(), "does not exist") {
				return ErrInvalidRecoveryToken
			}
			return err
		}
		return nil
	})
}

// ValidatePasswordResetToken verifies an administrator reset token without
// consuming it.
func (s *Service) ValidatePasswordResetToken(ctx context.Context, token string) error {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 {
		return ErrInvalidRecoveryToken
	}
	digest := sha256.Sum256([]byte(token))
	query := `SELECT token_hash FROM password_resets WHERE user_type='admin' AND used_at IS NULL AND expires_at > ?`
	if s.repo.db.GetType() == "postgres" || s.repo.db.GetType() == "postgresql" {
		query = `SELECT token_hash FROM password_resets WHERE user_type='admin' AND used_at IS NULL AND expires_at > $1`
	}
	want := []byte(hex.EncodeToString(digest[:]))
	valid := false
	err = s.repo.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, time.Now().Unix())
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var candidate string
			if err := rows.Scan(&candidate); err != nil {
				return err
			}
			if subtle.ConstantTimeCompare([]byte(candidate), want) == 1 {
				valid = true
			}
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	if !valid {
		return ErrInvalidRecoveryToken
	}
	return nil
}

func (s *Service) CreateInvitedAccount(ctx context.Context, username, email, password, role string) (*Account, error) {
	username = strings.TrimSpace(username)
	if username != strings.TrimSpace(username) || len(username) < 3 || strings.ContainsAny(username, "/\\?#%") {
		return nil, fmt.Errorf("administrator username is invalid")
	}
	if _, reserved := adminSectionNames[strings.ToLower(username)]; reserved {
		return nil, fmt.Errorf("administrator username is reserved")
	}
	if strings.TrimSpace(password) != password || len(password) < 8 {
		return nil, users.ErrPasswordTooShort
	}
	if role == "" {
		role = "admin"
	}
	hash, err := s.password.HashPassword(password)
	if err != nil {
		return nil, fmt.Errorf("hash administrator password: %w", err)
	}
	account := &Account{Username: username, Email: email, PasswordHash: hash, Role: role, Enabled: true, PasswordChangedAt: time.Now().UTC().Unix(), MustChangePassword: true}
	if err := s.repo.Create(ctx, account); err != nil {
		return nil, err
	}
	return account, nil
}

func (s *Service) CreateExternalIdentityAccount(ctx context.Context, username, email, password, role string) (*Account, error) {
	username = strings.TrimSpace(username)
	if len(username) < 3 || strings.ContainsAny(username, "/\\?#%") {
		return nil, fmt.Errorf("administrator username is invalid")
	}
	if _, reserved := adminSectionNames[strings.ToLower(username)]; reserved {
		return nil, fmt.Errorf("administrator username is reserved")
	}
	if strings.TrimSpace(password) != password {
		return nil, users.ErrPasswordTooShort
	}
	if role == "" {
		role = "admin"
	}
	hash, err := s.password.HashPassword(password)
	if err != nil {
		return nil, fmt.Errorf("hash administrator password: %w", err)
	}
	account := &Account{Username: username, Email: email, PasswordHash: hash, Role: role, Enabled: true}
	if err := s.repo.Create(ctx, account); err != nil {
		return nil, err
	}
	return account, nil
}

func (s *Service) CreateInvitedAccountTx(ctx context.Context, tx *sql.Tx, username, email, password, role string) (*Account, error) {
	if tx == nil {
		return nil, fmt.Errorf("administrator invitation transaction is required")
	}
	username = strings.TrimSpace(username)
	if len(username) < 3 || strings.ContainsAny(username, "/\\?#%") {
		return nil, fmt.Errorf("administrator username is invalid")
	}
	if _, reserved := adminSectionNames[strings.ToLower(username)]; reserved {
		return nil, fmt.Errorf("administrator username is reserved")
	}
	if strings.TrimSpace(password) != password || len(password) < 8 {
		return nil, users.ErrPasswordTooShort
	}
	if role == "" {
		role = "admin"
	}
	hash, err := s.password.HashPassword(password)
	if err != nil {
		return nil, fmt.Errorf("hash administrator password: %w", err)
	}
	account := &Account{Username: username, Email: email, PasswordHash: hash, Role: role, Enabled: true, PasswordChangedAt: time.Now().UTC().Unix(), MustChangePassword: true}
	if err := s.repo.CreateTx(ctx, tx, account); err != nil {
		return nil, err
	}
	return account, nil
}

var ErrInvalidRecoveryToken = errors.New("invalid or expired administrator recovery token")

func (s *Service) UpdateEmail(ctx context.Context, id int, currentPassword, email string) error {
	account, err := s.repo.GetByID(ctx, id)
	if err != nil || s.password.VerifyPassword(account.PasswordHash, currentPassword) != nil {
		return ErrInvalidCredentials
	}
	if strings.TrimSpace(email) != email || len(email) > 254 || (email != "" && !strings.Contains(email, "@")) {
		return fmt.Errorf("invalid administrator email")
	}
	return s.repo.UpdateEmail(ctx, id, email)
}

func (s *Service) ChangePassword(ctx context.Context, id int, currentPassword, newPassword string) error {
	return s.repo.db.WriteForTable(ctx, "admins", func(tx *sql.Tx) error {
		return s.ChangePasswordTx(ctx, tx, id, currentPassword, newPassword)
	})
}

func (s *Service) ChangePasswordTx(ctx context.Context, tx *sql.Tx, id int, currentPassword, newPassword string) error {
	var currentHash string
	if err := adminTxQueryRow(ctx, tx, s.repo.db.GetType(), `SELECT password FROM admins WHERE id = ?`, id).Scan(&currentHash); err != nil || s.password.VerifyPassword(currentHash, currentPassword) != nil {
		return ErrInvalidCredentials
	}
	if strings.TrimSpace(newPassword) != newPassword || len(newPassword) < 8 {
		return fmt.Errorf("administrator password must contain at least 8 characters and no surrounding whitespace")
	}
	hash, err := s.password.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("hash administrator password: %w", err)
	}
	return s.password.SetAccountPasswordTx(ctx, tx, "admin", id, newPassword, hash, false)
}

func (s *Service) SetPasswordForRestrictedSession(ctx context.Context, id int, newPassword string) error {
	if strings.TrimSpace(newPassword) != newPassword || len(newPassword) < 8 {
		return fmt.Errorf("administrator password must contain at least 8 characters and no surrounding whitespace")
	}
	hash, err := s.password.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("hash administrator password: %w", err)
	}
	return s.password.SetAccountPassword(ctx, "admin", id, newPassword, hash, false)
}

func (s *Service) VerifySetupToken(token string) bool { return s.token.Verify(token) }

func (s *Service) CreatePrimary(ctx context.Context, token string, request CreateRequest) (*Account, error) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if !s.token.Verify(token) {
		return nil, ErrSetupUnavailable
	}
	if request.Username != strings.TrimSpace(request.Username) || len(request.Username) < 3 || request.Username == "" {
		return nil, fmt.Errorf("administrator username must contain at least 3 characters and no surrounding whitespace")
	}
	if strings.ContainsAny(request.Username, "/\\?#%") {
		return nil, fmt.Errorf("administrator username contains a character that cannot be used in an account route")
	}
	if _, reserved := adminSectionNames[strings.ToLower(request.Username)]; reserved {
		return nil, fmt.Errorf("administrator username is reserved")
	}
	if strings.TrimSpace(request.Password) != request.Password || len(request.Password) < 8 {
		return nil, fmt.Errorf("administrator password must contain at least 8 characters and no surrounding whitespace")
	}
	count, err := s.repo.Count(ctx)
	if err != nil {
		return nil, err
	}
	if count != 0 {
		return nil, ErrSetupUnavailable
	}
	passwordHash, err := s.password.HashPassword(request.Password)
	if err != nil {
		return nil, fmt.Errorf("hash administrator password: %w", err)
	}
	account := &Account{Username: request.Username, Email: request.Email, PasswordHash: passwordHash, Role: "superadmin"}
	if err := s.repo.Create(ctx, account); err != nil {
		return nil, err
	}
	apiToken, err := generateAdminAPIToken()
	if err != nil {
		_ = s.repo.DeleteUnconfiguredPrimary(ctx, account.ID)
		return nil, fmt.Errorf("generate initial administrator API token: %w", err)
	}
	tokenHash := sha256.Sum256([]byte(apiToken))
	if err := s.repo.CreateAPIToken(ctx, account.ID, "default", hex.EncodeToString(tokenHash[:]), apiToken[:8], "global"); err != nil {
		if cleanupErr := s.repo.DeleteUnconfiguredPrimary(ctx, account.ID); cleanupErr != nil {
			return nil, fmt.Errorf("store initial administrator API token: %w (remove incomplete account: %v)", err, cleanupErr)
		}
		return nil, fmt.Errorf("store initial administrator API token: %w", err)
	}
	account.SetupAPIToken = apiToken
	return account, nil
}

// SetEncryptionKey configures encryption for administrator MFA secrets.
func (s *Service) SetEncryptionKey(key string) {
	if key != "" {
		s.credentialEncryptor = credentials.NewEncryptor(key)
	}
}

// SetEncryptionKeys activates the new key and retains the previous key for grace reads.
func (s *Service) SetEncryptionKeys(current, previous string) error {
	encryptor := credentials.NewEncryptor(current)
	if err := encryptor.SetPreviousKey(previous); err != nil {
		return err
	}
	s.credentialEncryptor = encryptor
	return nil
}

// ReencryptTOTPAtRest migrates administrator MFA ciphertext in idempotent batches.
func (s *Service) ReencryptTOTPAtRest(ctx context.Context, oldKey, newKey string) error {
	oldEncryptor := credentials.NewEncryptor(oldKey)
	newEncryptor := credentials.NewEncryptor(newKey)
	cursor := int64(0)
	for {
		count := 0
		err := s.repo.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
			query, err := adminTxSQL(s.repo.db.GetType(), `SELECT id, secret FROM totp_secrets WHERE user_type = 'admin' AND id > ? ORDER BY id LIMIT 100`)
			if err != nil {
				return err
			}
			query = database.BindSQLPlaceholders(s.repo.db.Dialect(), query)
			rows, err := tx.QueryContext(ctx, query, cursor)
			if err != nil {
				return err
			}
			type item struct {
				id    int64
				value string
			}
			batch := make([]item, 0, 100)
			for rows.Next() {
				var entry item
				if err := rows.Scan(&entry.id, &entry.value); err != nil {
					_ = rows.Close()
					return err
				}
				batch = append(batch, entry)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			count = len(batch)
			for _, entry := range batch {
				plaintext, err := oldEncryptor.Decrypt(entry.value)
				if err != nil {
					if _, currentErr := newEncryptor.Decrypt(entry.value); currentErr == nil {
						cursor = entry.id
						continue
					}
					return fmt.Errorf("decrypt administrator TOTP row %d during key rotation: %w", entry.id, err)
				}
				ciphertext, err := newEncryptor.Encrypt(plaintext)
				if err != nil {
					return err
				}
				update, err := adminTxSQL(s.repo.db.GetType(), `UPDATE totp_secrets SET secret = ? WHERE id = ? AND user_type = 'admin'`)
				if err != nil {
					return err
				}
				update = database.BindSQLPlaceholders(s.repo.db.Dialect(), update)
				if _, err := tx.ExecContext(ctx, update, ciphertext, entry.id); err != nil {
					return err
				}
				cursor = entry.id
			}
			return nil
		})
		if err != nil {
			return err
		}
		if count == 0 {
			return nil
		}
	}
}

// CompleteSetup removes the setup token after all first-run steps are done.
func (s *Service) CompleteSetup(ctx context.Context) error {
	count, err := s.Count(ctx)
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrSetupUnavailable
	}
	return s.token.Invalidate()
}

func (s *Service) AuthenticateAPIToken(ctx context.Context, token string) (*Account, error) {
	if !strings.HasPrefix(token, "adm_") || len(token) != 36 {
		return nil, ErrInvalidCredentials
	}
	hash := sha256.Sum256([]byte(token))
	adminID, expiresAt, err := s.repo.GetAPITokenOwner(ctx, hex.EncodeToString(hash[:]))
	if err != nil || (!expiresAt.IsZero() && !time.Now().Before(expiresAt)) {
		return nil, ErrInvalidCredentials
	}
	account, err := s.repo.GetByID(ctx, adminID)
	if err != nil || !account.Enabled {
		return nil, ErrInvalidCredentials
	}
	return account, nil
}

func (s *Service) RevokeAPITokenValue(ctx context.Context, token string) error {
	if !strings.HasPrefix(token, "adm_") || len(token) != 36 {
		return ErrInvalidToken
	}
	digest := sha256.Sum256([]byte(token))
	err := s.repo.db.WriteForTable(ctx, "tokens", func(tx *sql.Tx) error {
		result, err := adminTxExec(ctx, tx, s.repo.db.GetType(), adminTokenQuery(s.repo.db.GetType(), `DELETE FROM tokens WHERE owner_type='admin' AND scope <> 'agent' AND token_hash=?`), hex.EncodeToString(digest[:]))
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return ErrInvalidToken
		}
		return nil
	})
	if err != nil {
		return err
	}
	return nil
}
