package user

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/webappsgo/tachyonci/src/database"
)

// Argon2id parameters (AI.md PART 11 - all passwords hashed with Argon2id)
const (
	argonMemory      uint32 = 64 * 1024
	argonTime        uint32 = 3
	argonParallelism uint8  = 4
	argonSaltLength         = 16
	argonKeyLength   uint32 = 32
)

const dummyPasswordHash = "$argon2id$v=19$m=65536,t=3,p=4$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// ErrInvalidPasswordHash is returned when a stored hash is not a valid
// Argon2id PHC-format string
var ErrInvalidPasswordHash = errors.New("invalid password hash format")

var ErrPasswordPolicy = errors.New("password does not meet the configured policy")

// Service handles user business logic
type Service struct {
	repo            *Repository
	tokenRepo       *APITokenRepository
	defaultRole     string
	lockout         LockoutConfig
	passwordPolicy  PasswordPolicy
	tokenDeliveryMu sync.Mutex
	tokenDeliveries map[string]userTokenDelivery
}

type PasswordPolicy struct {
	MinLength        int
	RequireUppercase bool
	RequireLowercase bool
	RequireNumber    bool
	RequireSpecial   bool
	MaxAgeDays       int
	HistoryCount     int
}

type LockoutConfig struct {
	SoftAttempts      int
	SoftWindow        time.Duration
	SoftDuration      time.Duration
	HardAttempts      int
	HardWindow        time.Duration
	HardDuration      time.Duration
	PermanentAttempts int
	PermanentWindow   time.Duration
}

func defaultLockoutConfig() LockoutConfig {
	return LockoutConfig{SoftAttempts: 5, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute, HardAttempts: 10, HardWindow: time.Hour, HardDuration: time.Hour, PermanentAttempts: 15, PermanentWindow: 24 * time.Hour}
}

// NewService creates a new user service
func NewService(db *database.Database) *Service {
	return &Service{
		repo:            NewRepository(db),
		tokenRepo:       NewAPITokenRepository(db),
		defaultRole:     "user",
		lockout:         defaultLockoutConfig(),
		tokenDeliveries: make(map[string]userTokenDelivery),
		passwordPolicy:  PasswordPolicy{MinLength: 8},
	}
}

func (s *Service) SetDefaultRole(role string) error {
	role, err := NormalizeRoleName(role)
	if err != nil {
		return ErrInvalidRole
	}
	s.defaultRole = role
	return nil
}

func (s *Service) SeedRoleDefinitions(ctx context.Context, definitions []RoleDefinition) error {
	for _, definition := range definitions {
		if definition.Builtin {
			continue
		}
		if _, err := s.repo.GetRoleByName(ctx, definition.Name); err == nil {
			continue
		} else if !errors.Is(err, ErrRoleNotFound) {
			return fmt.Errorf("load configured role %q: %w", definition.Name, err)
		}
		if _, err := s.repo.CreateRole(ctx, RoleRequest{Name: definition.Name, Permissions: definition.Permissions}); err != nil {
			return fmt.Errorf("seed configured role %q: %w", definition.Name, err)
		}
	}
	return nil
}

func (s *Service) SetPasswordPolicy(policy PasswordPolicy) {
	if policy.MinLength < 1 || policy.MaxAgeDays < 0 || policy.HistoryCount < 0 {
		policy = PasswordPolicy{MinLength: 8}
	}
	s.passwordPolicy = policy
}

func (s *Service) SetAccountLockoutConfig(cfg LockoutConfig) {
	if cfg.SoftAttempts < 1 || cfg.HardAttempts <= cfg.SoftAttempts || cfg.PermanentAttempts <= cfg.HardAttempts || cfg.SoftWindow <= 0 || cfg.SoftDuration <= 0 || cfg.HardWindow <= 0 || cfg.HardDuration <= 0 || cfg.PermanentWindow <= 0 {
		s.lockout = defaultLockoutConfig()
		return
	}
	s.lockout = cfg
}

func (s *Service) AccountLockoutConfig() LockoutConfig { return s.lockout }

func (s *Service) GetByEmail(ctx context.Context, email string) (*User, error) {
	return s.repo.GetByEmail(ctx, strings.TrimSpace(email))
}

func (s *Service) HasPermission(ctx context.Context, roleName, permission string) bool {
	role, err := s.repo.GetRoleByName(ctx, roleName)
	if err != nil {
		return false
	}
	for _, granted := range role.Permissions {
		if granted == permission {
			return true
		}
	}
	return false
}

func (s *Service) ListAPITokens(ctx context.Context, userID int) ([]APIToken, error) {
	return s.tokenRepo.List(ctx, userID)
}

func (s *Service) CreateAPIToken(ctx context.Context, userID int, req CreateAPITokenRequest) (APIToken, error) {
	req.Name = strings.TrimSpace(req.Name)
	if err := req.Validate(); err != nil {
		return APIToken{}, err
	}
	if req.Scope == "" {
		req.Scope = "global"
	}
	return s.tokenRepo.Create(ctx, userID, req)
}

// CreateLoginAPIToken issues or rotates the user's 24-hour API login token.
func (s *Service) CreateLoginAPIToken(ctx context.Context, userID int) (APIToken, error) {
	return s.tokenRepo.CreateLogin(ctx, userID)
}

func (s *Service) GetAPIToken(ctx context.Context, userID int, id int64) (APIToken, error) {
	return s.tokenRepo.Get(ctx, userID, id)
}

func (s *Service) RotateAPIToken(ctx context.Context, userID int, id int64) (APIToken, error) {
	return s.tokenRepo.Rotate(ctx, userID, id)
}

func (s *Service) RevokeAPIToken(ctx context.Context, userID int, id int64) error {
	return s.tokenRepo.Revoke(ctx, userID, id)
}

func (s *Service) RevokeAPITokenValue(ctx context.Context, userID int, value string) error {
	return s.tokenRepo.RevokeByValue(ctx, userID, value)
}

func (s *Service) ResolveAPIToken(ctx context.Context, value string) (*User, string, error) {
	userID, scope, err := s.tokenRepo.Resolve(ctx, value)
	if err != nil {
		return nil, "", err
	}
	user, err := s.repo.GetByID(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	return user, scope, nil
}

func (s *Service) FlushAPITokenLastUsed(ctx context.Context) error {
	if s == nil || s.tokenRepo == nil {
		return nil
	}
	return s.tokenRepo.FlushLastUsed(ctx)
}

func (s *Service) FlushAPITokenLastUsedTx(ctx context.Context, tx *sql.Tx) (func(), error) {
	if s == nil || s.tokenRepo == nil {
		return func() {}, nil
	}
	return s.tokenRepo.FlushLastUsedTx(ctx, tx)
}

func (s *Service) TouchAgentToken(ctx context.Context, agentID string) error {
	if s == nil || s.tokenRepo == nil {
		return nil
	}
	return s.tokenRepo.TouchAgent(ctx, agentID)
}

// Register registers a new user
func (s *Service) Register(ctx context.Context, req *CreateUserRequest) (*User, error) {
	if req.Role == "" {
		req.Role = s.defaultRole
	}
	// Validate request
	if err := req.Validate(); err != nil {
		return nil, err
	}

	// Check if username exists
	exists, err := s.repo.UsernameExists(ctx, req.Username)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, ErrUserExists
	}

	// Check if email exists
	exists, err = s.repo.EmailExists(ctx, req.Email)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, ErrEmailExists
	}

	// Hash password
	passwordHash, err := s.HashPassword(req.Password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	// Generate API token
	apiToken, err := s.GenerateAPIToken()
	if err != nil {
		return nil, fmt.Errorf("failed to generate API token: %w", err)
	}

	// Public registration creates regular users only. Server administrators use
	// the separate first-run setup flow described in AI.md PART 17.
	user := &User{
		Username:     req.Username,
		Email:        req.Email,
		PasswordHash: passwordHash,
		APIToken:     apiToken,
		Role:         req.Role,
	}

	if err := s.repo.Create(ctx, user); err != nil {
		return nil, err
	}

	return user, nil
}

func (s *Service) RegisterInviteTx(ctx context.Context, tx *sql.Tx, req *CreateUserRequest) (*User, error) {
	if tx == nil {
		return nil, fmt.Errorf("user invitation transaction is required")
	}
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if req.Role == "" {
		req.Role = "user"
	}
	if _, err := roleIDTx(ctx, tx, s.repo.db.GetType(), req.Role); err != nil {
		return nil, ErrInvalidRole
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if err := s.ValidatePassword(req.Password); err != nil {
		return nil, err
	}
	for _, check := range []struct {
		field string
		err   error
	}{
		{field: "username", err: ErrUserExists},
		{field: "email", err: ErrEmailExists},
	} {
		condition := check.field + " = ?"
		if check.field == "email" {
			condition = "LOWER(email) = LOWER(?)"
		}
		query := lifecyclePlaceholders(s.repo.db.GetType(), "SELECT 1 FROM users WHERE "+condition+" LIMIT 1")
		var found int
		err := userTxQueryRow(ctx, tx, s.repo.db.GetType(), query, map[string]string{"username": req.Username, "email": req.Email}[check.field]).Scan(&found)
		if err == nil {
			return nil, check.err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("check invitation %s: %w", check.field, err)
		}
	}
	passwordHash, err := s.HashPassword(req.Password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}
	apiToken, err := s.GenerateAPIToken()
	if err != nil {
		return nil, fmt.Errorf("failed to generate API token: %w", err)
	}
	account := &User{Username: req.Username, Email: req.Email, PasswordHash: passwordHash, APIToken: apiToken, Role: req.Role}
	if err := s.repo.CreateTx(ctx, tx, account, false); err != nil {
		return nil, err
	}
	return account, nil
}

// Login authenticates a user
func (s *Service) Login(ctx context.Context, req *LoginRequest) (*User, error) {
	// Validate request
	if err := req.Validate(); err != nil {
		return nil, err
	}

	identifier := strings.TrimSpace(req.Identifier)
	if identifier == "" {
		identifier = strings.TrimSpace(req.Username)
	}
	var user *User
	var err error
	if id, parseErr := strconv.Atoi(identifier); parseErr == nil {
		user, err = s.repo.GetByID(ctx, id)
	} else if strings.Contains(identifier, "@") {
		user, err = s.repo.GetByEmail(ctx, identifier)
	} else {
		user, err = s.repo.GetByUsername(ctx, identifier)
	}
	if err != nil {
		if err == ErrUserNotFound {
			_ = s.VerifyPassword(dummyPasswordHash, req.Password)
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}
	if !req.Allowlisted {
		lockedUntil, err := s.repo.LoginLockedUntil(ctx, user.ID, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		if !lockedUntil.IsZero() {
			if err := s.repo.RecordLoginActivity(ctx, user.ID, "failure", time.Now().UTC()); err != nil {
				return nil, fmt.Errorf("record locked user login: %w", err)
			}
			return nil, ErrLoginLocked
		}
	}

	// Verify password
	if err := s.VerifyPassword(user.PasswordHash, req.Password); err != nil {
		if req.Allowlisted {
			if recordErr := s.repo.RecordLoginActivity(ctx, user.ID, "failure", time.Now().UTC()); recordErr != nil {
				return nil, fmt.Errorf("record failed user login: %w", recordErr)
			}
			return nil, ErrInvalidCredentials
		}
		lockedUntil, recordErr := s.repo.RecordLoginFailure(ctx, user.ID, time.Now().UTC(), s.lockout)
		if recordErr != nil {
			return nil, fmt.Errorf("record failed user login: %w", recordErr)
		}
		if !lockedUntil.IsZero() {
			return nil, ErrLoginLocked
		}
		return nil, ErrInvalidCredentials
	}
	if s.PasswordExpired(user.PasswordChangedAt) {
		user.MustChangePassword = true
	}

	return user, nil
}

func (s *Service) RecordLoginActivity(ctx context.Context, userID int, result string) error {
	return s.repo.RecordLoginActivity(ctx, userID, result, time.Now().UTC())
}

func (s *Service) VerifyUnknownPassword(password string) error {
	return s.VerifyPassword(dummyPasswordHash, password)
}

func (s *Service) ListLockedAccounts(ctx context.Context) ([]LockedAccount, error) {
	return s.repo.ListLockedAccounts(ctx, time.Now().UTC())
}

func (s *Service) UnlockAccount(ctx context.Context, id int) error { return s.repo.Unlock(ctx, id) }

func (s *Service) CleanupLoginFailures(ctx context.Context, before time.Time) error {
	return s.repo.CleanupLoginFailures(ctx, before)
}

// GetByID retrieves a user by ID
func (s *Service) GetByID(ctx context.Context, id int) (*User, error) {
	return s.repo.GetByID(ctx, id)
}

func (s *Service) SetAccountStatus(ctx context.Context, id int, status string) error {
	return s.repo.SetAccountStatus(ctx, id, status)
}

func (s *Service) SoftDelete(ctx context.Context, id int, now time.Time) (time.Time, error) {
	return s.repo.SoftDelete(ctx, id, now)
}

// GetByUsername retrieves a user by username
func (s *Service) GetByUsername(ctx context.Context, username string) (*User, error) {
	return s.repo.GetByUsername(ctx, username)
}

// GetByAPIToken retrieves a user by API token
func (s *Service) GetByAPIToken(ctx context.Context, token string) (*User, error) {
	return s.repo.GetByAPIToken(ctx, token)
}

// List retrieves all users
func (s *Service) List(ctx context.Context) ([]*User, error) {
	return s.repo.List(ctx)
}

// Update updates a user
func (s *Service) Update(ctx context.Context, id int, req *UpdateUserRequest) (*User, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	user, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	// Update email if provided
	if req.Email != "" {
		user.Email = req.Email
	}

	// Update password if provided
	if req.Password != "" {
		passwordHash, err := s.HashPassword(req.Password)
		if err != nil {
			return nil, fmt.Errorf("failed to hash password: %w", err)
		}
		user.PasswordHash = passwordHash
		user.PasswordChangedAt = time.Now().UTC().Unix()
		user.MustChangePassword = req.TemporaryPassword
	}

	if req.Password != "" {
		if err := s.updateUserPassword(ctx, user, req.Password); err != nil {
			return nil, err
		}
	} else if err := s.repo.Update(ctx, user); err != nil {
		return nil, err
	}
	if req.Password != "" {
		if err := s.repo.ClearLoginFailures(ctx, user.ID); err != nil {
			return nil, err
		}
	}

	return user, nil
}

// Delete deletes a user
func (s *Service) Delete(ctx context.Context, id int) error {
	return s.repo.Delete(ctx, id)
}

// RegenerateAPIToken generates a new API token for a user
func (s *Service) RegenerateAPIToken(ctx context.Context, id int) (*User, error) {
	user, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	apiToken, err := s.GenerateAPIToken()
	if err != nil {
		return nil, fmt.Errorf("failed to generate API token: %w", err)
	}

	user.APIToken = apiToken

	if err := s.repo.Update(ctx, user); err != nil {
		return nil, err
	}

	return user, nil
}

// HashPassword hashes a password using Argon2id and returns a PHC-format
// encoded string: $argon2id$v=19$m=65536,t=3,p=4$<b64salt>$<b64hash>
func (s *Service) HashPassword(password string) (string, error) {
	if err := s.ValidatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, argonSaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("failed to generate password salt: %w", err)
	}

	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonParallelism, argonKeyLength)

	encoded := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory,
		argonTime,
		argonParallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	)

	return encoded, nil
}

func (s *Service) ValidatePassword(password string) error {
	policy := s.passwordPolicy
	if policy.MinLength < 1 {
		policy.MinLength = 8
	}
	if utf8.RuneCountInString(password) < policy.MinLength {
		return ErrPasswordPolicy
	}
	var upper, lower, number, special bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsNumber(r):
			number = true
		case !unicode.IsLetter(r) && !unicode.IsNumber(r):
			special = true
		}
	}
	if policy.RequireUppercase && !upper || policy.RequireLowercase && !lower || policy.RequireNumber && !number || policy.RequireSpecial && !special {
		return ErrPasswordPolicy
	}
	return nil
}

func (s *Service) PasswordExpired(changedAt int64) bool {
	days := s.passwordPolicy.MaxAgeDays
	if days <= 0 {
		return false
	}
	if changedAt <= 0 {
		return true
	}
	expiresAt := time.Unix(changedAt, 0).UTC().AddDate(0, 0, days)
	return !time.Now().UTC().Before(expiresAt)
}

// VerifyPassword verifies a password against an Argon2id PHC-format hash
// using a constant-time comparison
func (s *Service) VerifyPassword(hash, password string) error {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return ErrInvalidPasswordHash
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return ErrInvalidPasswordHash
	}
	if version != argon2.Version {
		return ErrInvalidPasswordHash
	}

	var memory, timeCost uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &timeCost, &parallelism); err != nil {
		return ErrInvalidPasswordHash
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return ErrInvalidPasswordHash
	}

	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return ErrInvalidPasswordHash
	}

	computed := argon2.IDKey([]byte(password), salt, timeCost, memory, parallelism, uint32(len(expected)))
	if subtle.ConstantTimeCompare(computed, expected) != 1 {
		return ErrInvalidCredentials
	}

	return nil
}

// GenerateAPIToken generates a random API token
func (s *Service) GenerateAPIToken() (string, error) {
	return generateUserAPIToken()
}

// IsAdmin checks if a user is an admin
func (s *Service) IsAdmin(user *User) bool {
	return user != nil && user.IsAdmin
}

// MakeAdmin makes a user an admin
func (s *Service) MakeAdmin(ctx context.Context, id int) error {
	user, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return err
	}

	user.IsAdmin = true
	return s.repo.Update(ctx, user)
}

// RevokeAdmin revokes admin privileges from a user
// Count returns the total number of registered users
func (s *Service) Count(ctx context.Context) (int, error) {
	return s.repo.Count(ctx)
}

func (s *Service) RevokeAdmin(ctx context.Context, id int) error {
	user, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return err
	}

	// Cannot revoke admin from the first user
	count, err := s.Count(ctx)
	if err != nil {
		return err
	}
	if count == 1 {
		return fmt.Errorf("cannot revoke admin from the only user")
	}

	user.IsAdmin = false
	return s.repo.Update(ctx, user)
}
