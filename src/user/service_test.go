package user

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func newUserServiceTest(t *testing.T) (*Service, *database.Database) {
	t.Helper()
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return NewService(db), db
}

func TestUserServiceRegistrationAuthenticationAndLifecycle(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	first, err := service.Register(ctx, &CreateUserRequest{Username: "alice", Email: "alice@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatalf("Register(first) error = %v", err)
	}
	if first.ID == 0 || first.IsAdmin || !validUserAPITokenFormat(first.APIToken) || first.PasswordHash == "correct-horse-battery" {
		t.Fatalf("first registered user = %+v", first)
	}
	if first.PasswordChangedAt == 0 {
		t.Fatal("registered password has no change timestamp")
	}
	second, err := service.Register(ctx, &CreateUserRequest{Username: "bob", Email: "bob@example.test", Password: "correct-horse-battery"})
	if err != nil || second.IsAdmin {
		t.Fatalf("Register(second) = (%+v, %v), expected regular user", second, err)
	}
	if _, err := service.Register(ctx, &CreateUserRequest{Username: "alice", Email: "new@example.test", Password: "correct-horse-battery"}); !errors.Is(err, ErrUserExists) {
		t.Fatalf("duplicate username error = %v", err)
	}
	if _, err := service.Register(ctx, &CreateUserRequest{Username: "charlie", Email: "alice@example.test", Password: "correct-horse-battery"}); !errors.Is(err, ErrEmailExists) {
		t.Fatalf("duplicate email error = %v", err)
	}

	if _, err := service.Login(ctx, &LoginRequest{Username: "alice", Password: "wrong-password"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Login(wrong password) error = %v", err)
	}
	loggedIn, err := service.Login(ctx, &LoginRequest{Username: "alice", Password: "correct-horse-battery"})
	if err != nil || loggedIn.ID != first.ID {
		t.Fatalf("Login() = (%+v, %v)", loggedIn, err)
	}
	updated, err := service.Update(ctx, first.ID, &UpdateUserRequest{Email: "new@example.test", Password: "new-password-long"})
	if err != nil || updated.Email != "new@example.test" {
		t.Fatalf("Update() = (%+v, %v)", updated, err)
	}
	if updated.PasswordChangedAt == 0 || updated.MustChangePassword {
		t.Fatalf("password update lifecycle = timestamp %d, must-change %t", updated.PasswordChangedAt, updated.MustChangePassword)
	}
	if _, err := service.Update(ctx, first.ID, &UpdateUserRequest{Password: "short"}); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("Update(short password) error = %v", err)
	}
	if _, err := service.Login(ctx, &LoginRequest{Username: "alice", Password: "correct-horse-battery"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Login(old password) error = %v", err)
	}
	if _, err := service.Login(ctx, &LoginRequest{Username: "alice", Password: "new-password-long"}); err != nil {
		t.Fatalf("Login(new password) error = %v", err)
	}
	if _, err := service.Update(ctx, first.ID, &UpdateUserRequest{Password: "temporary-password", TemporaryPassword: true}); err != nil {
		t.Fatalf("Update(temporary password) error = %v", err)
	}
	login, err := service.Login(ctx, &LoginRequest{Username: "alice", Password: "temporary-password"})
	if err != nil || !login.MustChangePassword {
		t.Fatalf("Login(temporary password) = (%+v, %v), want forced change", login, err)
	}

	byToken, err := service.GetByAPIToken(ctx, first.APIToken)
	if err != nil || byToken.ID != first.ID {
		t.Fatalf("GetByAPIToken() = (%+v, %v)", byToken, err)
	}
	var storedHash string
	if err := db.QueryRow(ctx, "SELECT api_token_hash FROM users WHERE id = ?", first.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash == first.APIToken || storedHash == "" {
		t.Fatal("database stored a plaintext API token")
	}
	rotated, err := service.RegenerateAPIToken(ctx, first.ID)
	if err != nil || rotated.APIToken == first.APIToken {
		t.Fatalf("RegenerateAPIToken() = (%+v, %v)", rotated, err)
	}
	if _, err := service.GetByAPIToken(ctx, first.APIToken); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("old API token lookup error = %v", err)
	}
	if users, err := service.List(ctx); err != nil || len(users) != 2 {
		t.Fatalf("List() = (%+v, %v)", users, err)
	}
	if err := service.Delete(ctx, second.ID); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if _, err := service.GetByID(ctx, second.ID); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("GetByID(deleted) error = %v", err)
	}
}

func validUserAPITokenFormat(token string) bool {
	if !strings.HasPrefix(token, "usr_") || len(token) != 36 {
		return false
	}
	for _, char := range token[4:] {
		switch {
		case char >= '0' && char <= '9':
		case char >= 'A' && char <= 'Z':
		case char >= 'a' && char <= 'z':
		default:
			return false
		}
	}
	return true
}

func TestUserLoginSoftLockAndAdminUnlock(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	user, err := service.Register(ctx, &CreateUserRequest{Username: "locktest", Email: "locktest@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt < 5; attempt++ {
		if _, err := service.Login(ctx, &LoginRequest{Username: user.Username, Password: "wrong-password"}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d error = %v", attempt, err)
		}
	}
	if _, err := service.Login(ctx, &LoginRequest{Username: user.Username, Password: "wrong-password"}); !errors.Is(err, ErrLoginLocked) {
		t.Fatalf("fifth failed login error = %v", err)
	}
	var failedAttempts, failedLoginEvents int
	if err := db.QueryRow(ctx, `SELECT failed_attempts FROM users WHERE id = ?`, user.ID).Scan(&failedAttempts); err != nil {
		t.Fatalf("read failed login counter: %v", err)
	}
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM user_activity WHERE user_id = ? AND event_type = 'login' AND result = 'failure'`, user.ID).Scan(&failedLoginEvents); err != nil {
		t.Fatalf("count failed login activity: %v", err)
	}
	if failedAttempts != 5 || failedLoginEvents != 5 {
		t.Fatalf("failed login state = (attempts=%d, activity=%d), want (5, 5)", failedAttempts, failedLoginEvents)
	}
	var rollingFailures, permanentLocks int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM login_failures WHERE account_kind = 'user' AND account_id = ?`, user.ID).Scan(&rollingFailures); err != nil {
		t.Fatalf("count canonical user failure history: %v", err)
	}
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM account_locks WHERE account_kind = 'user' AND account_id = ?`, user.ID).Scan(&permanentLocks); err != nil {
		t.Fatalf("count canonical permanent user locks: %v", err)
	}
	if rollingFailures != 5 || permanentLocks != 0 {
		t.Fatalf("soft-lock persistence = (history=%d, permanent=%d), want (5, 0)", rollingFailures, permanentLocks)
	}
	locked, err := service.ListLockedAccounts(ctx)
	if err != nil || len(locked) != 1 || locked[0].Kind != "user" || locked[0].ID != user.ID {
		t.Fatalf("ListLockedAccounts() = (%+v, %v)", locked, err)
	}
	if err := service.UnlockAccount(ctx, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Login(ctx, &LoginRequest{Username: user.Username, Password: "correct-horse-battery"}); err != nil {
		t.Fatalf("login after unlock: %v", err)
	}
}

func TestUserLoginEscalatesToPermanentLockAfterFifteenFailures(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	user, err := service.Register(ctx, &CreateUserRequest{Username: "permanent-lock", Email: "permanent-lock@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for attempt := 1; attempt <= 15; attempt++ {
		if _, err := service.repo.RecordLoginFailure(ctx, user.ID, now, service.lockout); err != nil {
			t.Fatalf("record failure %d: %v", attempt, err)
		}
	}
	lockedUntil, err := service.repo.LoginLockedUntil(ctx, user.ID, now)
	if err != nil || lockedUntil.Year() != 9999 {
		t.Fatalf("permanent lock = (%v, %v), want year 9999", lockedUntil, err)
	}
	var failures, permanentLocks int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM login_failures WHERE account_kind = 'user' AND account_id = ?`, user.ID).Scan(&failures); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM account_locks WHERE account_kind = 'user' AND account_id = ?`, user.ID).Scan(&permanentLocks); err != nil {
		t.Fatal(err)
	}
	if failures != 15 || permanentLocks != 1 {
		t.Fatalf("permanent-lock persistence = (history=%d, locks=%d), want (15, 1)", failures, permanentLocks)
	}
	if err := service.repo.ClearLoginFailures(ctx, user.ID); err != nil {
		t.Fatal(err)
	}
	lockedUntil, err = service.repo.LoginLockedUntil(ctx, user.ID, now)
	if err != nil || !lockedUntil.IsZero() {
		t.Fatalf("unlocked account lock status = (%v, %v), want zero", lockedUntil, err)
	}
}

func TestUserLoginHardLocksForConfiguredDurationAfterTenFailures(t *testing.T) {
	ctx := context.Background()
	service, _ := newUserServiceTest(t)
	user, err := service.Register(ctx, &CreateUserRequest{Username: "hard-lock", Email: "hard-lock@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for attempt := 1; attempt <= service.lockout.HardAttempts; attempt++ {
		if _, err := service.repo.RecordLoginFailure(ctx, user.ID, now, service.lockout); err != nil {
			t.Fatalf("record failure %d: %v", attempt, err)
		}
	}
	lockedUntil, err := service.repo.LoginLockedUntil(ctx, user.ID, now)
	if err != nil || lockedUntil.Unix() != now.Add(service.lockout.HardDuration).Unix() {
		t.Fatalf("hard lock = (%v, %v), want %v", lockedUntil, err, now.Add(service.lockout.HardDuration))
	}
}

func TestLoginFailureCleanupRetainsOnlyTheConfiguredLockoutWindow(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	user, err := service.Register(ctx, &CreateUserRequest{Username: "cleanup-lockout", Email: "cleanup-lockout@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, createdAt := range []time.Time{now.Add(-service.lockout.PermanentWindow - time.Second), now} {
		if _, err := service.repo.RecordLoginFailure(ctx, user.ID, createdAt, service.lockout); err != nil {
			t.Fatalf("record login failure at %s: %v", createdAt, err)
		}
	}
	if err := service.CleanupLoginFailures(ctx, now.Add(-service.lockout.PermanentWindow)); err != nil {
		t.Fatalf("cleanup expired login failures: %v", err)
	}
	var remaining int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM login_failures WHERE account_kind = 'user' AND account_id = ?`, user.ID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("login failures after cleanup = %d, want 1 recent row", remaining)
	}
}

func TestUserAPITokenLifecycleStoresOnlyHashAndScopesToOwner(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	owner, err := service.Register(ctx, &CreateUserRequest{Username: "token-owner", Email: "owner@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := service.Register(ctx, &CreateUserRequest{Username: "token-other", Email: "other@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(24 * time.Hour).UTC()
	created, err := service.CreateAPIToken(ctx, owner.ID, CreateAPITokenRequest{Name: "automation", Scope: "read", ExpiresAt: &expires})
	if err != nil {
		t.Fatal(err)
	}
	tooFar := time.Now().Add(366 * 24 * time.Hour)
	if _, err := service.CreateAPIToken(ctx, owner.ID, CreateAPITokenRequest{Name: "too-long", Scope: "read", ExpiresAt: &tooFar}); err == nil {
		t.Fatal("CreateAPIToken accepted an expiration beyond the 365-day maximum")
	}
	if len(created.Token) != 36 || created.Token[:4] != "usr_" || created.Prefix != created.Token[:8] {
		t.Fatalf("created token metadata: %+v", created)
	}
	var hash string
	if err := db.QueryRow(ctx, "SELECT token_hash FROM tokens WHERE id = ?", created.ID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if hash == created.Token || hash == "" {
		t.Fatal("database stored plaintext token")
	}
	list, err := service.ListAPITokens(ctx, owner.ID)
	if err != nil || len(list) != 1 || list[0].Token != "" {
		t.Fatalf("owner token list = (%+v,%v)", list, err)
	}
	if _, err := service.GetAPIToken(ctx, other.ID, created.ID); !errors.Is(err, ErrInvalidAPIToken) {
		t.Fatalf("cross-owner token read error = %v", err)
	}
	if err := service.RevokeAPIToken(ctx, other.ID, created.ID); !errors.Is(err, ErrInvalidAPIToken) {
		t.Fatalf("cross-owner revoke error = %v", err)
	}
	if err := service.RevokeAPIToken(ctx, owner.ID, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.GetAPIToken(ctx, owner.ID, created.ID); !errors.Is(err, ErrInvalidAPIToken) {
		t.Fatalf("revoked token lookup error = %v", err)
	}
}

func TestCreateLoginAPITokenRotatesOneRevocableDayToken(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	user, err := service.Register(ctx, &CreateUserRequest{Username: "login-token-user", Email: "login-token@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	first, err := service.CreateLoginAPIToken(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if first.Name != "login" || first.Scope != "global" || first.Token[:4] != "usr_" || first.ExpiresAt == nil {
		t.Fatalf("login token metadata = %+v", first)
	}
	if remaining := time.Until(*first.ExpiresAt); remaining < 23*time.Hour || remaining > 24*time.Hour {
		t.Fatalf("login token expiry is %s from now, want about 24 hours", remaining)
	}
	if _, _, err := service.ResolveAPIToken(ctx, first.Token); err != nil {
		t.Fatalf("first login token did not authenticate: %v", err)
	}
	second, err := service.CreateLoginAPIToken(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID || second.Token == first.Token {
		t.Fatalf("second login token = %+v; expected rotation of token %d", second, first.ID)
	}
	if _, _, err := service.ResolveAPIToken(ctx, first.Token); !errors.Is(err, ErrInvalidAPIToken) {
		t.Fatalf("rotated login token still resolves: %v", err)
	}
	if _, _, err := service.ResolveAPIToken(ctx, second.Token); err != nil {
		t.Fatalf("rotated login token does not resolve: %v", err)
	}
	var count int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM tokens WHERE owner_type='user' AND owner_id=? AND name='login'`, user.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("login token row count = %d, want 1", count)
	}
}

func TestAPITokenLastUsedIsBufferedAndThrottled(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	account, err := service.Register(ctx, &CreateUserRequest{Username: "token-use-user", Email: "token-use@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := service.CreateAPIToken(ctx, account.ID, CreateAPITokenRequest{Name: "usage", Scope: "read"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.ResolveAPIToken(ctx, token.Token); err != nil {
		t.Fatal(err)
	}
	var lastUsed sql.NullInt64
	if err := db.QueryRow(ctx, `SELECT last_used_at FROM tokens WHERE id=?`, token.ID).Scan(&lastUsed); err != nil {
		t.Fatal(err)
	}
	if lastUsed.Valid {
		t.Fatalf("token last_used_at persisted during request: %d", lastUsed.Int64)
	}
	if err := service.FlushAPITokenLastUsed(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT last_used_at FROM tokens WHERE id=?`, token.ID).Scan(&lastUsed); err != nil {
		t.Fatal(err)
	}
	if !lastUsed.Valid || lastUsed.Int64 == 0 {
		t.Fatalf("token last_used_at after flush = %v, want timestamp", lastUsed)
	}
	recentUse := time.Now().UTC().Unix() - 30
	if _, err := db.Exec(ctx, `UPDATE tokens SET last_used_at=? WHERE id=?`, recentUse, token.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.ResolveAPIToken(ctx, token.Token); err != nil {
		t.Fatal(err)
	}
	if err := service.FlushAPITokenLastUsed(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT last_used_at FROM tokens WHERE id=?`, token.ID).Scan(&lastUsed); err != nil {
		t.Fatal(err)
	}
	if !lastUsed.Valid || lastUsed.Int64 != recentUse {
		t.Fatalf("token last_used_at inside throttle window = %v, want %d", lastUsed, recentUse)
	}
}

func TestAgentTokenLastUsedIsBuffered(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	account, err := service.Register(ctx, &CreateUserRequest{Username: "agent-use-user", Email: "agent-use@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	const agentID = "agent-use-test"
	result, err := db.Exec(ctx, `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,agent_id,created_at) VALUES('user',?,'agent-use',?,'agent-us','agent',?,?)`, account.ID, strings.Repeat("a", 64), agentID, time.Now().UTC().Unix())
	if err != nil {
		t.Fatal(err)
	}
	tokenID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if err := service.TouchAgentToken(ctx, agentID); err != nil {
		t.Fatal(err)
	}
	var lastUsed sql.NullInt64
	if err := db.QueryRow(ctx, `SELECT last_used_at FROM tokens WHERE id=?`, tokenID).Scan(&lastUsed); err != nil {
		t.Fatal(err)
	}
	if lastUsed.Valid {
		t.Fatalf("agent token last_used_at persisted during request: %d", lastUsed.Int64)
	}
	if err := service.FlushAPITokenLastUsed(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT last_used_at FROM tokens WHERE id=?`, tokenID).Scan(&lastUsed); err != nil {
		t.Fatal(err)
	}
	if !lastUsed.Valid || lastUsed.Int64 == 0 {
		t.Fatalf("agent token last_used_at after flush = %v, want timestamp", lastUsed)
	}
}

func TestRotateUserAPITokenPreservesMetadataAndRevokesOldValue(t *testing.T) {
	ctx := context.Background()
	service, _ := newUserServiceTest(t)
	owner, err := service.Register(ctx, &CreateUserRequest{Username: "rotate-owner", Email: "rotate-owner@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := service.Register(ctx, &CreateUserRequest{Username: "rotate-other", Email: "rotate-other@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	created, err := service.CreateAPIToken(ctx, owner.ID, CreateAPITokenRequest{Name: "deploy", Scope: "read", ExpiresAt: &expires})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.RotateAPIToken(ctx, other.ID, created.ID); !errors.Is(err, ErrInvalidAPIToken) {
		t.Fatalf("cross-owner rotation error = %v", err)
	}
	rotated, err := service.RotateAPIToken(ctx, owner.ID, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.ID != created.ID || rotated.Name != created.Name || rotated.Scope != created.Scope || rotated.ExpiresAt == nil || !rotated.ExpiresAt.Equal(expires) || rotated.Token == created.Token {
		t.Fatalf("rotated token metadata = %+v; original = %+v", rotated, created)
	}
	if _, _, err := service.ResolveAPIToken(ctx, created.Token); !errors.Is(err, ErrInvalidAPIToken) {
		t.Fatalf("old token still authenticates: %v", err)
	}
	if _, _, err := service.ResolveAPIToken(ctx, rotated.Token); err != nil {
		t.Fatalf("rotated token does not authenticate: %v", err)
	}
}

func TestPasswordHashRejectsMalformedAndTamperedHashes(t *testing.T) {
	service := &Service{}
	hash, err := service.HashPassword("meaningful-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := service.VerifyPassword(hash, "meaningful-password"); err != nil {
		t.Fatalf("VerifyPassword(valid) error = %v", err)
	}
	if err := service.VerifyPassword(hash, "wrong-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("VerifyPassword(wrong password) error = %v", err)
	}
	for _, malformed := range []string{"", "not-a-hash", "$argon2id$v=999$m=1,t=1,p=1$c2FsdA$aGFzaA", "$argon2id$v=19$bad$%%%$%%%"} {
		if err := service.VerifyPassword(malformed, "password"); !errors.Is(err, ErrInvalidPasswordHash) {
			t.Errorf("VerifyPassword(%q) error = %v, want invalid hash", malformed, err)
		}
	}
}

func TestPasswordPolicyEnforcedBeforeHashing(t *testing.T) {
	service := &Service{}
	service.SetPasswordPolicy(PasswordPolicy{
		MinLength: 12, RequireUppercase: true, RequireLowercase: true,
		RequireNumber: true, RequireSpecial: true,
	})
	for _, password := range []string{"short1A!", "LongEnoughText!", "long-enough-but-no-upper1!", "LongEnoughText123"} {
		if err := service.ValidatePassword(password); !errors.Is(err, ErrPasswordPolicy) {
			t.Errorf("ValidatePassword(%q) error = %v, want policy error", password, err)
		}
		if _, err := service.HashPassword(password); !errors.Is(err, ErrPasswordPolicy) {
			t.Errorf("HashPassword(%q) error = %v, want policy error", password, err)
		}
	}
	if err := service.ValidatePassword("Good-Password-123!"); err != nil {
		t.Fatalf("ValidatePassword(valid) error = %v", err)
	}
	service.SetPasswordPolicy(PasswordPolicy{MinLength: 2})
	if err := service.ValidatePassword("éø"); err != nil {
		t.Fatalf("ValidatePassword counted UTF-8 bytes instead of characters: %v", err)
	}
}

func TestExpiredPasswordRequiresChangeAtLogin(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	for _, username := range []string{"expired-account", "legacy-account"} {
		if _, err := service.Register(ctx, &CreateUserRequest{Username: username, Email: username + "@example.test", Password: "correct-horse-battery"}); err != nil {
			t.Fatal(err)
		}
	}
	service.SetPasswordPolicy(PasswordPolicy{MinLength: 8, MaxAgeDays: 1})
	expired, err := service.GetByUsername(ctx, "expired-account")
	if err != nil {
		t.Fatal(err)
	}
	expired.PasswordChangedAt = time.Now().UTC().Add(-25 * time.Hour).Unix()
	if _, err := db.Exec(ctx, `UPDATE users SET password_changed_at = ? WHERE id = ?`, expired.PasswordChangedAt, expired.ID); err != nil {
		t.Fatal(err)
	}
	legacy, err := service.GetByUsername(ctx, "legacy-account")
	if err != nil {
		t.Fatal(err)
	}
	legacy.PasswordChangedAt = 0
	if _, err := db.Exec(ctx, `UPDATE users SET password_changed_at = 0 WHERE id = ?`, legacy.ID); err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"expired-account", "legacy-account"} {
		loggedIn, err := service.Login(ctx, &LoginRequest{Username: username, Password: "correct-horse-battery"})
		if err != nil || !loggedIn.MustChangePassword {
			t.Errorf("Login(%q) = (%+v, %v), want forced password change", username, loggedIn, err)
		}
	}
	if service.PasswordExpired(time.Now().UTC().Unix()) {
		t.Fatal("fresh password was marked expired")
	}
	service.SetPasswordPolicy(PasswordPolicy{MinLength: 8})
	if service.PasswordExpired(0) {
		t.Fatal("zero timestamp expired while password max age is disabled")
	}
}

func TestPasswordHistoryRejectsRecentReuseAndPrunesPerAccount(t *testing.T) {
	ctx := context.Background()
	service, db := newUserServiceTest(t)
	service.SetPasswordPolicy(PasswordPolicy{MinLength: 8, HistoryCount: 2})
	first, err := service.Register(ctx, &CreateUserRequest{Username: "history-owner", Email: "history-owner@example.test", Password: "first-password"})
	if err != nil {
		t.Fatal(err)
	}
	for _, password := range []string{"second-password", "third-password", "fourth-password"} {
		if _, err := service.Update(ctx, first.ID, &UpdateUserRequest{Password: password}); err != nil {
			t.Fatalf("update to %q: %v", password, err)
		}
	}
	if _, err := service.Update(ctx, first.ID, &UpdateUserRequest{Password: "third-password"}); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("recent password reuse error = %v", err)
	}
	if _, err := service.Update(ctx, first.ID, &UpdateUserRequest{Password: "first-password"}); err != nil {
		t.Fatalf("password outside retained history was rejected: %v", err)
	}
	other, err := service.Register(ctx, &CreateUserRequest{Username: "history-other", Email: "history-other@example.test", Password: "other-initial"})
	if err != nil || other.ID == first.ID {
		t.Fatalf("independent account password registration = (%+v, %v)", other, err)
	}
	if _, err := service.Update(ctx, other.ID, &UpdateUserRequest{Password: "fourth-password"}); err != nil {
		t.Fatalf("another account's history blocked this account: %v", err)
	}
	var historyCount int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM password_history WHERE account_kind = 'user' AND account_id = ?`, first.ID).Scan(&historyCount); err != nil {
		t.Fatal(err)
	}
	if historyCount != 2 {
		t.Fatalf("retained password history count = %d, want 2", historyCount)
	}
}

func TestRepositoryRejectsPasswordHashMutationOutsidePasswordService(t *testing.T) {
	ctx := context.Background()
	service, _ := newUserServiceTest(t)
	created, err := service.Register(ctx, &CreateUserRequest{Username: "repo-password-owner", Email: "repo-password-owner@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	created.PasswordHash = "untracked-password-hash"
	if err := service.repo.Update(ctx, created); err == nil {
		t.Fatal("repository accepted a password hash change outside the password service")
	}
}
