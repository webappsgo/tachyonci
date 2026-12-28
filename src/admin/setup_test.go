package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
)

func adminTempDir(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.TempDir(), paths.ProjectOrg)
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, paths.InternalName+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestSetupTokenIsHashedDisplayedOnceAndInvalidated(t *testing.T) {
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	token, created, err := tokenStore.Ensure(0)
	if err != nil || !created || len(token) != 32 {
		t.Fatalf("Ensure() = (%q, %t, %v), want a new 32-character token", token, created, err)
	}
	content, err := os.ReadFile(filepath.Join(filepath.Dir(tokenStore.path), setupTokenFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(content), token) || len(strings.TrimSpace(string(content))) != 64 {
		t.Fatal("setup token file must contain only the SHA-256 hash")
	}
	if info, err := os.Stat(tokenStore.path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("setup token file mode = %v, error = %v; want 0600", info, err)
	}
	if got, created, err := tokenStore.Ensure(0); err != nil || created || got != "" {
		t.Fatalf("second Ensure() = (%q, %t, %v), want existing secret not to be shown", got, created, err)
	}
	if !tokenStore.Verify(token) || tokenStore.Verify("wrong-token") {
		t.Fatal("setup token verification accepted the wrong value or rejected the correct value")
	}
	if err := tokenStore.Invalidate(); err != nil {
		t.Fatal(err)
	}
	if tokenStore.Verify(token) {
		t.Fatal("invalidated setup token remained valid")
	}
}

func TestSetupTokenRotationReplacesHashAndInvalidatesPreviousToken(t *testing.T) {
	configDir := adminTempDir(t)
	tokenStore := NewSetupTokenStore(configDir)
	previous, created, err := tokenStore.Ensure(0)
	if err != nil || !created {
		t.Fatalf("Ensure(0) = (%q, %t, %v), want a new token", previous, created, err)
	}
	rotated, err := tokenStore.Rotate()
	if err != nil {
		t.Fatalf("Rotate() error = %v", err)
	}
	if rotated == previous || tokenStore.Verify(previous) || !tokenStore.Verify(rotated) {
		t.Fatal("rotation did not atomically replace the pending setup credential")
	}
	if info, err := os.Stat(tokenStore.path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("rotated token file mode = %v, error = %v; want 0600", info, err)
	}
	entries, err := os.ReadDir(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != setupTokenFile {
		t.Fatalf("rotation left unexpected temporary files: %v", entries)
	}
}

func TestEnsureRemovesStraySetupTokenAfterAdminExists(t *testing.T) {
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	token, created, err := tokenStore.Ensure(0)
	if err != nil || !created {
		t.Fatalf("Ensure(0) = (%q, %t, %v), want a new token", token, created, err)
	}
	if _, created, err := tokenStore.Ensure(1); err != nil || created {
		t.Fatalf("Ensure(1) = (%q, %t, %v), want no token after setup", token, created, err)
	}
	if tokenStore.Present() || tokenStore.Verify(token) {
		t.Fatal("setup-token file or credential remained after an administrator existed")
	}
}

func TestPrimaryAdminSetupKeepsTokenUntilWizardCompletion(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	passwordService := users.NewService(db)
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	token, created, err := tokenStore.Ensure(0)
	if err != nil || !created {
		t.Fatalf("Ensure() = (%q, %t, %v)", token, created, err)
	}
	service := NewService(db, passwordService, tokenStore)
	account, err := service.CreatePrimary(ctx, token, CreateRequest{Username: "steward", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatalf("CreatePrimary() error = %v", err)
	}
	if account.Role != "superadmin" || account.PasswordHash == "correct-horse-battery" {
		t.Fatalf("primary account = %+v", account)
	}
	if !strings.HasPrefix(account.SetupAPIToken, "adm_") || len(account.SetupAPIToken) != 36 {
		t.Fatalf("initial API token = %q, want a one-time adm_ token", account.SetupAPIToken)
	}
	apiAccount, err := service.AuthenticateAPIToken(ctx, account.SetupAPIToken)
	if err != nil || apiAccount.ID != account.ID {
		t.Fatalf("AuthenticateAPIToken() = (%+v, %v), want primary account", apiAccount, err)
	}
	var storedHash string
	if err := db.QueryRow(ctx, `SELECT token_hash FROM tokens WHERE owner_type = 'admin' AND owner_id = ?`, account.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash == account.SetupAPIToken || len(storedHash) != 64 {
		t.Fatal("administrator API token must be stored only as a SHA-256 hash")
	}
	agentToken := "adm_" + strings.Repeat("A", 32)
	agentHash := sha256.Sum256([]byte(agentToken))
	if _, err := db.Exec(ctx, `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope, agent_id) VALUES ('admin', ?, 'agent:test', ?, 'adm_AAAA', 'agent', 'agent-test')`, account.ID, hex.EncodeToString(agentHash[:])); err != nil {
		t.Fatalf("store scoped agent token: %v", err)
	}
	if _, err := service.AuthenticateAPIToken(ctx, agentToken); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("agent-scoped token authenticated as an administrator account: %v", err)
	}
	loggedIn, err := service.Login(ctx, "steward", "correct-horse-battery")
	if err != nil || loggedIn.ID != account.ID {
		t.Fatalf("Login() = (%+v, %v)", loggedIn, err)
	}
	if _, err := service.Login(ctx, "steward", "wrong-password"); err != ErrInvalidCredentials {
		t.Fatalf("Login(wrong password) error = %v", err)
	}
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := service.Login(ctx, "steward", "wrong-password"); err != ErrInvalidCredentials {
			t.Fatalf("Login() attempt %d error = %v, want invalid credentials", attempt+2, err)
		}
	}
	if _, err := service.Login(ctx, "steward", "wrong-password"); !errors.Is(err, ErrLoginLocked) {
		t.Fatalf("fifth failed Login() error = %v, want lockout", err)
	}
	if _, err := service.Login(ctx, "steward", "correct-horse-battery"); !errors.Is(err, ErrLoginLocked) {
		t.Fatalf("Login() during lockout error = %v, want lockout", err)
	}
	if !service.VerifySetupToken(token) {
		t.Fatal("setup token was invalidated before wizard completion")
	}
	if required, err := service.SetupRequired(ctx); err != nil || !required {
		t.Fatalf("SetupRequired() before completion = (%t, %v), want true", required, err)
	}
	if _, err := service.CreatePrimary(ctx, token, CreateRequest{Username: "second-admin", Password: "another-valid-password"}); err != ErrSetupUnavailable {
		t.Fatalf("second CreatePrimary() error = %v, want setup unavailable", err)
	}
	if err := service.CompleteSetup(ctx); err != nil {
		t.Fatalf("CompleteSetup() error = %v", err)
	}
	if service.VerifySetupToken(token) {
		t.Fatal("setup token remained valid after wizard completion")
	}
	if required, err := service.SetupRequired(ctx); err != nil || required {
		t.Fatalf("SetupRequired() after completion = (%t, %v), want false", required, err)
	}
	regular, err := passwordService.Register(ctx, &users.CreateUserRequest{Username: "regular", Email: "regular@example.test", Password: "correct-horse-battery"})
	if err != nil || regular.IsAdmin {
		t.Fatalf("regular registration = (%+v, %v), want non-admin account", regular, err)
	}
	count, err := service.Count(ctx)
	if err != nil || count != 1 {
		t.Fatalf("admin count = (%d, %v), want one", count, err)
	}
}

func TestAdminProfileUpdatesRequireCurrentPassword(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	token, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(db, users.NewService(db), tokenStore)
	account, err := service.CreatePrimary(ctx, token, CreateRequest{Username: "profile-admin", Password: "correct-horse-battery", Email: "old@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.UpdateEmail(ctx, account.ID, "wrong-password", "new@example.test"); err != ErrInvalidCredentials {
		t.Fatalf("UpdateEmail(wrong password) error = %v, want ErrInvalidCredentials", err)
	}
	if err := service.UpdateEmail(ctx, account.ID, "correct-horse-battery", "new@example.test"); err != nil {
		t.Fatal(err)
	}
	if err := service.ChangePassword(ctx, account.ID, "correct-horse-battery", "new-valid-password"); err != nil {
		t.Fatal(err)
	}
	updated, err := service.GetByID(ctx, account.ID)
	if err != nil || updated.Email != "new@example.test" {
		t.Fatalf("GetByID() = (%+v, %v), want updated email", updated, err)
	}
	if _, err := service.Login(ctx, "profile-admin", "correct-horse-battery"); err != ErrInvalidCredentials {
		t.Fatalf("Login(old password) error = %v, want ErrInvalidCredentials", err)
	}
	if _, err := service.Login(ctx, "profile-admin", "new-valid-password"); err != nil {
		t.Fatalf("Login(new password) error = %v", err)
	}
}

func TestPrimaryAdminUsernameCannotCollideWithAdminRoutes(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tokenStore := NewSetupTokenStore(adminTempDir(t))
	token, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(db, users.NewService(db), tokenStore)
	for _, username := range []string{"administrator", "settings", "backup", "security", "bad/name"} {
		if _, err := service.CreatePrimary(ctx, token, CreateRequest{Username: username, Password: "correct-horse-battery"}); err == nil {
			t.Errorf("CreatePrimary(username=%q) unexpectedly succeeded", username)
		}
	}
	count, err := service.Count(ctx)
	if err != nil || count != 0 {
		t.Fatalf("admin count = %d, error = %v; rejected usernames must not create accounts", count, err)
	}
}
