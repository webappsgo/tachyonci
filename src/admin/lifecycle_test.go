package admin

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestAdministratorLifecycleRevokesCredentialsAndProtectsPrimary(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	service := NewService(db, users.NewService(db), NewSetupTokenStore(adminTempDir(t)))
	primary := &Account{Username: "primary-lifecycle", PasswordHash: "hash", Role: "superadmin", Enabled: true}
	secondary := &Account{Username: "secondary-lifecycle", PasswordHash: "hash", Role: "admin", Enabled: true}
	if err := service.repo.Create(ctx, primary); err != nil {
		t.Fatal(err)
	}
	if err := service.repo.Create(ctx, secondary); err != nil {
		t.Fatal(err)
	}
	issued, err := service.CreateAPIToken(ctx, secondary.ID, "lifecycle", "read", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Unix()
	if _, err := db.Exec(ctx, "INSERT INTO admin_sessions (id, token_hash, admin_id, created_at, expires_at, last_active) VALUES (?, ?, ?, ?, ?, ?)", "lifecycle-session", "lifecycle-session-hash", secondary.ID, now, now+3600, now); err != nil {
		t.Fatal(err)
	}
	result, err := service.ChangeAccountStatus(ctx, primary.ID, secondary.Username, "disabled")
	if err != nil || result.Status != "disabled" || !result.Changed || result.ActiveSessionsRevoked != 1 {
		t.Fatalf("disable result = %+v, %v", result, err)
	}
	if _, err := service.AuthenticateAPIToken(ctx, issued.Token); err == nil {
		t.Fatal("disabled administrator token remained valid")
	}
	account, err := service.GetByUsername(ctx, secondary.Username)
	if err != nil || account.Enabled {
		t.Fatalf("disabled account = %+v, %v", account, err)
	}
	if _, err := service.ChangeAccountStatus(ctx, secondary.ID, primary.Username, "disabled"); err != ErrAdminActorInactive {
		t.Fatalf("inactive administrator lifecycle request error = %v", err)
	}
	result, err = service.ChangeAccountStatus(ctx, primary.ID, secondary.Username, "active")
	if err != nil || result.Status != "active" || !result.Changed {
		t.Fatalf("enable result = %+v, %v", result, err)
	}
	if _, err := service.AuthenticateAPIToken(ctx, issued.Token); err == nil {
		t.Fatal("enabling restored a revoked administrator token")
	}
	result, err = service.ChangeAccountStatus(ctx, primary.ID, secondary.Username, "active")
	if err != nil || result.Changed {
		t.Fatalf("idempotent enable result = %+v, %v", result, err)
	}
	if _, _, _, err := service.repo.DeleteAccount(ctx, primary.ID, primary.Username); err != ErrPrimaryAdmin {
		t.Fatalf("deleting the primary administrator error = %v", err)
	}
	deletedName, changed, err := service.DeleteAccount(ctx, primary.ID, secondary.Username)
	if err != nil || deletedName != secondary.Username || !changed {
		t.Fatalf("delete result = %q, %t, %v", deletedName, changed, err)
	}
	if _, err := service.GetByUsername(ctx, secondary.Username); err == nil {
		t.Fatal("deleted administrator remains in the account table")
	}
}
