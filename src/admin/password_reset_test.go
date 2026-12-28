package admin

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestAdministratorPasswordResetTokenIsSingleUse(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	passwordService := users.NewService(db)
	store := NewSetupTokenStore(adminTempDir(t))
	setup, _, err := store.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(db, passwordService, store)
	passwordService.SetPasswordPolicy(users.PasswordPolicy{MinLength: 8, HistoryCount: 2})
	account, err := service.CreatePrimary(ctx, setup, CreateRequest{Username: "steward", Email: "admin@example.test", Password: "old-password-value"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := service.CreatePasswordResetToken(ctx, account.Email, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPasswordWithToken(ctx, token, "new-password-value"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Login(ctx, account.Username, "new-password-value"); err != nil {
		t.Fatalf("login with reset password: %v", err)
	}
	if err := service.ResetPasswordWithToken(ctx, token, "another-password-value"); err != ErrInvalidRecoveryToken {
		t.Fatalf("replay error = %v, want invalid recovery token", err)
	}
	reuseToken, err := service.CreatePasswordResetToken(ctx, account.Email, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPasswordWithToken(ctx, reuseToken, "old-password-value"); !errors.Is(err, users.ErrPasswordRecentlyUsed) {
		t.Fatalf("reset password reuse error = %v", err)
	}
	if err := service.ValidatePasswordResetToken(ctx, reuseToken); err != nil {
		t.Fatalf("reset token was consumed after reuse rejection: %v", err)
	}
	if err := service.ResetPasswordWithToken(ctx, reuseToken, "third-password-value"); err != nil {
		t.Fatalf("retry reset with new password: %v", err)
	}
}
