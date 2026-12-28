package server

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestFlushTokenUsageCommitsOneUsersStoreTransaction(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	secrets, _, err := db.InitializeGeneratedAppSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	userService := users.NewService(db)
	userAccount, err := userService.Register(ctx, &users.CreateUserRequest{Username: "flush-user", Email: "flush-user@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	userToken, err := userService.CreateAPIToken(ctx, userAccount.ID, users.CreateAPITokenRequest{Name: "flush", Scope: "read"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := userService.ResolveAPIToken(ctx, userToken.Token); err != nil {
		t.Fatal(err)
	}

	tokenStore := admin.NewSetupTokenStore(t.TempDir())
	setupToken, _, err := tokenStore.Ensure(0)
	if err != nil {
		t.Fatal(err)
	}
	adminService := admin.NewService(db, userService, tokenStore)
	adminAccount, err := adminService.CreatePrimary(ctx, setupToken, admin.CreateRequest{Username: "flush-admin", Password: "long-valid-password"})
	if err != nil {
		t.Fatal(err)
	}
	adminToken, err := adminService.CreateAPIToken(ctx, adminAccount.ID, "flush", "read", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := adminService.AuthenticateAPITokenWithScope(ctx, adminToken.Token); err != nil {
		t.Fatal(err)
	}

	userAuth, err := users.NewAuthManager(strings.Repeat("u", users.MinJWTSecretLength))
	if err != nil {
		t.Fatal(err)
	}
	userAuth.SetSessionDatabase(db)
	userAuth.SetCookieSigningKey(secrets["cookie_signing_key"])
	userAuth.SetSessionLifetime(24*time.Hour, time.Hour, true)
	userSession, err := userAuth.GenerateToken(userAccount)
	if err != nil {
		t.Fatal(err)
	}
	userClaims, err := userAuth.ValidateToken(userSession)
	if err != nil {
		t.Fatal(err)
	}
	oldUserActivity := time.Now().UTC().Unix() - 120
	if _, err := db.Exec(ctx, `UPDATE user_sessions SET last_active=? WHERE id=?`, oldUserActivity, userClaims.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := userAuth.ValidateTokenForRequest(userSession, "GET"); err != nil {
		t.Fatal(err)
	}

	adminSessions, err := admin.NewSessionManager(strings.Repeat("a", 32))
	if err != nil {
		t.Fatal(err)
	}
	adminSessions.SetDatabase(db)
	adminSessions.SetCookieSigningKey(secrets["cookie_signing_key"])
	adminSessions.SetSessionLifetime(24*time.Hour, time.Hour, true)
	adminSession, err := adminSessions.Generate(adminAccount)
	if err != nil {
		t.Fatal(err)
	}
	adminClaims, err := adminSessions.Validate(adminSession)
	if err != nil {
		t.Fatal(err)
	}
	oldAdminActivity := time.Now().UTC().Unix() - 120
	if _, err := db.Exec(ctx, `UPDATE admin_sessions SET last_active=? WHERE id=?`, oldAdminActivity, adminClaims.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := adminSessions.ValidateForRequest(adminSession, "GET"); err != nil {
		t.Fatal(err)
	}

	if err := db.WriteForTable(ctx, "admin_sessions", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TRIGGER reject_hot_counter_flush BEFORE UPDATE OF last_active ON admin_sessions BEGIN SELECT RAISE(ABORT, 'activity write blocked'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	server := &Server{db: db, userService: userService, adminService: adminService, authManager: userAuth, adminSessions: adminSessions}
	if err := server.flushTokenUsage(ctx); err == nil {
		t.Fatal("flush succeeded despite administrator session write failure")
	}
	var userLastUsed, adminLastUsed sql.NullInt64
	if err := db.QueryRow(ctx, `SELECT last_used_at FROM tokens WHERE id=?`, userToken.ID).Scan(&userLastUsed); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT last_used_at FROM tokens WHERE id=?`, adminToken.ID).Scan(&adminLastUsed); err != nil {
		t.Fatal(err)
	}
	if userLastUsed.Valid || adminLastUsed.Valid {
		t.Fatalf("failed flush partially committed token activity: user=%v admin=%v", userLastUsed, adminLastUsed)
	}
	var gotUserActivity, gotAdminActivity int64
	if err := db.QueryRow(ctx, `SELECT last_active FROM user_sessions WHERE id=?`, userClaims.ID).Scan(&gotUserActivity); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT last_active FROM admin_sessions WHERE id=?`, adminClaims.ID).Scan(&gotAdminActivity); err != nil {
		t.Fatal(err)
	}
	if gotUserActivity != oldUserActivity || gotAdminActivity != oldAdminActivity {
		t.Fatalf("failed flush partially committed session activity: user=%d admin=%d", gotUserActivity, gotAdminActivity)
	}
	if _, err := db.Exec(ctx, `DROP TRIGGER reject_hot_counter_flush`); err != nil {
		t.Fatal(err)
	}
	if err := server.flushTokenUsage(ctx); err != nil {
		t.Fatalf("flush retained token and session activity after recovery: %v", err)
	}
	if err := db.QueryRow(ctx, `SELECT last_used_at FROM tokens WHERE id=?`, userToken.ID).Scan(&userLastUsed); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT last_used_at FROM tokens WHERE id=?`, adminToken.ID).Scan(&adminLastUsed); err != nil {
		t.Fatal(err)
	}
	if !userLastUsed.Valid || !adminLastUsed.Valid {
		t.Fatalf("recovered flush omitted token activity: user=%v admin=%v", userLastUsed, adminLastUsed)
	}
	if err := db.QueryRow(ctx, `SELECT last_active FROM user_sessions WHERE id=?`, userClaims.ID).Scan(&gotUserActivity); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT last_active FROM admin_sessions WHERE id=?`, adminClaims.ID).Scan(&gotAdminActivity); err != nil {
		t.Fatal(err)
	}
	if gotUserActivity <= oldUserActivity || gotAdminActivity <= oldAdminActivity {
		t.Fatalf("recovered flush omitted session activity: user=%d admin=%d", gotUserActivity, gotAdminActivity)
	}
}
