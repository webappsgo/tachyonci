package admin

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestAdministratorTokenLifecycleStoresOnlyHashAndScopesOwner(t *testing.T) {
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
	account := &Account{Username: "operator", PasswordHash: "hash", Role: "superadmin", Enabled: true}
	if err := service.repo.Create(ctx, account); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	tooFar := time.Now().Add(366 * 24 * time.Hour)
	if _, err := service.CreateAPIToken(ctx, account.ID, "too-long", "read", &tooFar); err == nil {
		t.Fatal("CreateAPIToken accepted an expiration beyond the 365-day maximum")
	}
	created, err := service.CreateAPIToken(ctx, account.ID, "deployment", "read", &expires)
	if err != nil {
		t.Fatal(err)
	}
	if len(created.Token) != 36 || created.Token[:4] != "adm_" || created.Scope != "read" {
		t.Fatalf("created token metadata = %+v", created)
	}
	digest := sha256.Sum256([]byte(created.Token))
	var storedHash string
	if err := db.QueryRow(ctx, "SELECT token_hash FROM tokens WHERE id = ?", created.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != hex.EncodeToString(digest[:]) || storedHash == created.Token {
		t.Fatal("administrator token was not stored as a SHA-256 hash")
	}
	if _, _, err := service.AuthenticateAPITokenWithScope(ctx, created.Token); err != nil {
		t.Fatal(err)
	}
	var lastUsed sql.NullInt64
	if err := db.QueryRow(ctx, "SELECT last_used_at FROM tokens WHERE id = ?", created.ID).Scan(&lastUsed); err != nil {
		t.Fatal(err)
	}
	if lastUsed.Valid {
		t.Fatalf("administrator token last_used_at persisted during request: %d", lastUsed.Int64)
	}
	if err := service.FlushAPITokenLastUsed(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, "SELECT last_used_at FROM tokens WHERE id = ?", created.ID).Scan(&lastUsed); err != nil {
		t.Fatal(err)
	}
	if !lastUsed.Valid || lastUsed.Int64 == 0 {
		t.Fatalf("administrator token last_used_at after flush = %v, want timestamp", lastUsed)
	}
	listed, err := service.ListAPITokens(ctx, account.ID)
	if err != nil || len(listed) != 1 || listed[0].Token != "" || listed[0].ID != created.ID || listed[0].ExpiresAt == nil {
		t.Fatalf("listed tokens = %+v, error = %v", listed, err)
	}
	if err := service.RevokeAPIToken(ctx, account.ID, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AuthenticateAPIToken(ctx, created.Token); err == nil {
		t.Fatal("revoked administrator token remained valid")
	}
	created, err = service.CreateAPIToken(ctx, account.ID, "rotatable", "read-write", nil)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := service.RotateAPIToken(ctx, account.ID, created.ID)
	if err != nil || rotated.Token == "" || rotated.Token == created.Token || rotated.Name != created.Name || rotated.Scope != created.Scope {
		t.Fatalf("RotateAPIToken() = %+v, %v", rotated, err)
	}
	if _, err := service.AuthenticateAPIToken(ctx, created.Token); err == nil {
		t.Fatal("rotated administrator token remained valid")
	}
	if _, err := service.AuthenticateAPIToken(ctx, rotated.Token); err != nil {
		t.Fatalf("rotated token did not authenticate: %v", err)
	}
	userService := users.NewService(db)
	user, err := userService.Register(ctx, &users.CreateUserRequest{Username: "regular", Email: "regular@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	userToken, err := userService.CreateAPIToken(ctx, user.ID, users.CreateAPITokenRequest{Name: "ci", Scope: "read"})
	if err != nil {
		t.Fatal(err)
	}
	otherAdmin := &Account{Username: "another-operator", PasswordHash: "hash", Role: "superadmin", Enabled: true}
	if err := service.repo.Create(ctx, otherAdmin); err != nil {
		t.Fatal(err)
	}
	otherAdminToken, err := service.CreateAPIToken(ctx, otherAdmin.ID, "other", "read", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.RotateAPIToken(ctx, account.ID, userToken.ID); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("rotating a regular user's token returned %v, want ErrInvalidToken", err)
	}
	if err := service.RevokeAPIToken(ctx, account.ID, userToken.ID); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoking a regular user's token returned %v, want ErrInvalidToken", err)
	}
	if _, err := service.RotateAPIToken(ctx, account.ID, otherAdminToken.ID); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("rotating another administrator's token returned %v, want ErrInvalidToken", err)
	}
	if err := service.RevokeAPIToken(ctx, account.ID, otherAdminToken.ID); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoking another administrator's token returned %v, want ErrInvalidToken", err)
	}
	ownedTokens, err := service.ListAPITokens(ctx, account.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ownedTokens) != 1 || ownedTokens[0].ID != created.ID || ownedTokens[0].OwnerID != account.ID || ownedTokens[0].OwnerType != "admin" || ownedTokens[0].Token != "" {
		t.Fatalf("administrator token list crossed owner boundaries: %+v", ownedTokens)
	}
	if _, _, err := userService.ResolveAPIToken(ctx, userToken.Token); err != nil {
		t.Fatalf("administrator operation changed the user's token: %v", err)
	}
	if _, err := service.GetAPIToken(ctx, account.ID, otherAdminToken.ID); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("reading another administrator's token returned %v, want ErrInvalidToken", err)
	}
	if _, err := service.GetAPIToken(ctx, account.ID, userToken.ID); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("reading a regular user's token returned %v, want ErrInvalidToken", err)
	}
	if _, err := service.GetAPIToken(ctx, otherAdmin.ID, otherAdminToken.ID); err != nil {
		t.Fatalf("other administrator could not read their own token: %v", err)
	}
	if _, err := service.GetAPIToken(ctx, account.ID, rotated.ID); err != nil {
		t.Fatalf("administrator could not read their own rotated token: %v", err)
	}
	if strings.HasPrefix(userToken.Token, "adm_") {
		t.Fatal("regular user token used administrator prefix")
	}
}

func TestAdoptProfileAPITokenPreservesOnlyTheOwnedActiveCredential(t *testing.T) {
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
	account := &Account{Username: "profile-owner", PasswordHash: "hash", Role: "superadmin", Enabled: true}
	if err := service.repo.Create(ctx, account); err != nil {
		t.Fatal(err)
	}
	oldProfile, err := service.CreateAPIToken(ctx, account.ID, "profile", "global", nil)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	existing, err := service.CreateAPIToken(ctx, account.ID, "deployment", "read", &expires)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.AdoptProfileAPIToken(ctx, account.ID, "  "+existing.Token+"  "); err != nil {
		t.Fatalf("AdoptProfileAPIToken() error = %v", err)
	}
	profile, err := service.GetProfileAPIToken(ctx, account.ID)
	if err != nil || profile.ID != existing.ID || profile.Name != "profile" || profile.Scope != "read" || profile.ExpiresAt == nil || !profile.ExpiresAt.Equal(expires) {
		t.Fatalf("adopted profile metadata = %+v, error = %v", profile, err)
	}
	if _, _, err := service.AuthenticateAPITokenWithScope(ctx, existing.Token); err != nil {
		t.Fatalf("adopted token stopped authenticating: %v", err)
	}
	if _, err := service.GetAPIToken(ctx, account.ID, oldProfile.ID); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("previous profile token remains active: %v", err)
	}
	if err := service.AdoptProfileAPIToken(ctx, account.ID, "adm_invalid"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("invalid token adoption error = %v", err)
	}
}
