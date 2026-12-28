package user

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func newAccountSettingsSplitStoreTest(t *testing.T) (context.Context, *database.Database, *Service, int) {
	t.Helper()
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	service := NewService(db)
	account, err := service.Register(ctx, &CreateUserRequest{
		Username: "settings-split-store", Email: "settings-split-store@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	return ctx, db, service, account.ID
}

func TestUpdateAccountSettingsWritesUsersStore(t *testing.T) {
	ctx, _, service, userID := newAccountSettingsSplitStoreTest(t)
	displayName, bio, location, website, timezone := "Updated Name", "Updated bio", "Updated location", "https://profile.example.test", "America/New_York"
	settings, err := service.UpdateAccountSettings(ctx, userID, AccountSettingsPatch{
		DisplayName: &displayName, Bio: &bio, Location: &location, Website: &website, Timezone: &timezone,
	})
	if err != nil {
		t.Fatalf("update account settings in users store: %v", err)
	}
	if settings.DisplayName == nil || *settings.DisplayName != displayName || settings.Bio == nil || *settings.Bio != bio ||
		settings.Location == nil || *settings.Location != location || settings.Website == nil || *settings.Website != website ||
		settings.Timezone == nil || *settings.Timezone != timezone {
		t.Fatalf("account settings = %+v, want updated values", settings)
	}
	profile, err := service.GetPublicProfile(ctx, userID)
	if err != nil {
		t.Fatalf("read public profile from users row: %v", err)
	}
	if profile.DisplayName != displayName || profile.Bio != bio || profile.Location != location || profile.Website != website {
		t.Fatalf("public profile = (%q, %q, %q, %q), want account settings values", profile.DisplayName, profile.Bio, profile.Location, profile.Website)
	}
}

func TestUserPreferencesUseUsersStore(t *testing.T) {
	ctx, _, service, userID := newAccountSettingsSplitStoreTest(t)
	settings, err := service.GetSettings(ctx, userID)
	if err != nil {
		t.Fatalf("create and read user preferences in users store: %v", err)
	}
	if settings.Visibility != "public" || settings.Theme != "dark" {
		t.Fatalf("default user settings = %+v, want users-store defaults", settings)
	}
	showEmail := true
	theme := "light"
	updated, err := service.UpdateSettings(ctx, userID, UserSettingsPatch{ShowEmail: &showEmail, Theme: &theme})
	if err != nil {
		t.Fatalf("update user preferences in users store: %v", err)
	}
	if !updated.ShowEmail || updated.Theme != theme || updated.Visibility != "public" {
		t.Fatalf("updated user settings = %+v, want show_email=true and theme=%q", updated, theme)
	}
}

func TestUpdateAccountSettingsKeepsCanonicalRowUnchangedWhenWriteFails(t *testing.T) {
	ctx, db, service, userID := newAccountSettingsSplitStoreTest(t)
	if err := db.WriteForTable(ctx, "users", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TRIGGER reject_user_profile_update BEFORE UPDATE OF display_name ON users BEGIN SELECT RAISE(ABORT, 'profile update rejected'); END`)
		return err
	}); err != nil {
		t.Fatalf("create canonical profile failure trigger: %v", err)
	}
	displayName := "Must Roll Back"
	if _, err := service.UpdateAccountSettings(ctx, userID, AccountSettingsPatch{DisplayName: &displayName}); err == nil || !strings.Contains(err.Error(), "update account settings") {
		t.Fatalf("UpdateAccountSettings() error = %v, want the canonical user-row write error", err)
	}
	settings, err := service.GetAccountSettings(ctx, userID)
	if err != nil {
		t.Fatalf("read account settings after rollback: %v", err)
	}
	if settings.DisplayName != nil && *settings.DisplayName != "" {
		t.Fatalf("account display name = %q after profile-write failure, want the original empty value", *settings.DisplayName)
	}
}
