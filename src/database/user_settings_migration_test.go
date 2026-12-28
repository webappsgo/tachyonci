package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemoteUserSettingsMigrationUsesAliasedPrefixedTables(t *testing.T) {
	for _, dialect := range []string{"postgres", "mysql", "mssql"} {
		t.Run(dialect, func(t *testing.T) {
			for _, statement := range userSettingsMigrationStatements(dialect) {
				resolved, err := resolveUserSettingsMigrationStatement(dialect, statement)
				if err != nil {
					t.Fatalf("resolve migration tables: %v", err)
				}
				if strings.Contains(resolved, "users.id") || !strings.Contains(resolved, "user_row.id") {
					t.Fatalf("resolved migration has invalid target reference: %s", resolved)
				}
				if !strings.Contains(resolved, "usr_users") || !strings.Contains(resolved, "usr_user_") {
					t.Fatalf("migration tables are not ownership-prefixed: %s", resolved)
				}
			}
		})
	}
}

func TestSQLiteUserSettingsMigrationCopiesLegacyProfileAndVisibility(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy-user-settings.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, statement := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, email TEXT NOT NULL, password_hash TEXT NOT NULL, api_token_hash TEXT, is_admin INTEGER NOT NULL DEFAULT 0, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE user_public_profiles (user_id INTEGER PRIMARY KEY, display_name TEXT NOT NULL DEFAULT '', bio TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '', website TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE user_profile_visibility (user_id INTEGER PRIMARY KEY, visibility TEXT NOT NULL DEFAULT 'public', updated_at INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO users (id, username, email, password_hash) VALUES (7, 'legacy-user', 'legacy@example.test', 'hash')`,
		`INSERT INTO user_public_profiles (user_id, display_name, bio, location, website) VALUES (7, 'Legacy Name', 'Legacy bio', 'Legacy place', 'https://legacy.example.test')`,
		`INSERT INTO user_profile_visibility (user_id, visibility) VALUES (7, 'private')`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatalf("prepare legacy database: %v", err)
		}
	}
	if err := (&SQLiteDriver{}).Migrate(ctx, db); err != nil {
		t.Fatalf("migrate legacy database: %v", err)
	}
	var displayName, bio, location, website, visibility string
	if err := db.QueryRowContext(ctx, `SELECT display_name, bio, location, website, visibility FROM users WHERE id = 7`).Scan(&displayName, &bio, &location, &website, &visibility); err != nil {
		t.Fatal(err)
	}
	if displayName != "Legacy Name" || bio != "Legacy bio" || location != "Legacy place" || website != "https://legacy.example.test" || visibility != "private" {
		t.Fatalf("migrated settings = (%q, %q, %q, %q, %q)", displayName, bio, location, website, visibility)
	}
}

func TestSQLiteUserSettingsMigrationCopiesLegacyNotificationPreferences(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy-notifications.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, statement := range []string{
		`CREATE TABLE user_preferences (user_id INTEGER PRIMARY KEY)`,
		`CREATE TABLE user_notification_preferences (user_id INTEGER PRIMARY KEY, preferences TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
		`INSERT INTO user_notification_preferences (user_id, preferences) VALUES (7, '{"notifications":{"webui":{"profile_updated":false}}}')`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatalf("prepare legacy notification database: %v", err)
		}
	}
	if err := migrateUserSettingsDialect(ctx, db, "sqlite"); err != nil {
		t.Fatalf("migrate legacy notification preferences: %v", err)
	}
	var encoded string
	if err := db.QueryRowContext(ctx, `SELECT notifications FROM user_preferences WHERE user_id = 7`).Scan(&encoded); err != nil {
		t.Fatal(err)
	}
	if encoded != `{"notifications":{"webui":{"profile_updated":false}}}` {
		t.Fatalf("migrated notification preferences = %s", encoded)
	}
}
