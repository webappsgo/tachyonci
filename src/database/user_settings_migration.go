package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

func migrateUserSettings(ctx context.Context, db schemaDB) error {
	return migrateUserSettingsDialect(ctx, db, "sqlite")
}

func migrateUserSettingsDialect(ctx context.Context, db schemaDB, dialect string) error {
	if err := ensureUserPreferenceNotificationsColumn(ctx, db, dialect); err != nil {
		return fmt.Errorf("ensure user notification preference storage: %w", err)
	}
	sourceExists := make(map[string]bool)
	for _, table := range []string{"user_public_profiles", "user_profile_visibility", "user_notification_preferences"} {
		physical, err := legacyUserSettingsTableName(dialect, table)
		if err != nil {
			return fmt.Errorf("resolve legacy settings table %s: %w", table, err)
		}
		_, exists, err := mfaTableColumns(ctx, db, dialect, physical)
		if err != nil {
			return fmt.Errorf("inspect legacy settings table %s: %w", table, err)
		}
		sourceExists[table] = exists
	}
	statements := userSettingsMigrationStatements(dialect)
	for _, statement := range statements {
		if strings.Contains(statement, "user_public_profiles") && !sourceExists["user_public_profiles"] {
			continue
		}
		if strings.Contains(statement, "user_profile_visibility") && !sourceExists["user_profile_visibility"] {
			continue
		}
		statement, err := resolveUserSettingsMigrationStatement(dialect, statement)
		if err != nil {
			return fmt.Errorf("resolve user settings table names: %w", err)
		}
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("copy settings from legacy profile tables: %w", err)
		}
	}
	if sourceExists["user_notification_preferences"] {
		for _, rawStatement := range legacyUserNotificationPreferencesMigrationStatements(dialect) {
			statement, err := resolveUserSettingsMigrationStatement(dialect, rawStatement)
			if err != nil {
				return fmt.Errorf("resolve legacy notification preferences tables: %w", err)
			}
			if _, err := db.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("copy legacy notification preferences: %w", err)
			}
		}
	}
	return nil
}

func legacyUserSettingsTableName(dialect, table string) (string, error) {
	switch dialect {
	case "sqlite", "libsql", "turso":
		return table, nil
	case "postgres", "postgresql", "mysql", "mariadb":
		return "usr_" + table, nil
	case "mssql", "sqlserver":
		return "usr_" + table, nil
	default:
		return "", fmt.Errorf("unsupported database dialect %q", dialect)
	}
}

func resolveUserSettingsMigrationStatement(dialect, statement string) (string, error) {
	if dialect == "sqlite" || dialect == "libsql" || dialect == "turso" {
		return statement, nil
	}
	for _, table := range []string{"user_public_profiles", "user_profile_visibility", "user_notification_preferences"} {
		physical, err := legacyUserSettingsTableName(dialect, table)
		if err != nil {
			return "", err
		}
		if dialect == "mssql" || dialect == "sqlserver" {
			physical = "dbo." + physical
		}
		statement = strings.ReplaceAll(statement, table, physical)
	}
	users, err := ResolveTableName(dialect, "users")
	if err != nil {
		return "", err
	}
	statement = strings.ReplaceAll(statement, "users", users)
	return statement, nil
}

func ensureUserPreferenceNotificationsColumn(ctx context.Context, db schemaDB, dialect string) error {
	table, err := ResolveTableName(dialect, "user_preferences")
	if err != nil {
		return err
	}
	columns, exists, err := mfaTableColumns(ctx, db, dialect, table)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("user preferences table %s is unavailable", table)
	}
	if columns["notifications"] {
		return nil
	}
	statement := ""
	switch dialect {
	case "sqlite":
		target := "user_preferences"
		if sqliteDB, ok := db.(*sql.DB); ok {
			attached, attachErr := SQLiteUsersDatabaseAttached(ctx, sqliteDB)
			if attachErr != nil {
				return attachErr
			}
			if attached {
				target = "users.user_preferences"
			}
		}
		statement = "ALTER TABLE " + target + " ADD COLUMN notifications TEXT NOT NULL DEFAULT '{}'"
	case "postgres":
		statement = "ALTER TABLE " + table + " ADD COLUMN IF NOT EXISTS notifications TEXT NOT NULL DEFAULT '{}'"
	case "mysql":
		statement = "ALTER TABLE " + table + " ADD COLUMN notifications TEXT NOT NULL DEFAULT '{}'"
	case "mssql", "sqlserver":
		statement = "IF COL_LENGTH(N'" + table + "', N'notifications') IS NULL ALTER TABLE " + table + " ADD [notifications] NVARCHAR(MAX) NOT NULL CONSTRAINT DF_usr_user_preferences_notifications DEFAULT N'{}'"
	default:
		return fmt.Errorf("unsupported database dialect %q", dialect)
	}
	if _, err := db.ExecContext(ctx, statement); err != nil {
		return fmt.Errorf("add notifications column: %w", err)
	}
	return nil
}

func legacyUserNotificationPreferencesMigrationStatements(dialect string) []string {
	if dialect == "mssql" || dialect == "sqlserver" {
		return []string{
			"INSERT INTO user_preferences (user_id, notifications) SELECT legacy.user_id, legacy.preferences FROM user_notification_preferences AS legacy WHERE NOT EXISTS (SELECT 1 FROM user_preferences AS existing WHERE existing.user_id = legacy.user_id)",
			"UPDATE user_row SET notifications = (SELECT preferences FROM user_notification_preferences WHERE user_id = user_row.user_id) FROM user_preferences AS user_row WHERE CONVERT(NVARCHAR(MAX), user_row.notifications) = N'{}' AND EXISTS (SELECT 1 FROM user_notification_preferences WHERE user_id = user_row.user_id)",
		}
	}
	return []string{
		"INSERT INTO user_preferences (user_id, notifications) SELECT legacy.user_id, legacy.preferences FROM user_notification_preferences AS legacy WHERE NOT EXISTS (SELECT 1 FROM user_preferences AS existing WHERE existing.user_id = legacy.user_id)",
		"UPDATE user_preferences AS user_row SET notifications = (SELECT preferences FROM user_notification_preferences WHERE user_id = user_row.user_id) WHERE notifications = '{}' AND EXISTS (SELECT 1 FROM user_notification_preferences WHERE user_id = user_row.user_id)",
	}
}

func userSettingsMigrationStatements(dialect string) []string {
	fields := []struct {
		name       string
		condition  string
		source     string
		expression string
	}{
		{"display_name", "display_name IS NULL", "user_public_profiles", `SELECT NULLIF(display_name, '') FROM user_public_profiles WHERE user_id = user_row.id`},
		{"bio", "bio IS NULL", "user_public_profiles", `SELECT NULLIF(bio, '') FROM user_public_profiles WHERE user_id = user_row.id`},
		{"location", "location IS NULL", "user_public_profiles", `SELECT NULLIF(location, '') FROM user_public_profiles WHERE user_id = user_row.id`},
		{"website", "website IS NULL", "user_public_profiles", `SELECT NULLIF(website, '') FROM user_public_profiles WHERE user_id = user_row.id`},
		{"visibility", "visibility = 'public'", "user_profile_visibility", `SELECT visibility FROM user_profile_visibility WHERE user_id = user_row.id`},
	}
	statements := make([]string, 0, len(fields))
	for _, field := range fields {
		update := fmt.Sprintf("UPDATE users AS user_row SET %s = (%s)", field.name, field.expression)
		from := ""
		if dialect == "mssql" {
			update = fmt.Sprintf("UPDATE user_row SET %s = (%s)", field.name, field.expression)
			from = " FROM users AS user_row"
		}
		statement := update + from + " WHERE " + field.condition + " AND EXISTS (SELECT 1 FROM " + field.source + " WHERE user_id = user_row.id"
		if field.name == "visibility" {
			statement += " AND visibility = 'private'"
		}
		statement += ")"
		statements = append(statements, statement)
	}
	return statements
}
