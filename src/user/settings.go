package user

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

// UserSettings is the account-scoped preference record for a regular user.
type UserSettings struct {
	Visibility   string `json:"visibility"`
	ShowEmail    bool   `json:"show_email"`
	Theme        string `json:"theme"`
	FontSize     string `json:"font_size"`
	ReduceMotion bool   `json:"reduce_motion"`
	DateFormat   string `json:"date_format"`
	TimeFormat   string `json:"time_format"`
}

// UserSettingsPatch contains only values explicitly supplied by the caller.
type UserSettingsPatch struct {
	Visibility   *string `json:"visibility"`
	ShowEmail    *bool   `json:"show_email"`
	Theme        *string `json:"theme"`
	FontSize     *string `json:"font_size"`
	ReduceMotion *bool   `json:"reduce_motion"`
	DateFormat   *string `json:"date_format"`
	TimeFormat   *string `json:"time_format"`
}

// GetSettings creates defaults on first access and returns the account record.
func (s *Service) GetSettings(ctx context.Context, userID int) (UserSettings, error) {
	if userID < 1 {
		return UserSettings{}, fmt.Errorf("invalid user id")
	}
	db := s.repo.db
	insert := `INSERT INTO user_preferences (user_id) VALUES (?) ON CONFLICT(user_id) DO NOTHING`
	if db.GetType() == "mysql" || db.GetType() == "mariadb" {
		insert = `INSERT IGNORE INTO user_preferences (user_id) VALUES (?)`
	} else if db.Dialect() == "sqlite" {
		insert = `INSERT OR IGNORE INTO user_preferences (user_id) VALUES (?)`
	} else if db.GetType() == "mssql" || db.GetType() == "sqlserver" {
		insert = `MERGE INTO user_preferences AS target USING (VALUES (?)) AS source (user_id) ON target.user_id = source.user_id WHEN NOT MATCHED THEN INSERT (user_id) VALUES (source.user_id);`
	}
	if err := db.WriteForTable(ctx, "user_preferences", func(tx *sql.Tx) error {
		if _, err := userTxExec(ctx, tx, db.GetType(), insert, userID); err != nil {
			return fmt.Errorf("create user settings defaults: %w", err)
		}
		return nil
	}); err != nil {
		return UserSettings{}, err
	}
	query, err := userTxSQL(db.GetType(), `SELECT show_email, theme, font_size, reduce_motion, date_format, time_format FROM user_preferences WHERE user_id = ?`)
	if err != nil {
		return UserSettings{}, err
	}
	var settings UserSettings
	visibilityQuery, err := userTxSQL(db.GetType(), `SELECT visibility FROM users WHERE id = ?`)
	if err != nil {
		return UserSettings{}, err
	}
	err = db.Read(ctx, func(read database.ReadQuerier) error {
		if err := read.QueryRow(query, userID).Scan(
			&settings.ShowEmail, &settings.Theme, &settings.FontSize,
			&settings.ReduceMotion, &settings.DateFormat, &settings.TimeFormat,
		); err != nil {
			return err
		}
		return read.QueryRow(visibilityQuery, userID).Scan(&settings.Visibility)
	})
	if err != nil {
		return UserSettings{}, fmt.Errorf("read user settings: %w", err)
	}
	return settings, nil
}

// UpdateSettings applies a validated partial update to one user's settings.
func (s *Service) UpdateSettings(ctx context.Context, userID int, patch UserSettingsPatch) (UserSettings, error) {
	settings, err := s.GetSettings(ctx, userID)
	if err != nil {
		return UserSettings{}, err
	}
	if patch.ShowEmail != nil {
		settings.ShowEmail = *patch.ShowEmail
	}
	if patch.Theme != nil {
		settings.Theme = strings.TrimSpace(*patch.Theme)
	}
	if patch.FontSize != nil {
		settings.FontSize = strings.TrimSpace(*patch.FontSize)
	}
	if patch.ReduceMotion != nil {
		settings.ReduceMotion = *patch.ReduceMotion
	}
	if patch.DateFormat != nil {
		settings.DateFormat = strings.TrimSpace(*patch.DateFormat)
	}
	if patch.TimeFormat != nil {
		settings.TimeFormat = strings.TrimSpace(*patch.TimeFormat)
	}
	if err := settings.Validate(); err != nil {
		return UserSettings{}, err
	}
	if patch.Visibility != nil {
		settings.Visibility = strings.TrimSpace(*patch.Visibility)
	}
	if settings.Visibility != "public" && settings.Visibility != "private" {
		return UserSettings{}, fmt.Errorf("visibility must be public or private")
	}
	updatedAt := time.Now().UTC().Unix()
	db := s.repo.db
	values := []any{
		userID, settings.ShowEmail, settings.Theme, settings.FontSize,
		settings.ReduceMotion, settings.DateFormat, settings.TimeFormat, updatedAt,
	}
	query := `INSERT INTO user_preferences (user_id, show_email, theme, font_size, reduce_motion, date_format, time_format, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET show_email=excluded.show_email, theme=excluded.theme, font_size=excluded.font_size, reduce_motion=excluded.reduce_motion, date_format=excluded.date_format, time_format=excluded.time_format, updated_at=excluded.updated_at`
	if isPostgresUserDB(db.GetType()) {
		query = `INSERT INTO user_preferences (user_id, show_email, theme, font_size, reduce_motion, date_format, time_format, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT(user_id) DO UPDATE SET show_email=EXCLUDED.show_email, theme=EXCLUDED.theme, font_size=EXCLUDED.font_size, reduce_motion=EXCLUDED.reduce_motion, date_format=EXCLUDED.date_format, time_format=EXCLUDED.time_format, updated_at=EXCLUDED.updated_at`
	} else if db.GetType() == "mssql" || db.GetType() == "sqlserver" {
		query = `MERGE INTO user_preferences AS target USING (VALUES (?, ?, ?, ?, ?, ?, ?, ?)) AS source (user_id, show_email, theme, font_size, reduce_motion, date_format, time_format, updated_at) ON target.user_id = source.user_id WHEN MATCHED THEN UPDATE SET show_email = source.show_email, theme = source.theme, font_size = source.font_size, reduce_motion = source.reduce_motion, date_format = source.date_format, time_format = source.time_format, updated_at = source.updated_at WHEN NOT MATCHED THEN INSERT (user_id, show_email, theme, font_size, reduce_motion, date_format, time_format, updated_at) VALUES (source.user_id, source.show_email, source.theme, source.font_size, source.reduce_motion, source.date_format, source.time_format, source.updated_at);`
	} else if db.GetType() == "mysql" || db.GetType() == "mariadb" {
		query = `INSERT INTO user_preferences (user_id, show_email, theme, font_size, reduce_motion, date_format, time_format, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE show_email=VALUES(show_email), theme=VALUES(theme), font_size=VALUES(font_size), reduce_motion=VALUES(reduce_motion), date_format=VALUES(date_format), time_format=VALUES(time_format), updated_at=VALUES(updated_at)`
	}
	visibilityQuery := `UPDATE users SET visibility = ?, profile_updated_at = ? WHERE id = ?`
	if err := db.WriteForTable(ctx, "user_preferences", func(tx *sql.Tx) error {
		if _, err := userTxExec(ctx, tx, db.GetType(), query, values...); err != nil {
			return fmt.Errorf("update user settings: %w", err)
		}
		if _, err := userTxExec(ctx, tx, db.GetType(), visibilityQuery, settings.Visibility, updatedAt, userID); err != nil {
			return fmt.Errorf("update profile visibility: %w", err)
		}
		return nil
	}); err != nil {
		return UserSettings{}, err
	}
	return s.GetSettings(ctx, userID)
}

// Validate rejects unsupported appearance preference values.
func (s UserSettings) Validate() error {
	if s.Theme != "dark" && s.Theme != "light" && s.Theme != "auto" {
		return fmt.Errorf("theme must be dark, light, or auto")
	}
	if s.FontSize != "small" && s.FontSize != "medium" && s.FontSize != "large" {
		return fmt.Errorf("font_size must be small, medium, or large")
	}
	if s.DateFormat != "auto" && s.DateFormat != "YYYY-MM-DD" && s.DateFormat != "MM/DD/YYYY" && s.DateFormat != "DD/MM/YYYY" {
		return fmt.Errorf("date_format is unsupported")
	}
	if s.TimeFormat != "auto" && s.TimeFormat != "12h" && s.TimeFormat != "24h" {
		return fmt.Errorf("time_format must be auto, 12h, or 24h")
	}
	return nil
}
