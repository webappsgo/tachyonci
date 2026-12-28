package user

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/tachyonci/src/database"
)

type AccountSettings struct {
	DisplayName *string `json:"display_name"`
	Bio         *string `json:"bio"`
	Location    *string `json:"location"`
	Website     *string `json:"website"`
	Timezone    *string `json:"timezone"`
}

type AccountSettingsPatch struct {
	DisplayName *string `json:"display_name"`
	Bio         *string `json:"bio"`
	Location    *string `json:"location"`
	Website     *string `json:"website"`
	Timezone    *string `json:"timezone"`
}

func (s *Service) GetAccountSettings(ctx context.Context, userID int) (AccountSettings, error) {
	if userID < 1 {
		return AccountSettings{}, errors.New("invalid user id")
	}
	query, err := database.ResolveSQLTableNames(s.repo.db.GetType(), `SELECT display_name, bio, location, website, timezone FROM users WHERE id = ?`)
	if err != nil {
		return AccountSettings{}, fmt.Errorf("resolve account settings table: %w", err)
	}
	query = database.BindSQLPlaceholders(s.repo.db.Dialect(), query)
	var displayName, bio, location, website, timezone sql.NullString
	if err := s.repo.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, userID).Scan(&displayName, &bio, &location, &website, &timezone)
	}); err != nil {
		return AccountSettings{}, fmt.Errorf("read account settings: %w", err)
	}
	return AccountSettings{
		DisplayName: nullableSettingsString(displayName), Bio: nullableSettingsString(bio),
		Location: nullableSettingsString(location), Website: nullableSettingsString(website),
		Timezone: nullableSettingsString(timezone),
	}, nil
}

func (s *Service) UpdateAccountSettings(ctx context.Context, userID int, patch AccountSettingsPatch) (AccountSettings, error) {
	settings, err := s.GetAccountSettings(ctx, userID)
	if err != nil {
		return AccountSettings{}, err
	}
	apply := func(current *string, next *string) string {
		if next != nil {
			return strings.TrimSpace(*next)
		}
		if current != nil {
			return *current
		}
		return ""
	}
	displayName := apply(settings.DisplayName, patch.DisplayName)
	bio := apply(settings.Bio, patch.Bio)
	location := apply(settings.Location, patch.Location)
	website := apply(settings.Website, patch.Website)
	timezone := apply(settings.Timezone, patch.Timezone)
	if err := validatePublicProfile(PublicProfile{DisplayName: displayName, Bio: bio, Location: location, Website: website}); err != nil {
		return AccountSettings{}, err
	}
	var timezoneValue any
	if timezone != "" && timezone != "Auto-detect" {
		if _, err := time.LoadLocation(timezone); err != nil {
			return AccountSettings{}, errors.New("timezone must be a valid IANA name or Auto-detect")
		}
		timezoneValue = timezone
	}
	if utf8.RuneCountInString(displayName) > 100 || utf8.RuneCountInString(bio) > 500 || utf8.RuneCountInString(location) > 255 || len(website) > 2048 {
		return AccountSettings{}, errors.New("account settings exceed a field limit")
	}
	updatedAt := time.Now().UTC().Unix()
	query := `UPDATE users SET display_name = ?, bio = ?, location = ?, website = ?, timezone = ?, profile_updated_at = ? WHERE id = ?`
	if err := s.repo.db.WriteForTable(ctx, "users", func(tx *sql.Tx) error {
		if _, err := userTxExec(ctx, tx, s.repo.db.GetType(), query,
			nullableAccountValue(displayName), nullableAccountValue(bio), nullableAccountValue(location),
			nullableAccountValue(website), timezoneValue, updatedAt, userID,
		); err != nil {
			return fmt.Errorf("update account settings: %w", err)
		}
		return nil
	}); err != nil {
		return AccountSettings{}, err
	}
	return s.GetAccountSettings(ctx, userID)
}

func nullableSettingsString(value sql.NullString) *string {
	if !value.Valid || value.String == "" {
		return nil
	}
	result := value.String
	return &result
}

func nullableAccountValue(value string) any {
	if value == "" {
		return nil
	}
	return value
}
