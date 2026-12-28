package user

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/tachyonci/src/database"
)

type PublicProfile struct {
	DisplayName string `json:"display_name"`
	Bio         string `json:"bio"`
	Location    string `json:"location"`
	Website     string `json:"website"`
	UpdatedAt   int64  `json:"updated_at"`
}

func (s *Service) GetPublicProfile(ctx context.Context, userID int) (PublicProfile, error) {
	settings, err := s.GetAccountSettings(ctx, userID)
	if err != nil {
		return PublicProfile{}, err
	}
	query, err := userTxSQL(s.repo.db.GetType(), `SELECT profile_updated_at FROM users WHERE id = ?`)
	if err != nil {
		return PublicProfile{}, err
	}
	var profile PublicProfile
	profile.DisplayName = accountSettingValue(settings.DisplayName)
	profile.Bio = accountSettingValue(settings.Bio)
	profile.Location = accountSettingValue(settings.Location)
	profile.Website = accountSettingValue(settings.Website)
	err = s.repo.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, userID).Scan(&profile.UpdatedAt)
	})
	if err != nil {
		return PublicProfile{}, fmt.Errorf("read public profile timestamp: %w", err)
	}
	return profile, nil
}

func (s *Service) ListPublicProfileUsernames(ctx context.Context) (usernames []string, resultErr error) {
	query := `SELECT username FROM users WHERE account_status = 'active' AND is_admin = 0 AND visibility = 'public' ORDER BY username`
	if isPostgresUserDB(s.repo.db.GetType()) {
		query = `SELECT username FROM users WHERE account_status = 'active' AND is_admin = FALSE AND visibility = 'public' ORDER BY username`
	}
	query, err := userTxSQL(s.repo.db.GetType(), query)
	if err != nil {
		return nil, err
	}
	usernames = make([]string, 0)
	err = s.repo.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query)
		if err != nil {
			return fmt.Errorf("list public profile usernames: %w", err)
		}
		defer func() {
			if err := rows.Close(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("close public profile usernames: %w", err))
			}
		}()
		for rows.Next() {
			var username string
			if err := rows.Scan(&username); err != nil {
				return fmt.Errorf("read public profile username: %w", err)
			}
			usernames = append(usernames, username)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate public profile usernames: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if resultErr != nil {
		return nil, resultErr
	}
	return usernames, nil
}

func (s *Service) UpdatePublicProfile(ctx context.Context, userID int, profile PublicProfile) error {
	_, err := s.UpdateAccountSettings(ctx, userID, AccountSettingsPatch{
		DisplayName: &profile.DisplayName, Bio: &profile.Bio,
		Location: &profile.Location, Website: &profile.Website,
	})
	return err
}

func accountSettingValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func validatePublicProfile(profile PublicProfile) error {
	if utf8.RuneCountInString(strings.TrimSpace(profile.DisplayName)) > 100 {
		return errors.New("display name must be at most 100 characters")
	}
	if utf8.RuneCountInString(strings.TrimSpace(profile.Bio)) > 500 {
		return errors.New("bio must be at most 500 characters")
	}
	if utf8.RuneCountInString(strings.TrimSpace(profile.Location)) > 255 {
		return errors.New("location must be at most 255 characters")
	}
	website := strings.TrimSpace(profile.Website)
	if website != "" {
		parsed, err := url.ParseRequestURI(website)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || len(website) > 2048 {
			return errors.New("website must be a valid HTTPS URL without user info")
		}
	}
	return nil
}
