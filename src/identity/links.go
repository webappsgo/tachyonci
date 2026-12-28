package identity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/tachyonci/src/database"
)

type ExternalAccountLink struct {
	ProviderType ProviderType `json:"provider_type"`
	ProviderName string       `json:"provider_name"`
	Subject      string       `json:"subject"`
	AccountKind  string       `json:"account_kind"`
	AccountID    string       `json:"account_id"`
	Groups       []string     `json:"groups"`
	Role         string       `json:"role"`
	LastSync     time.Time    `json:"last_sync"`
}

var ErrAccountLinkNotFound = errors.New("external account link not found")

type AccountLinkStore struct{ db *database.Database }

func NewAccountLinkStore(db *database.Database) (*AccountLinkStore, error) {
	if db == nil {
		return nil, errors.New("account link store requires a database")
	}
	return &AccountLinkStore{db: db}, nil
}

func (s *AccountLinkStore) Migrate(context.Context) error {
	return s.check()
}

func (s *AccountLinkStore) Upsert(ctx context.Context, link ExternalAccountLink) error {
	if err := s.check(); err != nil {
		return err
	}
	source, err := link.source()
	if err != nil {
		return err
	}
	if !validExternalSubject(link.Subject) || link.AccountID == "" || (link.AccountKind != "user" && link.AccountKind != "admin") {
		return errors.New("external account link identity is invalid")
	}
	accountID, err := strconv.Atoi(link.AccountID)
	if err != nil || accountID < 1 {
		return errors.New("external account link account ID is invalid")
	}
	groups, err := json.Marshal(link.Groups)
	if err != nil {
		return fmt.Errorf("encode external account groups: %w", err)
	}
	if link.LastSync.IsZero() {
		link.LastSync = time.Now().UTC()
	}
	groupsColumn := quoteGroupsColumn(s.db.Dialect())
	table := accountTable(link.AccountKind)
	physical, err := database.ResolveTableName(s.db.Dialect(), table)
	if err != nil {
		return err
	}
	duplicateQuery := database.BindSQLPlaceholders(s.db.Dialect(), "SELECT COUNT(*) FROM "+physical+" WHERE source = ? AND external_id = ? AND id <> ?")
	updateQuery := database.BindSQLPlaceholders(s.db.Dialect(), "UPDATE "+physical+" SET source = ?, external_id = ?, "+groupsColumn+" = ?, last_sync = ? WHERE id = ? AND (source = 'local' OR (source = ? AND external_id = ?))")
	return s.db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
		var duplicates int
		if err := tx.QueryRowContext(ctx, duplicateQuery, source, link.Subject, accountID).Scan(&duplicates); err != nil {
			return fmt.Errorf("check external identity ownership: %w", err)
		}
		if duplicates != 0 {
			return errors.New("external identity is already assigned to another account")
		}
		result, err := tx.ExecContext(ctx, updateQuery, source, link.Subject, string(groups), link.LastSync.UTC().Unix(), accountID, source, link.Subject)
		if err != nil {
			return fmt.Errorf("update external identity on account: %w", err)
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check external identity account update: %w", err)
		}
		if updated != 1 {
			return errors.New("account already has a different external identity or does not exist")
		}
		return nil
	})
}

func (s *AccountLinkStore) Get(ctx context.Context, kind ProviderType, providerName, subject, accountKind string) (ExternalAccountLink, error) {
	if err := s.check(); err != nil {
		return ExternalAccountLink{}, err
	}
	if !validExternalSubject(subject) || (accountKind != "user" && accountKind != "admin") {
		return ExternalAccountLink{}, errors.New("external account link identity is invalid")
	}
	link := ExternalAccountLink{ProviderType: kind, ProviderName: providerName, Subject: subject, AccountKind: accountKind}
	source, err := link.source()
	if err != nil {
		return ExternalAccountLink{}, err
	}
	query, err := externalIdentityLookupQuery(s.db.GetType(), accountKind)
	if err != nil {
		return ExternalAccountLink{}, err
	}
	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, queryErr := read.Query(query, source, subject)
		if queryErr != nil {
			return fmt.Errorf("read external identity from account: %w", queryErr)
		}
		defer func() { _ = rows.Close() }()
		var groups sql.NullString
		var lastSync sql.NullInt64
		if !rows.Next() {
			if rowsErr := rows.Err(); rowsErr != nil {
				return fmt.Errorf("read external identity from account: %w", rowsErr)
			}
			return ErrAccountLinkNotFound
		}
		if scanErr := rows.Scan(&link.AccountID, &groups, &link.Role, &lastSync); scanErr != nil {
			return fmt.Errorf("read external identity from account: %w", scanErr)
		}
		if rows.Next() {
			return errors.New("external identity is assigned to multiple accounts")
		}
		if rowsErr := rows.Err(); rowsErr != nil {
			return fmt.Errorf("read external identity from account: %w", rowsErr)
		}
		if groups.Valid {
			if decodeErr := json.Unmarshal([]byte(groups.String), &link.Groups); decodeErr != nil {
				return fmt.Errorf("decode external account groups: %w", decodeErr)
			}
		}
		if lastSync.Valid {
			link.LastSync = time.Unix(lastSync.Int64, 0).UTC()
		}
		return nil
	})
	if err != nil {
		return ExternalAccountLink{}, err
	}
	return link, nil
}

func (s *AccountLinkStore) DeleteProvider(ctx context.Context, kind ProviderType, providerName string) error {
	link := ExternalAccountLink{ProviderType: kind, ProviderName: providerName}
	source, err := link.source()
	if err != nil {
		return err
	}
	for _, table := range []string{"admins", "users"} {
		physical, err := database.ResolveTableName(s.db.Dialect(), table)
		if err != nil {
			return err
		}
		query := database.BindSQLPlaceholders(s.db.Dialect(), "UPDATE "+physical+" SET source = 'local', external_id = NULL, "+quoteGroupsColumn(s.db.Dialect())+" = NULL, last_sync = NULL WHERE source = ?")
		if err := s.db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, query, source)
			return err
		}); err != nil {
			return fmt.Errorf("clear removed provider identity from %s: %w", table, err)
		}
	}
	return nil
}

func (s *AccountLinkStore) check() error {
	if s == nil || s.db == nil {
		return errors.New("account link store is unavailable")
	}
	return nil
}

func (link ExternalAccountLink) source() (string, error) {
	if (link.ProviderType != ProviderOIDC && link.ProviderType != ProviderLDAP && link.ProviderType != ProviderSAML) || !validProviderName(link.ProviderName) {
		return "", errors.New("external account link provider is invalid")
	}
	return string(link.ProviderType) + ":" + link.ProviderName, nil
}

func accountTable(kind string) string {
	if kind == "admin" {
		return "admins"
	}
	return "users"
}

func externalIdentityLookupQuery(dialect, accountKind string) (string, error) {
	query := "SELECT id, " + quoteGroupsColumn(dialect) + ", role, last_sync FROM " + accountTable(accountKind) + " WHERE source = ? AND external_id = ?"
	query, err := database.ResolveSQLTableNames(dialect, query)
	if err != nil {
		return "", err
	}
	return database.BindSQLPlaceholders(dialect, query), nil
}

func validExternalSubject(subject string) bool {
	return subject != "" && utf8.ValidString(subject) && utf8.RuneCountInString(subject) <= 255
}

func quoteGroupsColumn(dialect string) string {
	switch dialect {
	case "postgres", "postgresql":
		return `"groups"`
	case "mysql", "mariadb":
		return "`groups`"
	case "mssql", "sqlserver":
		return "[groups]"
	default:
		return "groups"
	}
}
