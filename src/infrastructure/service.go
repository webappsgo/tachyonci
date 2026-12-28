package infrastructure

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	credentials "github.com/webappsgo/tachyonci/src/credential"
	"github.com/webappsgo/tachyonci/src/database"
)

var (
	ErrNotFound        = errors.New("infrastructure connection not found")
	ErrInvalid         = errors.New("invalid infrastructure connection or budget")
	ErrConflict        = errors.New("infrastructure connection already exists")
	ErrConnectionInUse = errors.New("storage connection is referenced by retained artifacts")
)

type StorageCredentials struct {
	Provider    string
	Details     map[string]string
	Credentials map[string]string
}

type Kind string

const (
	KindCloud         Kind = "cloud"
	KindPrivateServer Kind = "private_server"
	KindStorage       Kind = "storage"
)

type Connection struct {
	ID               string            `json:"id"`
	Kind             Kind              `json:"kind"`
	Provider         string            `json:"provider"`
	Name             string            `json:"name"`
	Details          map[string]string `json:"details,omitempty"`
	SecretConfigured bool              `json:"secret_configured"`
	CreatedAt        *time.Time        `json:"created_at,omitempty"`
}

type CreateConnectionRequest struct {
	Kind        Kind              `json:"kind"`
	Provider    string            `json:"provider"`
	Name        string            `json:"name"`
	Details     map[string]string `json:"details,omitempty"`
	Credentials map[string]string `json:"credentials,omitempty"`
}

type UpdateConnectionRequest struct {
	Name        string            `json:"name,omitempty"`
	Details     map[string]string `json:"details,omitempty"`
	Credentials map[string]string `json:"credentials,omitempty"`
}

type BudgetSettings struct {
	MonthlyBudget   *float64           `json:"monthly_budget"`
	ProviderBudgets map[string]float64 `json:"provider_budgets"`
	ProviderSpend   map[string]float64 `json:"provider_spend"`
	SpendAvailable  map[string]bool    `json:"spend_available"`
	Enforcement     string             `json:"enforcement"`
}

type BudgetUpdateRequest struct {
	MonthlyBudget   *float64           `json:"monthly_budget"`
	ProviderBudgets map[string]float64 `json:"provider_budgets"`
}

type Service struct {
	db        *database.Database
	encryptor *credentials.Encryptor
	dialect   string
}

func NewService(db *database.Database, encryptionKey, dialect string) *Service {
	return &Service{db: db, encryptor: credentials.NewEncryptor(encryptionKey), dialect: strings.ToLower(dialect)}
}

// SetEncryptionKeys activates the new key and retains the old key for grace reads.
func (s *Service) SetEncryptionKeys(current, previous string) error {
	encryptor := credentials.NewEncryptor(current)
	if err := encryptor.SetPreviousKey(previous); err != nil {
		return err
	}
	s.encryptor = encryptor
	return nil
}

// ReencryptAtRest migrates cloud credentials and node connection details in batches.
func (s *Service) ReencryptAtRest(ctx context.Context, oldKey, newKey string) error {
	oldEncryptor, newEncryptor := credentials.NewEncryptor(oldKey), credentials.NewEncryptor(newKey)
	for _, target := range []struct {
		table, column string
		jsonWrapped   bool
	}{{"cloud_accounts", "credentials_encrypted", false}, {"user_nodes", "connection_details_encrypted", true}} {
		cursor := 0
		for {
			count := 0
			err := s.db.WriteForTable(ctx, target.table, func(tx *sql.Tx) error {
				query, err := database.ResolveSQLTableNames(s.db.GetType(), fmt.Sprintf("SELECT id, user_id, %s FROM %s WHERE id > ? ORDER BY id LIMIT 100", target.column, target.table))
				if err != nil {
					return err
				}
				query = database.BindSQLPlaceholders(s.db.Dialect(), query)
				rows, err := tx.QueryContext(ctx, query, cursor)
				if err != nil {
					return err
				}
				type item struct {
					id, userID int
					value      string
				}
				batch := make([]item, 0, 100)
				for rows.Next() {
					var entry item
					if err := rows.Scan(&entry.id, &entry.userID, &entry.value); err != nil {
						_ = rows.Close()
						return err
					}
					batch = append(batch, entry)
				}
				if err := rows.Err(); err != nil {
					_ = rows.Close()
					return err
				}
				if err := rows.Close(); err != nil {
					return err
				}
				count = len(batch)
				for _, entry := range batch {
					cursor = entry.id
					plainStored := decodeStoredCiphertext(entry.value)
					plaintext, err := oldEncryptor.DecryptWithUserKey(plainStored, entry.userID)
					if err != nil {
						if _, currentErr := newEncryptor.DecryptWithUserKey(plainStored, entry.userID); currentErr == nil {
							continue
						}
						return fmt.Errorf("decrypt %s row %d during key rotation: %w", target.table, entry.id, err)
					}
					encrypted, err := newEncryptor.EncryptWithUserKey(plaintext, entry.userID)
					if err != nil {
						return err
					}
					if target.jsonWrapped {
						encoded, err := json.Marshal(encrypted)
						if err != nil {
							return err
						}
						encrypted = string(encoded)
					}
					update, err := database.ResolveSQLTableNames(s.db.GetType(), fmt.Sprintf("UPDATE %s SET %s = ? WHERE id = ?", target.table, target.column))
					if err != nil {
						return err
					}
					update = database.BindSQLPlaceholders(s.db.Dialect(), update)
					if _, err := tx.ExecContext(ctx, update, encrypted, entry.id); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				return err
			}
			if count == 0 {
				break
			}
		}
	}
	return nil
}

func (s *Service) ListConnections(ctx context.Context, userID int) ([]Connection, error) {
	result := make([]Connection, 0)
	err := s.readRows(ctx, `SELECT id, provider, account_name, credentials_encrypted FROM cloud_accounts WHERE user_id = ? ORDER BY provider, account_name`, []any{userID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var id int
			var provider, name string
			var encrypted sql.NullString
			if err := rows.Scan(&id, &provider, &name, &encrypted); err != nil {
				return err
			}
			result = append(result, Connection{ID: cloudConnectionID(id), Kind: KindCloud, Provider: provider, Name: name, SecretConfigured: encrypted.Valid && encrypted.String != ""})
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	err = s.readRows(ctx, `SELECT id, name, connection_type, connection_details_encrypted, architecture FROM user_nodes WHERE user_id = ? ORDER BY connection_type, name`, []any{userID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var id int
			var name, connectionType, encrypted string
			var architecture sql.NullString
			if err := rows.Scan(&id, &name, &connectionType, &encrypted, &architecture); err != nil {
				return err
			}
			kind := Kind(connectionType)
			if kind != KindPrivateServer && kind != KindStorage {
				continue
			}
			provider, details, hasSecrets, err := s.decryptConnectionDetails(encrypted, userID)
			if err != nil {
				return fmt.Errorf("decrypt connection metadata: %w", err)
			}
			if architecture.Valid && architecture.String != "" && kind == KindPrivateServer {
				details["architecture"] = architecture.String
			}
			result = append(result, Connection{ID: nodeConnectionID(kind, id), Kind: kind, Provider: provider, Name: name, Details: details, SecretConfigured: hasSecrets})
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Service) CreateConnection(ctx context.Context, userID int, request CreateConnectionRequest) (*Connection, error) {
	if err := validateConnection(request.Kind, request.Provider, request.Name, request.Details, request.Credentials); err != nil {
		return nil, err
	}
	secretJSON, err := json.Marshal(request.Credentials)
	if err != nil {
		return nil, ErrInvalid
	}
	encrypted, err := s.encryptor.EncryptWithUserKey(string(secretJSON), userID)
	if err != nil {
		return nil, fmt.Errorf("encrypt infrastructure credentials: %w", err)
	}
	if request.Kind == KindCloud {
		id, err := s.insertConnection(ctx, "cloud_accounts", `INSERT INTO cloud_accounts (user_id, provider, account_name, credentials_encrypted, monthly_budget, current_spend) VALUES (?, ?, ?, ?, NULL, NULL)`, userID, request.Provider, request.Name, encrypted)
		if err != nil {
			return nil, s.connectionWriteError(err)
		}
		return &Connection{ID: cloudConnectionID(id), Kind: request.Kind, Provider: request.Provider, Name: request.Name, SecretConfigured: len(request.Credentials) > 0}, nil
	}
	detailsJSON, err := json.Marshal(encryptedConnectionDetails{Provider: request.Provider, Details: request.Details, Credentials: request.Credentials})
	if err != nil {
		return nil, ErrInvalid
	}
	encryptedDetails, err := s.encryptor.EncryptWithUserKey(string(detailsJSON), userID)
	if err != nil {
		return nil, fmt.Errorf("encrypt infrastructure connection: %w", err)
	}
	encryptedDetailsJSON, err := json.Marshal(encryptedDetails)
	if err != nil {
		return nil, err
	}
	architecture := request.Details["architecture"]
	id, err := s.insertConnection(ctx, "user_nodes", `INSERT INTO user_nodes (user_id, name, connection_type, connection_details_encrypted, architecture, exclusive) VALUES (?, ?, ?, ?, ?, ?)`, userID, request.Name, string(request.Kind), string(encryptedDetailsJSON), architecture, true)
	if err != nil {
		return nil, s.connectionWriteError(err)
	}
	return &Connection{ID: nodeConnectionID(request.Kind, id), Kind: request.Kind, Provider: request.Provider, Name: request.Name, Details: publicDetails(request.Details), SecretConfigured: len(request.Credentials) > 0}, nil
}

func (s *Service) insertConnection(ctx context.Context, table, query string, args ...any) (int, error) {
	query, err := database.ResolveSQLTableNames(s.db.GetType(), query)
	if err != nil {
		return 0, err
	}
	query = database.BindSQLPlaceholders(s.db.Dialect(), query)
	var id int64
	err = s.db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
		if s.dialect == "postgres" || s.dialect == "postgresql" {
			return tx.QueryRowContext(ctx, query+" RETURNING id", args...).Scan(&id)
		}
		result, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		id, err = result.LastInsertId()
		return err
	})
	return int(id), err
}

func (s *Service) GetConnection(ctx context.Context, userID int, id string) (*Connection, error) {
	kind, numericID, err := parseConnectionID(id)
	if err != nil {
		return nil, ErrNotFound
	}
	if kind == KindCloud {
		var provider, name string
		var encrypted sql.NullString
		err := s.readRow(ctx, `SELECT provider, account_name, credentials_encrypted FROM cloud_accounts WHERE id = ? AND user_id = ?`, []any{numericID, userID}, func(row *sql.Row) error {
			return row.Scan(&provider, &name, &encrypted)
		})
		if err == sql.ErrNoRows {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		return &Connection{ID: id, Kind: kind, Provider: provider, Name: name, SecretConfigured: encrypted.Valid && encrypted.String != ""}, nil
	}
	var name, connectionType, encrypted string
	var architecture sql.NullString
	err = s.readRow(ctx, `SELECT name, connection_type, connection_details_encrypted, architecture FROM user_nodes WHERE id = ? AND user_id = ?`, []any{numericID, userID}, func(row *sql.Row) error {
		return row.Scan(&name, &connectionType, &encrypted, &architecture)
	})
	if err == sql.ErrNoRows || (err == nil && Kind(connectionType) != kind) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	provider, details, hasSecrets, err := s.decryptConnectionDetails(encrypted, userID)
	if err != nil {
		return nil, err
	}
	if architecture.Valid && architecture.String != "" && kind == KindPrivateServer {
		details["architecture"] = architecture.String
	}
	return &Connection{ID: id, Kind: kind, Provider: provider, Name: name, Details: details, SecretConfigured: hasSecrets}, nil
}

// GetStorageCredentials returns decrypted storage settings only after the
// connection has been found under the requesting user's account.
func (s *Service) GetStorageCredentials(ctx context.Context, userID int, id string) (*StorageCredentials, error) {
	kind, numericID, err := parseConnectionID(id)
	if err != nil || kind != KindStorage || userID <= 0 {
		return nil, ErrNotFound
	}
	details, err := s.loadEncryptedConnectionDetails(ctx, userID, numericID, KindStorage)
	if err != nil {
		return nil, err
	}
	if err := validateConnection(KindStorage, details.Provider, "storage", details.Details, details.Credentials); err != nil {
		return nil, ErrInvalid
	}
	credentials := make(map[string]string, len(details.Credentials))
	for key, value := range details.Credentials {
		credentials[key] = value
	}
	return &StorageCredentials{Provider: details.Provider, Details: details.Details, Credentials: credentials}, nil
}

// GetStorageCredentialsInTx reads and decrypts an owned storage connection
// using the account transaction that is removing its owner.
func (s *Service) GetStorageCredentialsInTx(ctx context.Context, tx *sql.Tx, userID int, id string) (*StorageCredentials, error) {
	kind, numericID, err := parseConnectionID(id)
	if err != nil || kind != KindStorage || userID <= 0 || tx == nil {
		return nil, ErrNotFound
	}
	table, err := database.ResolveTableName(s.dialect, "user_nodes")
	if err != nil {
		return nil, err
	}
	query := database.BindSQLPlaceholders(s.dialect, `SELECT connection_details_encrypted FROM `+table+` WHERE id = ? AND user_id = ? AND connection_type = ?`)
	var encrypted string
	if err := tx.QueryRowContext(ctx, query, numericID, userID, string(KindStorage)).Scan(&encrypted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	plaintext, err := s.encryptor.DecryptWithUserKey(decodeStoredCiphertext(encrypted), userID)
	if err != nil {
		return nil, err
	}
	var details encryptedConnectionDetails
	if err := json.Unmarshal([]byte(plaintext), &details); err != nil {
		return nil, err
	}
	if err := validateConnection(KindStorage, details.Provider, "storage", details.Details, details.Credentials); err != nil {
		return nil, ErrInvalid
	}
	return &StorageCredentials{Provider: details.Provider, Details: details.Details, Credentials: details.Credentials}, nil
}

func (s *Service) UpdateConnection(ctx context.Context, userID int, id string, request UpdateConnectionRequest) (*Connection, error) {
	current, err := s.GetConnection(ctx, userID, id)
	if err != nil {
		return nil, err
	}
	if request.Name != "" {
		current.Name = strings.TrimSpace(request.Name)
	}
	if current.Name == "" || len(current.Name) > 120 {
		return nil, ErrInvalid
	}
	kind, numericID, _ := parseConnectionID(id)
	if kind == KindCloud {
		if len(request.Details) > 0 {
			return nil, ErrInvalid
		}
		var encrypted sql.NullString
		if request.Credentials != nil {
			value, err := json.Marshal(request.Credentials)
			if err != nil {
				return nil, ErrInvalid
			}
			ciphertext, err := s.encryptor.EncryptWithUserKey(string(value), userID)
			if err != nil {
				return nil, err
			}
			encrypted = sql.NullString{String: ciphertext, Valid: true}
		}
		if encrypted.Valid {
			_, err = s.writeExec(ctx, "cloud_accounts", `UPDATE cloud_accounts SET account_name = ?, credentials_encrypted = ? WHERE id = ? AND user_id = ?`, current.Name, encrypted.String, numericID, userID)
		} else {
			_, err = s.writeExec(ctx, "cloud_accounts", `UPDATE cloud_accounts SET account_name = ? WHERE id = ? AND user_id = ?`, current.Name, numericID, userID)
		}
		if err != nil {
			return nil, s.connectionWriteError(err)
		}
		if request.Credentials != nil {
			current.SecretConfigured = len(request.Credentials) > 0
		}
		return current, nil
	}
	details, err := s.loadEncryptedConnectionDetails(ctx, userID, numericID, kind)
	if err != nil {
		return nil, err
	}
	if request.Details != nil {
		for key, value := range request.Details {
			details.Details[key] = value
		}
	}
	if request.Credentials != nil {
		details.Credentials = request.Credentials
	}
	if err := validateConnection(kind, details.Provider, current.Name, details.Details, details.Credentials); err != nil {
		return nil, err
	}
	value, err := json.Marshal(details)
	if err != nil {
		return nil, ErrInvalid
	}
	ciphertext, err := s.encryptor.EncryptWithUserKey(string(value), userID)
	if err != nil {
		return nil, err
	}
	ciphertextJSON, err := json.Marshal(ciphertext)
	if err != nil {
		return nil, err
	}
	architecture := details.Details["architecture"]
	updateQuery := `UPDATE user_nodes SET name = ?, connection_details_encrypted = ?, architecture = ? WHERE id = ? AND user_id = ? AND connection_type = ?`
	var result sql.Result
	switch kind {
	case KindStorage:
		err = s.db.WriteForTable(ctx, "user_nodes", func(tx *sql.Tx) error {
			if lockErr := s.db.LockStorageConnectionTx(ctx, tx, userID, id); lockErr != nil {
				if errors.Is(lockErr, database.ErrStorageConnectionUnavailable) {
					return ErrNotFound
				}
				return lockErr
			}
			inUse, checkErr := s.db.StorageConnectionInUseTx(ctx, tx, id)
			if checkErr != nil {
				return checkErr
			}
			if inUse {
				return ErrConnectionInUse
			}
			resolved, resolveErr := database.ResolveSQLTableNames(s.db.GetType(), updateQuery)
			if resolveErr != nil {
				return resolveErr
			}
			resolved = database.BindSQLPlaceholders(s.db.Dialect(), resolved)
			result, err = tx.ExecContext(ctx, resolved, current.Name, string(ciphertextJSON), architecture, numericID, userID, string(kind))
			return err
		})
	default:
		result, err = s.writeExec(ctx, "user_nodes", updateQuery, current.Name, string(ciphertextJSON), architecture, numericID, userID, string(kind))
	}
	if err != nil {
		return nil, s.connectionWriteError(err)
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if updated == 0 {
		return nil, ErrNotFound
	}
	current.Details = publicDetails(details.Details)
	current.SecretConfigured = len(details.Credentials) > 0
	return current, nil
}

func (s *Service) DeleteConnection(ctx context.Context, userID int, id string) error {
	if _, err := s.GetConnection(ctx, userID, id); err != nil {
		return err
	}
	kind, numericID, err := parseConnectionID(id)
	if err != nil {
		return ErrNotFound
	}
	var result sql.Result
	deleteQuery := `DELETE FROM user_nodes WHERE id = ? AND user_id = ? AND connection_type = ?`
	if kind == KindCloud {
		deleteQuery = `DELETE FROM cloud_accounts WHERE id = ? AND user_id = ?`
	}
	switch kind {
	case KindStorage:
		err = s.db.WriteForTable(ctx, "user_nodes", func(tx *sql.Tx) error {
			if lockErr := s.db.LockStorageConnectionTx(ctx, tx, userID, id); lockErr != nil {
				if errors.Is(lockErr, database.ErrStorageConnectionUnavailable) {
					return ErrNotFound
				}
				return lockErr
			}
			inUse, checkErr := s.db.StorageConnectionInUseTx(ctx, tx, id)
			if checkErr != nil {
				return checkErr
			}
			if inUse {
				return ErrConnectionInUse
			}
			resolved, resolveErr := database.ResolveSQLTableNames(s.db.GetType(), deleteQuery)
			if resolveErr != nil {
				return resolveErr
			}
			resolved = database.BindSQLPlaceholders(s.db.Dialect(), resolved)
			result, err = tx.ExecContext(ctx, resolved, numericID, userID, string(kind))
			return err
		})
	case KindCloud:
		result, err = s.writeExec(ctx, "cloud_accounts", deleteQuery, numericID, userID)
	default:
		result, err = s.writeExec(ctx, "user_nodes", deleteQuery, numericID, userID, string(kind))
	}
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) GetBudgets(ctx context.Context, userID int) (*BudgetSettings, error) {
	settings := &BudgetSettings{ProviderBudgets: make(map[string]float64), ProviderSpend: make(map[string]float64), SpendAvailable: make(map[string]bool), Enforcement: "best_effort"}
	err := s.readRows(ctx, `SELECT provider, monthly_budget FROM user_budgets WHERE user_id = ?`, []any{userID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var provider string
			var budget sql.NullFloat64
			if err := rows.Scan(&provider, &budget); err != nil {
				return err
			}
			if !budget.Valid {
				continue
			}
			if provider == "" {
				value := budget.Float64
				settings.MonthlyBudget = &value
			} else {
				settings.ProviderBudgets[provider] = budget.Float64
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	err = s.readRows(ctx, `SELECT provider, SUM(current_spend), COUNT(current_spend) FROM cloud_accounts WHERE user_id = ? GROUP BY provider`, []any{userID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var provider string
			var spend sql.NullFloat64
			var count int
			if err := rows.Scan(&provider, &spend, &count); err != nil {
				return err
			}
			settings.SpendAvailable[provider] = count > 0 && spend.Valid
			if settings.SpendAvailable[provider] {
				settings.ProviderSpend[provider] = spend.Float64
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return settings, nil
}

func (s *Service) SetBudgets(ctx context.Context, userID int, monthly *float64, providers map[string]float64) error {
	if monthly != nil && !validBudget(*monthly) {
		return ErrInvalid
	}
	for provider, budget := range providers {
		if !validCloudProvider(provider) || !validBudget(budget) {
			return ErrInvalid
		}
	}
	deleteQuery, err := database.ResolveSQLTableNames(s.db.GetType(), `DELETE FROM user_budgets WHERE user_id = ?`)
	if err != nil {
		return fmt.Errorf("resolve user budget table: %w", err)
	}
	deleteQuery = database.BindSQLPlaceholders(s.db.Dialect(), deleteQuery)
	insertQuery, err := database.ResolveSQLTableNames(s.db.GetType(), `INSERT INTO user_budgets (user_id, provider, monthly_budget, updated_at) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("resolve user budget table: %w", err)
	}
	insertQuery = database.BindSQLPlaceholders(s.db.Dialect(), insertQuery)
	return s.db.WriteForTable(ctx, "user_budgets", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, deleteQuery, userID); err != nil {
			return err
		}
		if monthly != nil {
			if _, err := tx.ExecContext(ctx, insertQuery, userID, "", *monthly, time.Now().UTC()); err != nil {
				return err
			}
		}
		for provider, budget := range providers {
			if _, err := tx.ExecContext(ctx, insertQuery, userID, provider, budget, time.Now().UTC()); err != nil {
				return err
			}
		}
		return nil
	})
}

type encryptedConnectionDetails struct {
	Provider    string            `json:"provider"`
	Details     map[string]string `json:"details"`
	Credentials map[string]string `json:"credentials"`
}

func (s *Service) loadEncryptedConnectionDetails(ctx context.Context, userID, id int, kind Kind) (*encryptedConnectionDetails, error) {
	var encrypted string
	err := s.readRow(ctx, `SELECT connection_details_encrypted FROM user_nodes WHERE id = ? AND user_id = ? AND connection_type = ?`, []any{id, userID, string(kind)}, func(row *sql.Row) error {
		return row.Scan(&encrypted)
	})
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	plaintext, err := s.encryptor.DecryptWithUserKey(decodeStoredCiphertext(encrypted), userID)
	if err != nil {
		return nil, err
	}
	var details encryptedConnectionDetails
	if err := json.Unmarshal([]byte(plaintext), &details); err != nil {
		return nil, err
	}
	if details.Details == nil {
		details.Details = make(map[string]string)
	}
	if details.Credentials == nil {
		details.Credentials = make(map[string]string)
	}
	return &details, nil
}

func (s *Service) decryptConnectionDetails(encrypted string, userID int) (string, map[string]string, bool, error) {
	plaintext, err := s.encryptor.DecryptWithUserKey(decodeStoredCiphertext(encrypted), userID)
	if err != nil {
		return "", nil, false, err
	}
	var value encryptedConnectionDetails
	if err := json.Unmarshal([]byte(plaintext), &value); err != nil {
		return "", nil, false, err
	}
	return value.Provider, publicDetails(value.Details), len(value.Credentials) > 0, nil
}

func decodeStoredCiphertext(value string) string {
	var ciphertext string
	if err := json.Unmarshal([]byte(value), &ciphertext); err == nil {
		return ciphertext
	}
	return value
}

func (s *Service) readRows(ctx context.Context, query string, args []any, consume func(*sql.Rows) error) error {
	resolved, err := database.ResolveSQLTableNames(s.db.GetType(), query)
	if err != nil {
		return err
	}
	resolved = database.BindSQLPlaceholders(s.db.Dialect(), resolved)
	return s.db.Read(ctx, func(reader database.ReadQuerier) error {
		rows, err := reader.Query(resolved, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		if err := consume(rows); err != nil {
			return err
		}
		return rows.Close()
	})
}

func (s *Service) readRow(ctx context.Context, query string, args []any, consume func(*sql.Row) error) error {
	resolved, err := database.ResolveSQLTableNames(s.db.GetType(), query)
	if err != nil {
		return err
	}
	resolved = database.BindSQLPlaceholders(s.db.Dialect(), resolved)
	return s.db.Read(ctx, func(reader database.ReadQuerier) error {
		return consume(reader.QueryRow(resolved, args...))
	})
}

func (s *Service) writeExec(ctx context.Context, table, query string, args ...any) (sql.Result, error) {
	resolved, err := database.ResolveSQLTableNames(s.db.GetType(), query)
	if err != nil {
		return nil, err
	}
	resolved = database.BindSQLPlaceholders(s.db.Dialect(), resolved)
	var result sql.Result
	err = s.db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
		var execErr error
		result, execErr = tx.ExecContext(ctx, resolved, args...)
		return execErr
	})
	return result, err
}

func (s *Service) connectionWriteError(err error) error {
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "unique") || strings.Contains(message, "duplicate") {
		return ErrConflict
	}
	return err
}

func validateConnection(kind Kind, provider, name string, details, secrets map[string]string) error {
	name = strings.TrimSpace(name)
	if len(name) < 1 || len(name) > 120 || len(provider) > 50 || len(details) > 32 || len(secrets) > 32 {
		return ErrInvalid
	}
	switch kind {
	case KindCloud:
		if !validCloudProvider(provider) || len(details) != 0 {
			return ErrInvalid
		}
	case KindPrivateServer:
		if provider != "ssh" || details["host"] == "" || !validPort(details["port"]) {
			return ErrInvalid
		}
	case KindStorage:
		if provider != "s3" && provider != "gcs" && provider != "azure_blob" && provider != "s3_compatible" {
			return ErrInvalid
		}
		if details["bucket"] == "" {
			return ErrInvalid
		}
		switch provider {
		case "s3":
			if details["region"] == "" || secrets["access_key"] == "" || secrets["secret_key"] == "" {
				return ErrInvalid
			}
		case "s3_compatible":
			if details["region"] == "" || secrets["access_key"] == "" || secrets["secret_key"] == "" || !validPublicStorageEndpoint(details["endpoint"]) {
				return ErrInvalid
			}
		case "gcs":
			if !json.Valid([]byte(secrets["service_account_json"])) {
				return ErrInvalid
			}
		case "azure_blob":
			if secrets["account_name"] == "" || secrets["account_key"] == "" {
				return ErrInvalid
			}
		}
	default:
		return ErrInvalid
	}
	for key, value := range details {
		if strings.TrimSpace(key) == "" || len(key) > 64 || len(value) > 2048 {
			return ErrInvalid
		}
	}
	for key, value := range secrets {
		if strings.TrimSpace(key) == "" || len(key) > 64 || len(value) > 8192 {
			return ErrInvalid
		}
	}
	return nil
}

func validPublicStorageEndpoint(value string) bool {
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	if ip, err := netip.ParseAddr(parsed.Hostname()); err == nil {
		return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsMulticast() && !ip.IsUnspecified()
	}
	return true
}

func validCloudProvider(provider string) bool {
	switch provider {
	case "aws", "gcp", "azure", "oracle", "vultr", "hetzner", "digitalocean", "linode":
		return true
	default:
		return false
	}
}

func CloudProviders() []string {
	return []string{"aws", "gcp", "azure", "oracle", "vultr", "hetzner", "digitalocean", "linode"}
}

func validBudget(value float64) bool { return value >= 0 && value < 1e12 }

func validPort(port string) bool {
	value, err := strconv.Atoi(port)
	return err == nil && value >= 1 && value <= 65535
}

func publicDetails(details map[string]string) map[string]string {
	result := make(map[string]string)
	for key, value := range details {
		if key == "architecture" || key == "host" || key == "port" || key == "username" || key == "endpoint" || key == "bucket" || key == "region" || key == "path_style" {
			result[key] = value
		}
	}
	return result
}

func cloudConnectionID(id int) string { return "cloud_" + strconv.Itoa(id) }

func nodeConnectionID(kind Kind, id int) string { return string(kind) + "_" + strconv.Itoa(id) }

func parseConnectionID(id string) (Kind, int, error) {
	var kind Kind
	var numericID string
	switch {
	case strings.HasPrefix(id, "cloud_"):
		kind = KindCloud
		numericID = strings.TrimPrefix(id, "cloud_")
	case strings.HasPrefix(id, "private_server_"):
		kind = KindPrivateServer
		numericID = strings.TrimPrefix(id, "private_server_")
	case strings.HasPrefix(id, "storage_"):
		kind = KindStorage
		numericID = strings.TrimPrefix(id, "storage_")
	default:
		return "", 0, ErrNotFound
	}
	value, err := strconv.Atoi(numericID)
	if err != nil || value <= 0 {
		return "", 0, ErrNotFound
	}
	return kind, value, nil
}
