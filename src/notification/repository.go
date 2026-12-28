package notification

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	credentials "github.com/webappsgo/tachyonci/src/credential"
	"github.com/webappsgo/tachyonci/src/database"
)

// SQLRepository implements Repository using SQL database
type SQLRepository struct {
	database  *database.Database
	encryptor *credentials.Encryptor
	dialect   string
}

// NewDatabaseSQLRepository routes notification queries through the database
// ownership resolver so remote tables use their canonical physical names.
func NewDatabaseSQLRepository(db *database.Database, encryptionKey ...string) *SQLRepository {
	repository := &SQLRepository{database: db}
	if db != nil {
		repository.dialect = strings.ToLower(db.Dialect())
	}
	if len(encryptionKey) > 0 {
		repository.encryptor = credentials.NewEncryptor(encryptionKey[0])
	}
	return repository
}

func (r *SQLRepository) SetDialect(dialect string) { r.dialect = strings.ToLower(dialect) }

func (r *SQLRepository) readRows(ctx context.Context, query string, args []any, consume func(*sql.Rows) error) error {
	resolved, err := database.ResolveSQLTableNames(r.database.GetType(), query)
	if err != nil {
		return err
	}
	resolved = database.BindSQLPlaceholders(r.database.Dialect(), resolved)
	return r.database.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(resolved, args...)
		if err != nil {
			return err
		}
		consumeErr := consume(rows)
		closeErr := rows.Close()
		if consumeErr != nil {
			return consumeErr
		}
		return closeErr
	})
}

func (r *SQLRepository) readRow(ctx context.Context, query string, args []any, scan func(*sql.Row) error) error {
	resolved, err := database.ResolveSQLTableNames(r.database.GetType(), query)
	if err != nil {
		return err
	}
	resolved = database.BindSQLPlaceholders(r.database.Dialect(), resolved)
	return r.database.Read(ctx, func(read database.ReadQuerier) error {
		return scan(read.QueryRow(resolved, args...))
	})
}

func (r *SQLRepository) writeContext(ctx context.Context, table, query string, args ...any) (sql.Result, error) {
	resolved, err := database.ResolveSQLTableNames(r.database.GetType(), query)
	if err != nil {
		return nil, err
	}
	resolved = database.BindSQLPlaceholders(r.database.Dialect(), resolved)
	var result sql.Result
	err = r.database.WriteForTable(ctx, table, func(tx *sql.Tx) error {
		var execErr error
		result, execErr = tx.ExecContext(ctx, resolved, args...)
		return execErr
	})
	return result, err
}

func (r *SQLRepository) MigratePlaintextConfigs(ctx context.Context) error {
	if r.encryptor == nil {
		return errors.New("notification credential encryption key is unavailable")
	}
	type row struct {
		id, userID int
		values     map[string]string
	}
	var pending []row
	if err := r.readRows(ctx, "SELECT id, user_id, config FROM notification_configs", nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var item row
			var encoded []byte
			if err := rows.Scan(&item.id, &item.userID, &encoded); err != nil {
				return fmt.Errorf("scan notification configuration: %w", err)
			}
			if err := json.Unmarshal(encoded, &item.values); err != nil {
				return fmt.Errorf("decode notification configuration %d: %w", item.id, err)
			}
			if hasPlaintextConfig(item.values) {
				pending = append(pending, item)
			}
		}
		return rows.Err()
	}); err != nil {
		return fmt.Errorf("read notification configurations for encryption: %w", err)
	}
	for _, item := range pending {
		values, err := r.encryptConfig(item.values, item.userID)
		if err != nil {
			return fmt.Errorf("encrypt notification configuration %d: %w", item.id, err)
		}
		encoded, err := json.Marshal(values)
		if err != nil {
			return fmt.Errorf("encode encrypted notification configuration %d: %w", item.id, err)
		}
		query := "UPDATE notification_configs SET config = ? WHERE id = ?"
		if _, err := r.writeContext(ctx, "notification_configs", query, encoded, item.id); err != nil {
			return fmt.Errorf("save encrypted notification configuration %d: %w", item.id, err)
		}
	}
	return nil
}

// ReencryptAtRest rekeys stored webhook and channel credentials after the
// server encryption key changes.
func (r *SQLRepository) ReencryptAtRest(ctx context.Context, oldKey, newKey string) error {
	if r.database == nil || oldKey == "" || newKey == "" || oldKey == newKey {
		return errors.New("notification re-encryption requires a local database and distinct keys")
	}
	oldEncryptor := credentials.NewEncryptor(oldKey)
	newEncryptor := credentials.NewEncryptor(newKey)
	type item struct {
		id, userID int
		config     map[string]string
	}
	items := make([]item, 0)
	if err := r.readRows(ctx, `SELECT id, user_id, config FROM notification_configs ORDER BY id`, nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var entry item
			var encoded []byte
			if err := rows.Scan(&entry.id, &entry.userID, &encoded); err != nil {
				return fmt.Errorf("scan notification config for re-encryption: %w", err)
			}
			if err := json.Unmarshal(encoded, &entry.config); err != nil {
				return fmt.Errorf("decode notification config %d for re-encryption: %w", entry.id, err)
			}
			items = append(items, entry)
		}
		return rows.Err()
	}); err != nil {
		return fmt.Errorf("read notification configs for re-encryption: %w", err)
	}
	for _, entry := range items {
		changed := false
		for key, value := range entry.config {
			if !strings.HasPrefix(value, "enc:v1:") {
				continue
			}
			ciphertext := strings.TrimPrefix(value, "enc:v1:")
			plaintext, err := oldEncryptor.DecryptWithUserKey(ciphertext, entry.userID)
			if err != nil {
				if _, currentErr := newEncryptor.DecryptWithUserKey(ciphertext, entry.userID); currentErr == nil {
					continue
				}
				return fmt.Errorf("decrypt notification config %d field %q: %w", entry.id, key, err)
			}
			reencrypted, err := newEncryptor.EncryptWithUserKey(plaintext, entry.userID)
			if err != nil {
				return fmt.Errorf("encrypt notification config %d field %q: %w", entry.id, key, err)
			}
			entry.config[key] = "enc:v1:" + reencrypted
			changed = true
		}
		if !changed {
			continue
		}
		encoded, err := json.Marshal(entry.config)
		if err != nil {
			return fmt.Errorf("encode notification config %d for re-encryption: %w", entry.id, err)
		}
		if _, err := r.writeContext(ctx, "notification_configs", `UPDATE notification_configs SET config = ? WHERE id = ?`, encoded, entry.id); err != nil {
			return fmt.Errorf("save notification config %d after re-encryption: %w", entry.id, err)
		}
	}
	return nil
}

func hasPlaintextConfig(values map[string]string) bool {
	for _, value := range values {
		if value != "" && !strings.HasPrefix(value, "enc:v1:") {
			return true
		}
	}
	return false
}

// CreateConfig creates a new notification configuration
func (r *SQLRepository) CreateConfig(ctx context.Context, config *NotificationConfig) error {
	storedConfig, err := r.encryptConfig(config.Config, config.UserID)
	if err != nil {
		return fmt.Errorf("encrypt notification credentials: %w", err)
	}
	configJSON, err := json.Marshal(storedConfig)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	eventsJSON, err := json.Marshal(config.Events)
	if err != nil {
		return fmt.Errorf("failed to marshal events: %w", err)
	}

	query := `
		INSERT INTO notification_configs
		(user_id, project_id, name, type, enabled, config, events, filter, template, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	now := time.Now()
	if r.database.Dialect() == "postgres" || r.database.Dialect() == "postgresql" {
		query += " RETURNING id"
	}
	resolved, err := database.ResolveSQLTableNames(r.database.GetType(), query)
	if err != nil {
		return fmt.Errorf("resolve notification config insert: %w", err)
	}
	resolved = database.BindSQLPlaceholders(r.database.Dialect(), resolved)
	err = r.database.WriteForTable(ctx, "notification_configs", func(tx *sql.Tx) error {
		args := []any{
			config.UserID,
			config.ProjectID,
			config.Name,
			config.Type,
			config.Enabled,
			configJSON,
			eventsJSON,
			config.Filter,
			config.Template,
			now,
			now,
		}
		if r.database.Dialect() == "postgres" || r.database.Dialect() == "postgresql" {
			return tx.QueryRowContext(ctx, resolved, args...).Scan(&config.ID)
		}
		result, err := tx.ExecContext(ctx, resolved, args...)
		if err != nil {
			return err
		}
		id, err := result.LastInsertId()
		if err != nil {
			return err
		}
		config.ID = int(id)
		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to create config: %w", err)
	}
	config.CreatedAt = now
	config.UpdatedAt = now
	return nil
}

// GetConfig retrieves a notification configuration by ID
func (r *SQLRepository) GetConfig(ctx context.Context, id int) (*NotificationConfig, error) {
	query := `
		SELECT id, user_id, project_id, name, type, enabled, config, events, filter, template, created_at, updated_at
		FROM notification_configs
		WHERE id = ?
	`

	var config *NotificationConfig
	err := r.readRow(ctx, query, []any{id}, func(row *sql.Row) error {
		var err error
		config, err = r.scanConfig(row)
		return err
	})
	return config, err
}

// GetConfigsByUser retrieves all notification configs for a user
func (r *SQLRepository) GetConfigsByUser(ctx context.Context, userID int) ([]*NotificationConfig, error) {
	query := `
		SELECT id, user_id, project_id, name, type, enabled, config, events, filter, template, created_at, updated_at
		FROM notification_configs
		WHERE user_id = ? AND project_id IS NULL
		ORDER BY name
	`

	var configs []*NotificationConfig
	if err := r.readRows(ctx, query, []any{userID}, func(rows *sql.Rows) error {
		for rows.Next() {
			config, err := r.scanConfigRow(rows)
			if err != nil {
				return err
			}
			configs = append(configs, config)
		}
		return rows.Err()
	}); err != nil {
		return nil, fmt.Errorf("failed to query configs: %w", err)
	}

	return configs, nil
}

// GetConfigsByProject retrieves all notification configs for a project
func (r *SQLRepository) GetConfigsByProject(ctx context.Context, projectID int) ([]*NotificationConfig, error) {
	query := `
		SELECT id, user_id, project_id, name, type, enabled, config, events, filter, template, created_at, updated_at
		FROM notification_configs
		WHERE project_id = ? AND enabled = 1
		ORDER BY name
	`

	var configs []*NotificationConfig
	if err := r.readRows(ctx, query, []any{projectID}, func(rows *sql.Rows) error {
		for rows.Next() {
			config, err := r.scanConfigRow(rows)
			if err != nil {
				return err
			}
			configs = append(configs, config)
		}
		return rows.Err()
	}); err != nil {
		return nil, fmt.Errorf("failed to query configs: %w", err)
	}

	return configs, nil
}

// UpdateConfig updates a notification configuration
func (r *SQLRepository) UpdateConfig(ctx context.Context, config *NotificationConfig) error {
	storedConfig, err := r.encryptConfig(config.Config, config.UserID)
	if err != nil {
		return fmt.Errorf("encrypt notification credentials: %w", err)
	}
	configJSON, err := json.Marshal(storedConfig)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	eventsJSON, err := json.Marshal(config.Events)
	if err != nil {
		return fmt.Errorf("failed to marshal events: %w", err)
	}

	query := `
		UPDATE notification_configs
		SET name = ?, type = ?, enabled = ?, config = ?, events = ?, filter = ?, template = ?, updated_at = ?
		WHERE id = ?
	`

	now := time.Now()
	_, err = r.writeContext(ctx, "notification_configs", query,
		config.Name,
		config.Type,
		config.Enabled,
		configJSON,
		eventsJSON,
		config.Filter,
		config.Template,
		now,
		config.ID,
	)

	if err != nil {
		return fmt.Errorf("failed to update config: %w", err)
	}

	config.UpdatedAt = now
	return nil
}

// DeleteConfig deletes a notification configuration
func (r *SQLRepository) DeleteConfig(ctx context.Context, id int) error {
	query := `DELETE FROM notification_configs WHERE id = ?`

	_, err := r.writeContext(ctx, "notification_configs", query, id)
	if err != nil {
		return fmt.Errorf("failed to delete config: %w", err)
	}

	return nil
}

// LogNotification logs a sent notification
func (r *SQLRepository) LogNotification(ctx context.Context, log *NotificationLog) error {
	query := `
		INSERT INTO notification_logs
		(config_id, build_id, event, success, error, sent_at, duration)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`

	result, err := r.writeContext(ctx, "notification_logs", query,
		log.ConfigID,
		log.BuildID,
		log.Event,
		log.Success,
		log.Error,
		log.SentAt,
		log.Duration.Milliseconds(),
	)

	if err != nil {
		return fmt.Errorf("failed to log notification: %w", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return fmt.Errorf("failed to get log ID: %w", err)
	}

	log.ID = int(id)
	return nil
}

// GetNotificationLogs retrieves notification logs for a build
func (r *SQLRepository) GetNotificationLogs(ctx context.Context, buildID int) ([]*NotificationLog, error) {
	query := `
		SELECT id, config_id, build_id, event, success, error, sent_at, duration
		FROM notification_logs
		WHERE build_id = ?
		ORDER BY sent_at DESC
	`

	var logs []*NotificationLog
	if err := r.readRows(ctx, query, []any{buildID}, func(rows *sql.Rows) error {
		for rows.Next() {
			log, err := r.scanLog(rows)
			if err != nil {
				return err
			}
			logs = append(logs, log)
		}
		return rows.Err()
	}); err != nil {
		return nil, fmt.Errorf("failed to query logs: %w", err)
	}

	return logs, nil
}

func (r *SQLRepository) encryptConfig(values map[string]string, userID int) (map[string]string, error) {
	if r.encryptor == nil {
		return values, nil
	}
	result := make(map[string]string, len(values))
	for key, value := range values {
		if value == "" || strings.HasPrefix(value, "enc:v1:") {
			result[key] = value
			continue
		}
		value, err := r.encryptor.EncryptWithUserKey(value, userID)
		if err != nil {
			return nil, err
		}
		result[key] = "enc:v1:" + value
	}
	return result, nil
}

func (r *SQLRepository) decryptConfig(values map[string]string, userID int) (map[string]string, error) {
	result := make(map[string]string, len(values))
	for key, value := range values {
		if !strings.HasPrefix(value, "enc:v1:") {
			result[key] = value
			continue
		}
		if r.encryptor == nil {
			return nil, errors.New("notification credential encryption key is unavailable")
		}
		plaintext, err := r.encryptor.DecryptWithUserKey(strings.TrimPrefix(value, "enc:v1:"), userID)
		if err != nil {
			return nil, fmt.Errorf("decrypt notification credential %q: %w", key, err)
		}
		result[key] = plaintext
	}
	return result, nil
}

// scanConfig scans a single row into a NotificationConfig
func (r *SQLRepository) scanConfig(row *sql.Row) (*NotificationConfig, error) {
	var config NotificationConfig
	var projectID sql.NullInt64
	var configJSON, eventsJSON []byte
	var filter, template sql.NullString

	err := row.Scan(
		&config.ID,
		&config.UserID,
		&projectID,
		&config.Name,
		&config.Type,
		&config.Enabled,
		&configJSON,
		&eventsJSON,
		&filter,
		&template,
		&config.CreatedAt,
		&config.UpdatedAt,
	)

	if err == sql.ErrNoRows {
		return nil, ErrConfigNotFound
	}

	if err != nil {
		return nil, fmt.Errorf("failed to scan config: %w", err)
	}

	if projectID.Valid {
		pid := int(projectID.Int64)
		config.ProjectID = &pid
	}

	if err := json.Unmarshal(configJSON, &config.Config); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}
	config.Config, err = r.decryptConfig(config.Config, config.UserID)
	if err != nil {
		return nil, err
	}

	if err := json.Unmarshal(eventsJSON, &config.Events); err != nil {
		return nil, fmt.Errorf("failed to unmarshal events: %w", err)
	}

	if filter.Valid {
		config.Filter = filter.String
	}

	if template.Valid {
		config.Template = template.String
	}

	return &config, nil
}

// scanConfigRow scans a row from query results
func (r *SQLRepository) scanConfigRow(rows *sql.Rows) (*NotificationConfig, error) {
	var config NotificationConfig
	var projectID sql.NullInt64
	var configJSON, eventsJSON []byte
	var filter, template sql.NullString

	err := rows.Scan(
		&config.ID,
		&config.UserID,
		&projectID,
		&config.Name,
		&config.Type,
		&config.Enabled,
		&configJSON,
		&eventsJSON,
		&filter,
		&template,
		&config.CreatedAt,
		&config.UpdatedAt,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to scan config: %w", err)
	}

	if projectID.Valid {
		pid := int(projectID.Int64)
		config.ProjectID = &pid
	}

	if err := json.Unmarshal(configJSON, &config.Config); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}
	config.Config, err = r.decryptConfig(config.Config, config.UserID)
	if err != nil {
		return nil, err
	}

	if err := json.Unmarshal(eventsJSON, &config.Events); err != nil {
		return nil, fmt.Errorf("failed to unmarshal events: %w", err)
	}

	if filter.Valid {
		config.Filter = filter.String
	}

	if template.Valid {
		config.Template = template.String
	}

	return &config, nil
}

// scanLog scans a notification log row
func (r *SQLRepository) scanLog(rows *sql.Rows) (*NotificationLog, error) {
	var log NotificationLog
	var errorMsg sql.NullString
	var durationMs int64

	err := rows.Scan(
		&log.ID,
		&log.ConfigID,
		&log.BuildID,
		&log.Event,
		&log.Success,
		&errorMsg,
		&log.SentAt,
		&durationMs,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to scan log: %w", err)
	}

	if errorMsg.Valid {
		log.Error = errorMsg.String
	}

	log.Duration = time.Duration(durationMs) * time.Millisecond

	return &log, nil
}
