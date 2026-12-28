package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

type appSecretExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

type appSecretQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type AppSecretBackupRecord struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	Version   int64  `json:"version"`
	UpdatedAt string `json:"updated_at"`
}

func resolveAppSecretSQL(dialect, statement string) (string, error) {
	resolved, err := resolveRemoteTableReferences(dialect, statement)
	if err != nil {
		return "", err
	}
	return BindSQLPlaceholders(dialect, resolved), nil
}

func execAppSecretSQL(ctx context.Context, db appSecretExecutor, dialect, statement string, args ...any) (sql.Result, error) {
	resolved, err := resolveAppSecretSQL(dialect, statement)
	if err != nil {
		return nil, err
	}
	return db.ExecContext(ctx, resolved, args...)
}

func queryRowAppSecretSQL(ctx context.Context, db appSecretQueryer, dialect, statement string, args ...any) (*sql.Row, error) {
	resolved, err := resolveAppSecretSQL(dialect, statement)
	if err != nil {
		return nil, err
	}
	return db.QueryRowContext(ctx, resolved, args...), nil
}

// GetOrCreateAppSecret returns a database-shared random secret and reports
// whether this call created the persisted value.
func (d *Database) GetOrCreateAppSecret(ctx context.Context, name string, size int) ([]byte, bool, error) {
	if d == nil || strings.TrimSpace(name) == "" || len(name) > 128 {
		return nil, false, fmt.Errorf("invalid application secret name")
	}
	if size < 1 || size > 4096 {
		return nil, false, fmt.Errorf("invalid application secret size")
	}
	if store := d.sqliteServerStore(); store != nil {
		return getOrCreateSQLiteAppSecret(ctx, store, name, size)
	}
	valueColumn := appSecretValueColumn(d.Dialect())
	lookupQuery := "SELECT " + valueColumn + " FROM app_secrets WHERE name = ?"
	if d.dbType == "postgres" || d.dbType == "postgresql" || d.dbType == "mssql" || d.dbType == "sqlserver" {
		lookupQuery = BindSQLPlaceholders(d.Dialect(), lookupQuery)
	}

	var stored string
	err := d.QueryRow(ctx, lookupQuery, name).Scan(&stored)
	if err == nil {
		secret, decodeErr := decodeAppSecret(name, stored, size)
		return secret, false, decodeErr
	}
	if err != sql.ErrNoRows {
		return nil, false, fmt.Errorf("read application secret %q: %w", name, err)
	}

	candidate := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, candidate); err != nil {
		return nil, false, fmt.Errorf("generate application secret %q: %w", name, err)
	}
	encoded := base64.StdEncoding.EncodeToString(candidate)

	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	statement := "INSERT INTO app_secrets (name, " + valueColumn + ", updated_at) VALUES (?, ?, ?) ON CONFLICT (name) DO NOTHING"
	switch d.Dialect() {
	case "sqlite":
		statement = "INSERT OR IGNORE INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?)"
	case "postgres", "postgresql":
		statement = "INSERT INTO app_secrets (name, secret_value) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING"
	case "mysql", "mariadb":
		statement = "INSERT IGNORE INTO app_secrets (name, secret_value) VALUES (?, ?)"
	case "mssql", "sqlserver":
		statement = "MERGE dbo.app_secrets WITH (HOLDLOCK) AS target USING (VALUES (@p1, @p2)) AS source (name, secret_value) ON target.name = source.name WHEN NOT MATCHED THEN INSERT (name, secret_value) VALUES (source.name, source.secret_value);"
	}
	created := int64(0)
	if err := d.WriteForTable(ctx, "app_secrets", func(tx *sql.Tx) error {
		var result sql.Result
		var err error
		if d.Dialect() == "postgres" || d.Dialect() == "postgresql" || d.Dialect() == "mysql" || d.Dialect() == "mariadb" || d.Dialect() == "mssql" || d.Dialect() == "sqlserver" {
			result, err = execAppSecretSQL(ctx, tx, d.Dialect(), statement, name, encoded)
		} else {
			result, err = execAppSecretSQL(ctx, tx, d.Dialect(), statement, name, encoded, timestamp)
		}
		if err != nil {
			return fmt.Errorf("persist application secret %q: %w", name, err)
		}
		created, err = result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check application secret %q persistence: %w", name, err)
		}
		return nil
	}); err != nil {
		return nil, false, err
	}
	if err := d.QueryRow(ctx, lookupQuery, name).Scan(&stored); err != nil {
		return nil, false, fmt.Errorf("read persisted application secret %q: %w", name, err)
	}
	secret, err := decodeAppSecret(name, stored, size)
	if err != nil {
		return nil, false, err
	}
	return secret, created > 0, nil
}

// InitializeGeneratedAppSecrets creates every required generated application
// secret in one transaction and returns the stable persisted values.
func (d *Database) InitializeGeneratedAppSecrets(ctx context.Context) (map[string][]byte, map[string]bool, error) {
	if d == nil {
		return nil, nil, fmt.Errorf("application secret store is unavailable")
	}
	values := make(map[string][]byte, 3)
	created := make(map[string]bool, 3)
	initialize := func(tx *sql.Tx) error {
		for _, item := range []struct {
			name string
			size int
		}{
			{name: "installation_secret", size: 32},
			{name: "cookie_signing_key", size: 32},
			{name: "csrf_token_secret", size: 32},
		} {
			value, wasCreated, err := initializeAppSecretTx(ctx, tx, d.Dialect(), item.name, item.size)
			if err != nil {
				return err
			}
			values[item.name] = value
			created[item.name] = wasCreated
		}
		return nil
	}
	if err := d.WriteForTable(ctx, "app_secrets", initialize); err != nil {
		return nil, nil, err
	}
	return values, created, nil
}

func initializeAppSecretTx(ctx context.Context, tx *sql.Tx, dialect, name string, size int) ([]byte, bool, error) {
	column := appSecretValueColumn(dialect)
	lookup, insert := "SELECT "+column+" FROM app_secrets WHERE name = ?", ""
	if dialect == "postgres" || dialect == "postgresql" || dialect == "mssql" || dialect == "sqlserver" {
		lookup = BindSQLPlaceholders(dialect, lookup)
	}
	var stored string
	row, err := queryRowAppSecretSQL(ctx, tx, dialect, lookup, name)
	if err != nil {
		return nil, false, err
	}
	if err := row.Scan(&stored); err == nil {
		secret, err := decodeAppSecret(name, stored, size)
		return secret, false, err
	} else if err != sql.ErrNoRows {
		return nil, false, fmt.Errorf("read application secret %q: %w", name, err)
	}
	candidate := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, candidate); err != nil {
		return nil, false, fmt.Errorf("generate application secret %q: %w", name, err)
	}
	encoded := base64.StdEncoding.EncodeToString(candidate)
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	switch dialect {
	case "sqlite":
		insert = "INSERT OR IGNORE INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?)"
	case "postgres", "postgresql":
		insert = "INSERT INTO app_secrets (name, secret_value) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING"
	case "mysql", "mariadb":
		insert = "INSERT IGNORE INTO app_secrets (name, secret_value) VALUES (?, ?)"
	case "mssql", "sqlserver":
		insert = "MERGE dbo.app_secrets WITH (HOLDLOCK) AS target USING (VALUES (@p1, @p2)) AS source (name, secret_value) ON target.name = source.name WHEN NOT MATCHED THEN INSERT (name, secret_value) VALUES (source.name, source.secret_value);"
	default:
		return nil, false, fmt.Errorf("application secret initialization is unsupported for database dialect %q", dialect)
	}
	var result sql.Result
	if dialect == "sqlite" {
		result, err = execAppSecretSQL(ctx, tx, dialect, insert, name, encoded, timestamp)
	} else {
		result, err = execAppSecretSQL(ctx, tx, dialect, insert, name, encoded)
	}
	if err != nil {
		return nil, false, fmt.Errorf("persist application secret %q: %w", name, err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return nil, false, fmt.Errorf("check application secret %q persistence: %w", name, err)
	}
	row, err = queryRowAppSecretSQL(ctx, tx, dialect, lookup, name)
	if err != nil {
		return nil, false, err
	}
	if err := row.Scan(&stored); err != nil {
		return nil, false, fmt.Errorf("read persisted application secret %q: %w", name, err)
	}
	secret, err := decodeAppSecret(name, stored, size)
	return secret, rows > 0, err
}

// GetAppSecretValue reads a named application secret without decoding it.
func (d *Database) GetAppSecretValue(ctx context.Context, name string) (string, bool, error) {
	if d == nil || strings.TrimSpace(name) == "" || len(name) > 128 {
		return "", false, fmt.Errorf("invalid application secret name")
	}
	valueColumn := appSecretValueColumn(d.Dialect())
	query := "SELECT " + valueColumn + " FROM app_secrets WHERE name = ?"
	if d.dbType == "postgres" || d.dbType == "postgresql" || d.dbType == "mssql" || d.dbType == "sqlserver" {
		query = BindSQLPlaceholders(d.Dialect(), query)
	}
	var value string
	err := d.QueryRow(ctx, query, name).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read application secret %q: %w", name, err)
	}
	return value, true, nil
}

// ListAppSecretValues returns every persisted application secret value keyed
// by its database name. It never decodes or logs the stored values.
func (d *Database) ListAppSecretValues(ctx context.Context) (map[string]string, error) {
	values := make(map[string]string)
	if d == nil {
		return nil, fmt.Errorf("application secret store is unavailable")
	}
	read := func(query func(string, ...any) (*sql.Rows, error), valueColumn string) error {
		rows, err := query("SELECT name, " + valueColumn + " FROM app_secrets ORDER BY name")
		if err != nil {
			return fmt.Errorf("list application secrets: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var name, value string
			if err := rows.Scan(&name, &value); err != nil {
				return fmt.Errorf("read application secret row: %w", err)
			}
			values[name] = value
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("read application secret rows: %w", err)
		}
		return nil
	}
	if err := read(func(statement string, args ...any) (*sql.Rows, error) {
		return d.Query(ctx, statement, args...)
	}, appSecretValueColumn(d.Dialect())); err != nil {
		return nil, err
	}
	return values, nil
}

// ExportAppSecretsJSON returns every application-secret row in a stable JSON
// form for encrypted or operator-controlled backups.
func (d *Database) ExportAppSecretsJSON(ctx context.Context) ([]byte, error) {
	rows, err := d.Query(ctx, "SELECT name, "+appSecretValueColumn(d.Dialect())+", version, updated_at FROM app_secrets ORDER BY name")
	if err != nil {
		return nil, fmt.Errorf("query application secrets for backup: %w", err)
	}
	defer func() { _ = rows.Close() }()
	records := make([]AppSecretBackupRecord, 0)
	for rows.Next() {
		var record AppSecretBackupRecord
		if err := rows.Scan(&record.Name, &record.Value, &record.Version, &record.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan application secret for backup: %w", err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read application secrets for backup: %w", err)
	}
	data, err := json.Marshal(records)
	if err != nil {
		return nil, fmt.Errorf("encode application secrets for backup: %w", err)
	}
	return data, nil
}

// ImportAppSecretsIfEmpty applies a backup snapshot only when the destination
// has no application-secret rows, preserving a live remote cluster's values.
func (d *Database) ImportAppSecretsIfEmpty(ctx context.Context, records []AppSecretBackupRecord) (bool, error) {
	if len(records) == 0 {
		return false, nil
	}
	ordered := append([]AppSecretBackupRecord(nil), records...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Name < ordered[j].Name })
	seen := make(map[string]struct{}, len(ordered))
	for _, record := range ordered {
		if strings.TrimSpace(record.Name) == "" || len(record.Name) > 128 || record.Version < 1 || strings.TrimSpace(record.UpdatedAt) == "" {
			return false, fmt.Errorf("backup contains an invalid application-secret record")
		}
		if _, exists := seen[record.Name]; exists {
			return false, fmt.Errorf("backup repeats application-secret record %q", record.Name)
		}
		seen[record.Name] = struct{}{}
	}
	imported := false
	err := d.WriteForTable(ctx, "app_secrets", func(tx *sql.Tx) error {
		table, err := ResolveTableName(d.Dialect(), "app_secrets")
		if err != nil {
			return err
		}
		var count int
		query := BindSQLPlaceholders(d.Dialect(), "SELECT COUNT(*) FROM "+table)
		if err := tx.QueryRowContext(ctx, query).Scan(&count); err != nil {
			return fmt.Errorf("check destination application secrets: %w", err)
		}
		if count != 0 {
			return nil
		}
		column := appSecretValueColumn(d.Dialect())
		insert := BindSQLPlaceholders(d.Dialect(), "INSERT INTO "+table+" (name, "+column+", version, updated_at) VALUES (?, ?, ?, ?)")
		for _, record := range ordered {
			if _, err := tx.ExecContext(ctx, insert, record.Name, record.Value, record.Version, record.UpdatedAt); err != nil {
				return fmt.Errorf("restore application secret %q: %w", record.Name, err)
			}
		}
		imported = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return imported, nil
}

// RecordAppSecretRevocations records the secret versions a removed node could
// still hold, including any newer current version read from the shared store.
func (d *Database) RecordAppSecretRevocations(ctx context.Context, nodeID string, reported map[string]int64) error {
	if d == nil || strings.TrimSpace(nodeID) == "" || len(nodeID) > 255 {
		return fmt.Errorf("invalid application secret revocation node")
	}
	write := func(exec func(string, ...any) (sql.Result, error), queryRow func(string, ...any) *sql.Row, dialect string) error {
		names := []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		for _, name := range names {
			var current int64
			lookup := "SELECT version FROM app_secrets WHERE name = ?"
			if dialect == "postgres" || dialect == "postgresql" || dialect == "mssql" || dialect == "sqlserver" {
				lookup = BindSQLPlaceholders(dialect, lookup)
			}
			resolvedLookup, err := resolveAppSecretSQL(dialect, lookup)
			if err != nil {
				return err
			}
			err = queryRow(resolvedLookup, name).Scan(&current)
			if err == sql.ErrNoRows {
				continue
			}
			if err != nil {
				return fmt.Errorf("read current version of application secret %q: %w", name, err)
			}
			versions := map[int64]struct{}{current: {}}
			if version, ok := reported[name]; ok && version > 0 {
				versions[version] = struct{}{}
			}
			for version := range versions {
				statement := `INSERT INTO app_secret_revocations (name, version, node_id, revoked_at) VALUES (?, ?, ?, ?) ON CONFLICT (name, version, node_id) DO NOTHING`
				args := []any{name, version, nodeID, now}
				switch dialect {
				case "sqlite":
					statement = "INSERT OR IGNORE INTO app_secret_revocations (name, version, node_id, revoked_at) VALUES (?, ?, ?, ?)"
				case "postgres", "postgresql":
					statement = `INSERT INTO app_secret_revocations (name, version, node_id, revoked_at) VALUES ($1, $2, $3, $4) ON CONFLICT (name, version, node_id) DO NOTHING`
				case "mysql", "mariadb":
					statement = `INSERT IGNORE INTO app_secret_revocations (name, version, node_id, revoked_at) VALUES (?, ?, ?, ?)`
				case "mssql", "sqlserver":
					statement = `MERGE dbo.app_secret_revocations WITH (HOLDLOCK) AS target USING (VALUES (@p1, @p2, @p3, @p4)) AS source (name, version, node_id, revoked_at) ON target.name = source.name AND target.version = source.version AND target.node_id = source.node_id WHEN NOT MATCHED THEN INSERT (name, version, node_id, revoked_at) VALUES (source.name, source.version, source.node_id, source.revoked_at);`
				}
				resolvedStatement, err := resolveAppSecretSQL(dialect, statement)
				if err != nil {
					return err
				}
				if _, err := exec(resolvedStatement, args...); err != nil {
					return fmt.Errorf("record revoked version for application secret %q: %w", name, err)
				}
			}
		}
		return nil
	}
	return d.WriteForTable(ctx, "app_secret_revocations", func(tx *sql.Tx) error {
		return write(func(statement string, args ...any) (sql.Result, error) {
			return tx.ExecContext(ctx, statement, args...)
		}, func(statement string, args ...any) *sql.Row { return tx.QueryRowContext(ctx, statement, args...) }, d.Dialect())
	})
}

// RemoveClusterNodeWithRevocations atomically deletes a node and revokes every
// reported and current application-secret version that it could still hold.
func (d *Database) RemoveClusterNodeWithRevocations(ctx context.Context, nodeID string, reported map[string]int64) error {
	if d == nil || strings.TrimSpace(nodeID) == "" || len(nodeID) > 255 {
		return fmt.Errorf("invalid cluster node")
	}
	dialect := d.Dialect()
	return d.Write(ctx, func(tx *sql.Tx) error {
		resolve := func(statement string) (string, error) {
			return resolveAppSecretSQL(dialect, statement)
		}
		deleteStatement, err := resolve("DELETE FROM nodes WHERE id = ?")
		if err != nil {
			return err
		}
		deleted, err := tx.ExecContext(ctx, deleteStatement, nodeID)
		if err != nil {
			return fmt.Errorf("delete leaving cluster node: %w", err)
		}
		count, err := deleted.RowsAffected()
		if err != nil {
			return fmt.Errorf("check leaving cluster node deletion: %w", err)
		}
		if count != 1 {
			return fmt.Errorf("leaving cluster node was not present")
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
			lookup, err := resolve("SELECT version FROM app_secrets WHERE name = ?")
			if err != nil {
				return err
			}
			var current int64
			err = tx.QueryRowContext(ctx, lookup, name).Scan(&current)
			if err == sql.ErrNoRows {
				continue
			}
			if err != nil {
				return fmt.Errorf("read current version of application secret %q: %w", name, err)
			}
			versions := map[int64]struct{}{current: {}}
			if version := reported[name]; version > 0 {
				versions[version] = struct{}{}
			}
			for version := range versions {
				statement := `INSERT INTO app_secret_revocations (name, version, node_id, revoked_at) VALUES (?, ?, ?, ?) ON CONFLICT (name, version, node_id) DO NOTHING`
				switch dialect {
				case "sqlite":
					statement = `INSERT OR IGNORE INTO app_secret_revocations (name, version, node_id, revoked_at) VALUES (?, ?, ?, ?)`
				case "mysql", "mariadb":
					statement = `INSERT IGNORE INTO app_secret_revocations (name, version, node_id, revoked_at) VALUES (?, ?, ?, ?)`
				case "mssql", "sqlserver":
					statement = `MERGE dbo.app_secret_revocations WITH (HOLDLOCK) AS target USING (VALUES (@p1, @p2, @p3, @p4)) AS source (name, version, node_id, revoked_at) ON target.name = source.name AND target.version = source.version AND target.node_id = source.node_id WHEN NOT MATCHED THEN INSERT (name, version, node_id, revoked_at) VALUES (source.name, source.version, source.node_id, source.revoked_at);`
				}
				insert, err := resolve(statement)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, insert, name, version, nodeID, now); err != nil {
					return fmt.Errorf("record revoked version for application secret %q: %w", name, err)
				}
			}
		}
		return nil
	})
}

// PruneClusterNode records every secret version a stale node could hold and
// deletes that node in the same transaction. A concurrent heartbeat cancels
// the removal before any revocation is committed.
func (d *Database) PruneClusterNode(ctx context.Context, nodeID string, reported map[string]int64, cutoff time.Time) (bool, error) {
	if d == nil || strings.TrimSpace(nodeID) == "" || len(nodeID) > 255 {
		return false, fmt.Errorf("invalid cluster node")
	}
	dialect := d.Dialect()
	var removed bool
	err := d.Write(ctx, func(tx *sql.Tx) error {
		resolve := func(query string) (string, error) {
			resolved, err := resolveRemoteTableReferences(dialect, query)
			if err != nil {
				return "", err
			}
			return BindSQLPlaceholders(dialect, resolved), nil
		}
		for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
			var current int64
			query, err := resolve("SELECT version FROM app_secrets WHERE name = ?")
			if err != nil {
				return err
			}
			err = tx.QueryRowContext(ctx, query, name).Scan(&current)
			if err == sql.ErrNoRows {
				continue
			}
			if err != nil {
				return fmt.Errorf("read current application secret version: %w", err)
			}
			versions := map[int64]struct{}{current: {}}
			if version := reported[name]; version > 0 {
				versions[version] = struct{}{}
			}
			for version := range versions {
				statement := "INSERT INTO app_secret_revocations (name, version, node_id, revoked_at) VALUES (?, ?, ?, ?) ON CONFLICT (name, version, node_id) DO NOTHING"
				if dialect == "mysql" || dialect == "mariadb" {
					statement = "INSERT IGNORE INTO app_secret_revocations (name, version, node_id, revoked_at) VALUES (?, ?, ?, ?)"
				}
				if dialect == "mssql" || dialect == "sqlserver" {
					statement = "MERGE app_secret_revocations WITH (HOLDLOCK) AS target USING (VALUES (@p1, @p2, @p3, @p4)) AS source (name, version, node_id, revoked_at) ON target.name = source.name AND target.version = source.version AND target.node_id = source.node_id WHEN NOT MATCHED THEN INSERT (name, version, node_id, revoked_at) VALUES (source.name, source.version, source.node_id, source.revoked_at);"
				}
				statement, err = resolve(statement)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, statement, name, version, nodeID, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
					return fmt.Errorf("record node secret revocation: %w", err)
				}
			}
		}
		query, err := resolve("DELETE FROM nodes WHERE id = ? AND (last_heartbeat < ? OR last_heartbeat IS NULL)")
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, query, nodeID, cutoff)
		if err != nil {
			return fmt.Errorf("delete stale cluster node: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		removed = count == 1
		if !removed {
			return errClusterNodeHeartbeatAdvanced
		}
		return nil
	})
	if errors.Is(err, errClusterNodeHeartbeatAdvanced) {
		return false, nil
	}
	return removed, err
}

var errClusterNodeHeartbeatAdvanced = fmt.Errorf("cluster node heartbeat advanced during pruning")

func ensureRemoteAppSecretSchema(ctx context.Context, db schemaDB, dialect string) error {
	var statements []string
	switch dialect {
	case "postgres":
		statements = []string{
			`ALTER TABLE app_secrets ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1`,
			`ALTER TABLE app_secrets ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP`,
			`CREATE TABLE IF NOT EXISTS app_secret_revocations (name VARCHAR(128) NOT NULL, version BIGINT NOT NULL, node_id VARCHAR(255) NOT NULL, revoked_at TIMESTAMPTZ NOT NULL, PRIMARY KEY (name, version, node_id))`,
		}
	case "mysql":
		statements = []string{
			`ALTER TABLE app_secrets ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1`,
			`ALTER TABLE app_secrets ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP`,
			`CREATE TABLE IF NOT EXISTS app_secret_revocations (name VARCHAR(128) NOT NULL, version BIGINT NOT NULL, node_id VARCHAR(255) NOT NULL, revoked_at TIMESTAMP NOT NULL, PRIMARY KEY (name, version, node_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		}
	case "mssql":
		statements = []string{
			`IF COL_LENGTH(N'dbo.srv_app_secrets', N'version') IS NULL ALTER TABLE dbo.srv_app_secrets ADD version BIGINT NOT NULL CONSTRAINT DF_app_secrets_version DEFAULT 1`,
			`IF COL_LENGTH(N'dbo.srv_app_secrets', N'updated_at') IS NULL ALTER TABLE dbo.srv_app_secrets ADD updated_at DATETIME2 NOT NULL CONSTRAINT DF_app_secrets_updated_at DEFAULT SYSUTCDATETIME()`,
			`IF OBJECT_ID(N'dbo.srv_app_secret_revocations', N'U') IS NULL CREATE TABLE dbo.srv_app_secret_revocations (name NVARCHAR(128) NOT NULL, version BIGINT NOT NULL, node_id NVARCHAR(255) NOT NULL, revoked_at DATETIME2 NOT NULL, CONSTRAINT PK_app_secret_revocations PRIMARY KEY (name, version, node_id))`,
		}
	default:
		return fmt.Errorf("unsupported remote app secret dialect %q", dialect)
	}
	for _, statement := range statements {
		if _, err := execRemoteSchema(ctx, db, dialect, statement); err != nil {
			return fmt.Errorf("ensure remote application secret schema: %w", err)
		}
	}
	return nil
}

// SetAppSecretValue writes a named application secret using an upsert.
func (d *Database) SetAppSecretValue(ctx context.Context, name, value string) error {
	if d == nil || strings.TrimSpace(name) == "" || len(name) > 128 {
		return fmt.Errorf("invalid application secret name")
	}
	statement := "INSERT INTO app_secrets (name, secret_value) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET secret_value = excluded.secret_value"
	switch d.Dialect() {
	case "sqlite":
		statement = "INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value, version = app_secrets.version + 1, updated_at = excluded.updated_at"
	case "postgres", "postgresql":
		statement = "INSERT INTO app_secrets (name, secret_value) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET secret_value = EXCLUDED.secret_value, version = app_secrets.version + 1, updated_at = CURRENT_TIMESTAMP"
	case "mysql", "mariadb":
		statement = "INSERT INTO app_secrets (name, secret_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE secret_value = VALUES(secret_value), version = version + 1, updated_at = CURRENT_TIMESTAMP"
	case "mssql", "sqlserver":
		statement = "MERGE dbo.app_secrets WITH (HOLDLOCK) AS target USING (VALUES (@p1, @p2)) AS source (name, secret_value) ON target.name = source.name WHEN MATCHED THEN UPDATE SET secret_value = source.secret_value, version = target.version + 1, updated_at = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (name, secret_value) VALUES (source.name, source.secret_value);"
	}
	return d.WriteForTable(ctx, "app_secrets", func(tx *sql.Tx) error {
		var err error
		if d.Dialect() == "sqlite" {
			_, err = execAppSecretSQL(ctx, tx, d.Dialect(), statement, name, value, time.Now().UTC().Format(time.RFC3339Nano))
		} else {
			_, err = execAppSecretSQL(ctx, tx, d.Dialect(), statement, name, value)
		}
		if err != nil {
			return fmt.Errorf("write application secret %q: %w", name, err)
		}
		return nil
	})
}

// DeleteAppSecretValue removes one named application secret.
func (d *Database) DeleteAppSecretValue(ctx context.Context, name string) error {
	if d == nil || strings.TrimSpace(name) == "" || len(name) > 128 {
		return fmt.Errorf("invalid application secret name")
	}
	statement := "DELETE FROM app_secrets WHERE name = ?"
	return d.WriteForTable(ctx, "app_secrets", func(tx *sql.Tx) error {
		if _, err := execAppSecretSQL(ctx, tx, d.Dialect(), statement, name); err != nil {
			return fmt.Errorf("delete application secret %q: %w", name, err)
		}
		return nil
	})
}

func (d *Database) sqliteServerStore() *SQLiteStore {
	if d == nil {
		return nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.serverStore
}

func getOrCreateSQLiteAppSecret(ctx context.Context, store *SQLiteStore, name string, size int) ([]byte, bool, error) {
	var stored string
	created := false
	err := store.Write(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, "SELECT value FROM app_secrets WHERE name = ?", name).Scan(&stored); err == nil {
			return nil
		} else if err != sql.ErrNoRows {
			return fmt.Errorf("read application secret %q: %w", name, err)
		}

		candidate := make([]byte, size)
		if _, err := io.ReadFull(rand.Reader, candidate); err != nil {
			return fmt.Errorf("generate application secret %q: %w", name, err)
		}
		encoded := base64.StdEncoding.EncodeToString(candidate)
		timestamp := time.Now().UTC().Format(time.RFC3339Nano)
		result, err := tx.ExecContext(ctx, "INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?) ON CONFLICT (name) DO NOTHING", name, encoded, timestamp)
		if err != nil {
			return fmt.Errorf("persist application secret %q: %w", name, err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check application secret %q persistence: %w", name, err)
		}
		created = rows > 0
		if err := tx.QueryRowContext(ctx, "SELECT value FROM app_secrets WHERE name = ?", name).Scan(&stored); err != nil {
			return fmt.Errorf("read persisted application secret %q: %w", name, err)
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	secret, err := decodeAppSecret(name, stored, size)
	if err != nil {
		return nil, false, err
	}
	return secret, created, nil
}

func appSecretValueColumn(dialect string) string {
	if dialect == "sqlite" {
		return "value"
	}
	return "secret_value"
}

func migrateSQLiteAppSecrets(ctx context.Context, db *sql.DB) error {
	columns := make(map[string]bool)
	rows, err := db.QueryContext(ctx, "PRAGMA table_info(app_secrets)")
	if err != nil {
		return err
	}
	for rows.Next() {
		var ordinal int
		var name, columnType string
		var notNull, primaryKey int
		var defaultValue sql.NullString
		if err := rows.Scan(&ordinal, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(columns) == 0 {
		return fmt.Errorf("app_secrets table is missing")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := func() error {
		if !columns["value"] {
			if _, err := tx.ExecContext(ctx, "ALTER TABLE app_secrets ADD COLUMN value TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
			if columns["secret_value"] {
				if _, err := tx.ExecContext(ctx, "UPDATE app_secrets SET value = secret_value"); err != nil {
					return err
				}
			}
		}
		if !columns["version"] {
			if _, err := tx.ExecContext(ctx, "ALTER TABLE app_secrets ADD COLUMN version INTEGER NOT NULL DEFAULT 1"); err != nil {
				return err
			}
		}
		if !columns["updated_at"] {
			if _, err := tx.ExecContext(ctx, "ALTER TABLE app_secrets ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
			if columns["created_at"] {
				if _, err := tx.ExecContext(ctx, "UPDATE app_secrets SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', created_at)"); err != nil {
					return err
				}
			} else if _, err := tx.ExecContext(ctx, "UPDATE app_secrets SET updated_at = CURRENT_TIMESTAMP"); err != nil {
				return err
			}
		}
		return nil
	}(); err != nil {
		return err
	}
	return tx.Commit()
}

func decodeAppSecret(name, encoded string, expectedSize int) ([]byte, error) {
	secret, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode application secret %q: %w", name, err)
	}
	if len(secret) != expectedSize {
		return nil, fmt.Errorf("application secret %q has %d bytes; expected %d", name, len(secret), expectedSize)
	}
	return secret, nil
}
