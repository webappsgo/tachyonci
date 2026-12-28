package database

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"time"
)

// SetAppSecretValuesTx upserts shared application-secret values inside the
// caller's transaction and increments each row version.
func (d *Database) SetAppSecretValuesTx(ctx context.Context, tx *sql.Tx, values map[string]string) error {
	if d == nil || tx == nil {
		return fmt.Errorf("application-secret transaction is unavailable")
	}
	table, err := ResolveTableName(d.Dialect(), "app_secrets")
	if err != nil {
		return err
	}
	column := appSecretValueColumn(d.Dialect())
	statement := "INSERT INTO " + table + " (name, " + column + ", version, updated_at) VALUES (?, ?, 1, ?) ON CONFLICT (name) DO UPDATE SET " + column + " = excluded." + column + ", version = " + table + ".version + 1, updated_at = excluded.updated_at"
	switch d.Dialect() {
	case "mysql", "mariadb":
		statement = "INSERT INTO " + table + " (name, " + column + ", version, updated_at) VALUES (?, ?, 1, ?) ON DUPLICATE KEY UPDATE " + column + " = VALUES(" + column + "), version = version + 1, updated_at = VALUES(updated_at)"
	case "mssql", "sqlserver":
		statement = "MERGE " + table + " WITH (HOLDLOCK) AS target USING (SELECT @p1 AS name, @p2 AS secret_value, @p3 AS updated_at) AS source ON target.name = source.name WHEN MATCHED THEN UPDATE SET secret_value = source.secret_value, version = target.version + 1, updated_at = source.updated_at WHEN NOT MATCHED THEN INSERT (name, secret_value, version, updated_at) VALUES (source.name, source.secret_value, 1, source.updated_at);"
	}
	statement = BindSQLPlaceholders(d.Dialect(), statement)
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	for _, name := range names {
		if name == "" || len(name) > 128 {
			return fmt.Errorf("invalid application-secret name")
		}
		if _, err := tx.ExecContext(ctx, statement, name, values[name], timestamp); err != nil {
			return fmt.Errorf("write application secret %q: %w", name, err)
		}
	}
	return nil
}

// GetVersionedAppSecret returns one stored value and its update version.
func (d *Database) GetVersionedAppSecret(ctx context.Context, name string) (string, int64, bool, error) {
	if d == nil || name == "" || len(name) > 128 {
		return "", 0, false, fmt.Errorf("invalid application-secret lookup")
	}
	rows, err := d.Query(ctx, "SELECT "+appSecretValueColumn(d.Dialect())+", version FROM app_secrets WHERE name = ?", name)
	if err != nil {
		return "", 0, false, err
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return "", 0, false, err
		}
		return "", 0, false, nil
	}
	var value string
	var version int64
	if err := rows.Scan(&value, &version); err != nil {
		return "", 0, false, err
	}
	if rows.Next() {
		return "", 0, false, fmt.Errorf("application-secret name %q is not unique", name)
	}
	if err := rows.Err(); err != nil {
		return "", 0, false, err
	}
	return value, version, true, nil
}
