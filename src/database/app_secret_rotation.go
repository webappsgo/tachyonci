package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"time"
)

// AppSecretRecord describes the persisted value and rotation age of one secret.
type AppSecretRecord struct {
	Value        string
	Version      int64
	UpdatedAt    time.Time
	UpdatedAtRaw string
}

// GetAppSecretRecord reads one secret's value and version metadata consistently.
func (d *Database) GetAppSecretRecord(ctx context.Context, name string) (AppSecretRecord, bool, error) {
	if d == nil || strings.TrimSpace(name) == "" || len(name) > 128 {
		return AppSecretRecord{}, false, fmt.Errorf("invalid application secret name")
	}
	var record AppSecretRecord
	statement := "SELECT " + appSecretValueColumn(d.Dialect()) + ", version, updated_at FROM app_secrets WHERE name = ?"
	var updated any
	err := d.QueryRow(ctx, statement, name).Scan(&record.Value, &record.Version, &updated)
	if err == sql.ErrNoRows {
		return record, false, nil
	}
	if err != nil {
		return AppSecretRecord{}, false, fmt.Errorf("read application secret record %q: %w", name, err)
	}
	record.UpdatedAtRaw = appSecretTimestampText(updated)
	record.UpdatedAt, err = appSecretTimestamp(updated)
	if err != nil {
		return record, true, err
	}
	return record, true, nil
}

// GetAppSecretValues reads a set of secret rows in one query so a key ring
// cannot combine values from opposite sides of a rotation commit.
func (d *Database) GetAppSecretValues(ctx context.Context, names ...string) (map[string]string, error) {
	values := make(map[string]string, len(names))
	if d == nil || len(names) == 0 || len(names) > 32 {
		return nil, fmt.Errorf("invalid application secret names")
	}
	for _, name := range names {
		if strings.TrimSpace(name) == "" || len(name) > 128 {
			return nil, fmt.Errorf("invalid application secret name")
		}
	}
	marks := strings.TrimRight(strings.Repeat("?,", len(names)), ",")
	statement := "SELECT name, " + appSecretValueColumn(d.Dialect()) + " FROM app_secrets WHERE name IN (" + marks + ")"
	rows, err := d.Query(ctx, statement, stringArgs(names)...)
	if err != nil {
		return nil, fmt.Errorf("read application secret key ring: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			return nil, fmt.Errorf("read application secret key ring: %w", err)
		}
		values[name] = value
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read application secret key ring: %w", err)
	}
	return values, nil
}

// RotateAppSecret atomically records the recovery intent and prior value,
// installs the new value, and increments its shared version.
func (d *Database) RotateAppSecret(ctx context.Context, name string, size int, expectedVersion int64, grace time.Duration, intent string, now time.Time) ([]byte, error) {
	if d == nil || strings.TrimSpace(name) == "" || len(name) > 128 || size < 1 || size > 4096 || expectedVersion < 1 || grace <= 0 || strings.TrimSpace(intent) == "" {
		return nil, fmt.Errorf("invalid application secret rotation")
	}
	newSecret := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, newSecret); err != nil {
		return nil, fmt.Errorf("generate application secret rotation: %w", err)
	}
	return d.RotateAppSecretWithValue(ctx, name, newSecret, expectedVersion, grace, intent, now)
}

// RotateAppSecretWithValue persists a caller-prepared value under the same
// atomic previous-value and version transition as RotateAppSecret.
func (d *Database) RotateAppSecretWithValue(ctx context.Context, name string, newSecret []byte, expectedVersion int64, grace time.Duration, intent string, now time.Time) ([]byte, error) {
	return d.rotateAppSecretWithValues(ctx, name, newSecret, expectedVersion, grace, intent, now, nil)
}

// RotateInstallationSecretWithPGP atomically installs the new cluster root
// secret and its matching encrypted PGP private key in the shared store.
func (d *Database) RotateInstallationSecretWithPGP(ctx context.Context, newSecret []byte, expectedVersion int64, grace time.Duration, intent string, now time.Time, encryptedPrivate, public []byte) ([]byte, error) {
	if len(encryptedPrivate) == 0 || len(public) == 0 || len(encryptedPrivate) > 1<<20 || len(public) > 1<<20 {
		return nil, fmt.Errorf("invalid rotated security keypair material")
	}
	return d.rotateAppSecretWithValues(ctx, "installation_secret", newSecret, expectedVersion, grace, intent, now, map[string]string{
		"pgp_priv_enc": string(encryptedPrivate),
		"pgp_pub":      string(public),
	})
}

func (d *Database) rotateAppSecretWithValues(ctx context.Context, name string, newSecret []byte, expectedVersion int64, grace time.Duration, intent string, now time.Time, additional map[string]string) ([]byte, error) {
	if d == nil || strings.TrimSpace(name) == "" || len(name) > 128 || len(newSecret) < 1 || len(newSecret) > 4096 || expectedVersion < 1 || grace <= 0 || strings.TrimSpace(intent) == "" {
		return nil, fmt.Errorf("invalid application secret rotation")
	}
	encoded := base64.StdEncoding.EncodeToString(newSecret)
	now = now.UTC()
	write := func(tx appSecretTx, dialect string) error {
		current, err := queryAppSecretTx(ctx, tx, dialect, name)
		if err != nil {
			return err
		}
		if current.Version != expectedVersion {
			return fmt.Errorf("application secret %q changed during rotation", name)
		}
		previousUntilName := name + "_previous_until"
		_, hasPrevious, err := readAppSecretValueTx(ctx, tx, dialect, name+"_previous")
		if err != nil {
			return err
		}
		if previousUntil, found, err := readAppSecretValueTx(ctx, tx, dialect, previousUntilName); err != nil {
			return err
		} else if hasPrevious {
			if !found {
				return fmt.Errorf("application secret %q has a previous value without an expiry", name)
			}
			until, parseErr := time.Parse(time.RFC3339Nano, previousUntil)
			if parseErr != nil {
				return fmt.Errorf("application secret %q has an invalid previous-value expiry", name)
			}
			// Rotating the CSRF key replaces its previous key by contract.
			if name != "csrf_token_secret" {
				if now.Before(until) {
					return fmt.Errorf("application secret %q still has an active previous value", name)
				}
				return fmt.Errorf("application secret %q has an expired previous value awaiting retirement", name)
			}
		}
		if err := writeAppSecretValueTx(ctx, tx, dialect, name+"_previous", current.Value, now); err != nil {
			return err
		}
		if err := writeAppSecretValueTx(ctx, tx, dialect, previousUntilName, now.Add(grace).Format(time.RFC3339Nano), now); err != nil {
			return err
		}
		if err := writeAppSecretValueTx(ctx, tx, dialect, name+"_rotation_audit", intent, now); err != nil {
			return err
		}
		for rowName, value := range additional {
			if err := writeAppSecretValueTx(ctx, tx, dialect, rowName, value, now); err != nil {
				return err
			}
		}
		statement := "UPDATE app_secrets SET " + appSecretValueColumn(dialect) + " = ?, version = version + 1, updated_at = ? WHERE name = ? AND version = ?"
		result, err := execAppSecretSQL(ctx, tx, dialect, statement, encoded, now.Format(time.RFC3339Nano), name, expectedVersion)
		if err != nil {
			return fmt.Errorf("install rotated application secret %q: %w", name, err)
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return fmt.Errorf("application secret %q changed during rotation", name)
		}
		return nil
	}
	if err := d.Write(ctx, func(tx *sql.Tx) error { return write(tx, d.Dialect()) }); err != nil {
		return nil, err
	}
	return newSecret, nil
}

// BeginAppSecretRotationIntent records the actor and reason before a new
// encryption key is staged. It refuses to overwrite an active previous value.
func (d *Database) BeginAppSecretRotationIntent(ctx context.Context, name, intent string, now time.Time) error {
	if d == nil || (name != "encryption_key" && name != "installation_secret") || strings.TrimSpace(intent) == "" {
		return fmt.Errorf("invalid application secret rotation intent")
	}
	now = now.UTC()
	write := func(tx appSecretTx, dialect string) error {
		if _, found, err := readAppSecretValueTx(ctx, tx, dialect, name+"_previous"); err != nil {
			return err
		} else if found {
			return fmt.Errorf("application secret %q still has an active previous value", name)
		}
		if _, found, err := readAppSecretValueTx(ctx, tx, dialect, name+"_previous_until"); err != nil {
			return err
		} else if found {
			return fmt.Errorf("application secret %q has incomplete previous-value state", name)
		}
		return writeAppSecretValueTx(ctx, tx, dialect, name+"_rotation_audit", intent, now)
	}
	return d.Write(ctx, func(tx *sql.Tx) error { return write(tx, d.Dialect()) })
}

// CommitAppSecretRotationPrevious persists a prepared previous value and its
// grace deadline after the corresponding new key has been staged durably.
func (d *Database) CommitAppSecretRotationPrevious(ctx context.Context, name, previous, intent string, grace time.Duration, now time.Time) error {
	if d == nil || (name != "encryption_key" && name != "installation_secret") || strings.TrimSpace(previous) == "" || strings.TrimSpace(intent) == "" || grace <= 0 {
		return fmt.Errorf("invalid previous application secret rotation state")
	}
	now = now.UTC()
	write := func(tx appSecretTx, dialect string) error {
		storedIntent, found, err := readAppSecretValueTx(ctx, tx, dialect, name+"_rotation_audit")
		if err != nil {
			return err
		}
		if !found || storedIntent != intent {
			return fmt.Errorf("application secret %q rotation intent changed", name)
		}
		if _, found, err := readAppSecretValueTx(ctx, tx, dialect, name+"_previous"); err != nil {
			return err
		} else if found {
			return fmt.Errorf("application secret %q already has a previous value", name)
		}
		if err := writeAppSecretValueTx(ctx, tx, dialect, name+"_previous", previous, now); err != nil {
			return err
		}
		return writeAppSecretValueTx(ctx, tx, dialect, name+"_previous_until", now.Add(grace).Format(time.RFC3339Nano), now)
	}
	return d.Write(ctx, func(tx *sql.Tx) error { return write(tx, d.Dialect()) })
}

// CommitEncryptionKeyRotation atomically persists the wrapped previous key and
// the new key's cluster envelope in the remote shared secrets store.
func (d *Database) CommitEncryptionKeyRotation(ctx context.Context, previous, intent, clusterEnvelope, nodeID string, version int64, grace time.Duration, now time.Time) error {
	if d == nil || strings.TrimSpace(previous) == "" || !strings.HasPrefix(previous, "enc:v1:") || strings.TrimSpace(intent) == "" || strings.TrimSpace(clusterEnvelope) == "" || !strings.HasPrefix(clusterEnvelope, "enc:v1:") || strings.TrimSpace(nodeID) == "" || version < 2 || grace <= 0 {
		return fmt.Errorf("invalid encryption-key cluster rotation")
	}
	dialect := d.Dialect()
	secretsTable, err := ResolveTableName(dialect, "secrets")
	if err != nil {
		return fmt.Errorf("cluster secrets store is unavailable: %w", err)
	}
	now = now.UTC()
	write := func(tx appSecretTx) error {
		storedIntent, found, err := readAppSecretValueTx(ctx, tx, dialect, "encryption_key_rotation_audit")
		if err != nil {
			return err
		}
		if !found || storedIntent != intent {
			return fmt.Errorf("encryption-key rotation intent changed")
		}
		if _, found, err := readAppSecretValueTx(ctx, tx, dialect, "encryption_key_previous"); err != nil {
			return err
		} else if found {
			return fmt.Errorf("encryption key already has a previous value")
		}
		if err := writeAppSecretValueTx(ctx, tx, dialect, "encryption_key_previous", previous, now); err != nil {
			return err
		}
		if err := writeAppSecretValueTx(ctx, tx, dialect, "encryption_key_previous_until", now.Add(grace).Format(time.RFC3339Nano), now); err != nil {
			return err
		}
		if err := writeClusterEncryptionRotationTx(ctx, tx, dialect, secretsTable, clusterEnvelope, nodeID, version, now); err != nil {
			return err
		}
		return nil
	}
	return d.Write(ctx, func(tx *sql.Tx) error { return write(tx) })
}

func writeClusterEncryptionRotationTx(ctx context.Context, tx appSecretTx, dialect, table, envelope, nodeID string, version int64, now time.Time) error {
	keyColumn := `"key"`
	statement := "INSERT INTO " + table + " (" + keyColumn + ", value_enc, version, updated_at, updated_by) VALUES (?, ?, ?, ?, ?) ON CONFLICT (" + keyColumn + ") DO UPDATE SET value_enc = excluded.value_enc, version = excluded.version, updated_at = excluded.updated_at, updated_by = excluded.updated_by"
	switch dialect {
	case "mysql", "mariadb":
		keyColumn = "`key`"
		statement = "INSERT INTO " + table + " (" + keyColumn + ", value_enc, version, updated_at, updated_by) VALUES (?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE value_enc = VALUES(value_enc), version = VALUES(version), updated_at = VALUES(updated_at), updated_by = VALUES(updated_by)"
	case "mssql", "sqlserver":
		statement = "MERGE " + table + " WITH (HOLDLOCK) AS target USING (SELECT @p1 AS [key], @p2 AS value_enc, @p3 AS version, @p4 AS updated_at, @p5 AS updated_by) AS source ON target.[key] = source.[key] WHEN MATCHED THEN UPDATE SET value_enc = source.value_enc, version = source.version, updated_at = source.updated_at, updated_by = source.updated_by WHEN NOT MATCHED THEN INSERT ([key], value_enc, version, updated_at, updated_by) VALUES (source.[key], source.value_enc, source.version, source.updated_at, source.updated_by);"
	}
	statement = BindSQLPlaceholders(dialect, statement)
	if _, err := tx.ExecContext(ctx, statement, "security.encryption_key_rotation", envelope, version, now.Format(time.RFC3339Nano), nodeID); err != nil {
		return fmt.Errorf("write cluster encryption-key rotation envelope: %w", err)
	}
	return nil
}

// GetClusterEncryptionKeyRotation reads the pending cluster rotation envelope.
func (d *Database) GetClusterEncryptionKeyRotation(ctx context.Context) (string, int64, bool, error) {
	if d == nil {
		return "", 0, false, fmt.Errorf("cluster secrets store is unavailable")
	}
	table, err := ResolveTableName(d.Dialect(), "secrets")
	if err != nil {
		return "", 0, false, err
	}
	keyColumn := `"key"`
	if d.Dialect() == "mysql" || d.Dialect() == "mariadb" {
		keyColumn = "`key`"
	} else if d.Dialect() == "mssql" || d.Dialect() == "sqlserver" {
		keyColumn = "[key]"
	}
	statement := BindSQLPlaceholders(d.Dialect(), "SELECT value_enc, version FROM "+table+" WHERE "+keyColumn+" = ?")
	row, err := d.Query(ctx, statement, "security.encryption_key_rotation")
	if err != nil {
		return "", 0, false, fmt.Errorf("read cluster encryption-key update: %w", err)
	}
	defer func() { _ = row.Close() }()
	if !row.Next() {
		return "", 0, false, row.Err()
	}
	var value string
	var version int64
	if err := row.Scan(&value, &version); err != nil {
		return "", 0, false, err
	}
	if row.Next() {
		return "", 0, false, fmt.Errorf("cluster encryption-key update is not unique")
	}
	if err := row.Err(); err != nil {
		return "", 0, false, err
	}
	if !strings.HasPrefix(value, "enc:v1:") || version < 2 {
		return "", 0, false, fmt.Errorf("cluster encryption-key update is invalid")
	}
	return value, version, true, nil
}

// DeleteClusterEncryptionKeyRotation removes the envelope after all eligible
// cluster nodes have acknowledged the new key version or grace has expired.
func (d *Database) DeleteClusterEncryptionKeyRotation(ctx context.Context, version int64) error {
	if d == nil || version < 2 {
		return fmt.Errorf("invalid cluster encryption-key version")
	}
	table, err := ResolveTableName(d.Dialect(), "secrets")
	if err != nil {
		return err
	}
	keyColumn := `"key"`
	if d.Dialect() == "mysql" || d.Dialect() == "mariadb" {
		keyColumn = "`key`"
	} else if d.Dialect() == "mssql" || d.Dialect() == "sqlserver" {
		keyColumn = "[key]"
	}
	statement := BindSQLPlaceholders(d.Dialect(), "DELETE FROM "+table+" WHERE "+keyColumn+" = ? AND version = ?")
	return d.WriteForTable(ctx, "secrets", func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, statement, "security.encryption_key_rotation", version)
		if err != nil {
			return fmt.Errorf("delete cluster encryption-key update: %w", err)
		}
		if _, err := result.RowsAffected(); err != nil {
			return fmt.Errorf("check cluster encryption-key update deletion: %w", err)
		}
		return nil
	})
}

// AbortAppSecretRotationIntent removes an uncommitted intent after the caller
// has verified that neither a staged key nor a previous-value row exists.
func (d *Database) AbortAppSecretRotationIntent(ctx context.Context, name, intent string) error {
	if d == nil || (name != "encryption_key" && name != "installation_secret") || strings.TrimSpace(intent) == "" {
		return fmt.Errorf("invalid application secret rotation intent")
	}
	write := func(tx appSecretTx, dialect string) error {
		stored, found, err := readAppSecretValueTx(ctx, tx, dialect, name+"_rotation_audit")
		if err != nil || !found {
			return err
		}
		if stored != intent {
			return fmt.Errorf("application secret %q rotation intent changed", name)
		}
		if _, found, err := readAppSecretValueTx(ctx, tx, dialect, name+"_previous"); err != nil {
			return err
		} else if found {
			return fmt.Errorf("cannot abort application secret rotation after previous value persistence")
		}
		_, err = execAppSecretSQL(ctx, tx, dialect, "DELETE FROM app_secrets WHERE name = ?", name+"_rotation_audit")
		return err
	}
	return d.Write(ctx, func(tx *sql.Tx) error { return write(tx, d.Dialect()) })
}

// CompleteAppSecretRotationIntent removes a durable intent after the caller
// has written its audit event and a previous value is committed.
func (d *Database) CompleteAppSecretRotationIntent(ctx context.Context, name, intent string) error {
	if d == nil || (name != "encryption_key" && name != "installation_secret") || strings.TrimSpace(intent) == "" {
		return fmt.Errorf("invalid application secret rotation intent")
	}
	write := func(tx appSecretTx, dialect string) error {
		stored, found, err := readAppSecretValueTx(ctx, tx, dialect, name+"_rotation_audit")
		if err != nil || !found {
			return err
		}
		if stored != intent {
			return fmt.Errorf("application secret %q rotation intent changed", name)
		}
		if _, found, err := readAppSecretValueTx(ctx, tx, dialect, name+"_previous"); err != nil {
			return err
		} else if !found {
			return fmt.Errorf("application secret %q has no committed previous value", name)
		}
		_, err = execAppSecretSQL(ctx, tx, dialect, "DELETE FROM app_secrets WHERE name = ?", name+"_rotation_audit")
		return err
	}
	return d.Write(ctx, func(tx *sql.Tx) error { return write(tx, d.Dialect()) })
}

// RetireExpiredAppSecretPrevious removes an expired prior value and deadline.
func (d *Database) RetireExpiredAppSecretPrevious(ctx context.Context, name string, now time.Time) error {
	if d == nil || strings.TrimSpace(name) == "" || len(name) > 128 {
		return fmt.Errorf("invalid application secret name")
	}
	write := func(tx appSecretTx, dialect string) error {
		value, found, err := readAppSecretValueTx(ctx, tx, dialect, name+"_previous_until")
		if err != nil || !found {
			return err
		}
		until, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			return fmt.Errorf("parse prior secret expiry for %q: %w", name, err)
		}
		if now.Before(until) {
			return nil
		}
		for _, row := range []string{name + "_previous", name + "_previous_until"} {
			statement := "DELETE FROM app_secrets WHERE name = ?"
			if _, err := execAppSecretSQL(ctx, tx, dialect, statement, row); err != nil {
				return fmt.Errorf("retire prior application secret %q: %w", name, err)
			}
		}
		return nil
	}
	return d.Write(ctx, func(tx *sql.Tx) error { return write(tx, d.Dialect()) })
}

type appSecretTx interface {
	appSecretExecutor
	appSecretQueryer
}

func queryAppSecretTx(ctx context.Context, tx appSecretTx, dialect, name string) (AppSecretRecord, error) {
	statement := "SELECT " + appSecretValueColumn(dialect) + ", version FROM app_secrets WHERE name = ?"
	row, err := queryRowAppSecretSQL(ctx, tx, dialect, statement, name)
	if err != nil {
		return AppSecretRecord{}, err
	}
	var record AppSecretRecord
	if err := row.Scan(&record.Value, &record.Version); err != nil {
		return AppSecretRecord{}, fmt.Errorf("read application secret %q for rotation: %w", name, err)
	}
	return record, nil
}

func readAppSecretValueTx(ctx context.Context, tx appSecretTx, dialect, name string) (string, bool, error) {
	statement := "SELECT " + appSecretValueColumn(dialect) + " FROM app_secrets WHERE name = ?"
	row, err := queryRowAppSecretSQL(ctx, tx, dialect, statement, name)
	if err != nil {
		return "", false, err
	}
	var value string
	err = row.Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return value, err == nil, err
}

func writeAppSecretValueTx(ctx context.Context, tx appSecretTx, dialect, name, value string, now time.Time) error {
	delete := "DELETE FROM app_secrets WHERE name = ?"
	if _, err := execAppSecretSQL(ctx, tx, dialect, delete, name); err != nil {
		return err
	}
	insert := "INSERT INTO app_secrets (name, " + appSecretValueColumn(dialect) + ", version, updated_at) VALUES (?, ?, 1, ?)"
	if _, err := execAppSecretSQL(ctx, tx, dialect, insert, name, value, now.Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("write application secret rotation row %q: %w", name, err)
	}
	return nil
}

func appSecretTimestamp(value any) (time.Time, error) {
	switch typed := value.(type) {
	case time.Time:
		return typed.UTC(), nil
	case string:
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05"} {
			if parsed, err := time.Parse(layout, typed); err == nil {
				return parsed.UTC(), nil
			}
		}
	case []byte:
		return appSecretTimestamp(string(typed))
	}
	return time.Time{}, fmt.Errorf("parse application secret timestamp")
}

func appSecretTimestampText(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case []byte:
		return string(typed)
	case time.Time:
		return typed.Format(time.RFC3339Nano)
	default:
		return fmt.Sprint(value)
	}
}

func stringArgs(values []string) []any {
	args := make([]any, len(values))
	for index := range values {
		args[index] = values[index]
	}
	return args
}
