package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var ErrStorageConnectionUnavailable = errors.New("storage connection is unavailable")

// LockStorageConnectionTx serializes project and artifact references with
// updates or revocation of the owning user's storage connection.
func (d *Database) LockStorageConnectionTx(ctx context.Context, tx *sql.Tx, userID int, id string) error {
	if d == nil || tx == nil || userID <= 0 {
		return ErrStorageConnectionUnavailable
	}
	prefix, rawID, found := strings.Cut(id, "_")
	if !found || prefix != "storage" {
		return ErrStorageConnectionUnavailable
	}
	numericID, err := strconv.Atoi(rawID)
	if err != nil || numericID <= 0 {
		return ErrStorageConnectionUnavailable
	}
	query := `UPDATE user_nodes SET name = name WHERE id = ? AND user_id = ? AND connection_type = 'storage'`
	query, err = ResolveSQLTableNames(d.GetType(), query)
	if err != nil {
		return err
	}
	query = BindSQLPlaceholders(d.Dialect(), query)
	if _, err := tx.ExecContext(ctx, query, numericID, userID); err != nil {
		return err
	}
	query = `SELECT COUNT(*) FROM user_nodes WHERE id = ? AND user_id = ? AND connection_type = 'storage'`
	query, err = ResolveSQLTableNames(d.GetType(), query)
	if err != nil {
		return err
	}
	query = BindSQLPlaceholders(d.Dialect(), query)
	var matches int
	if err := tx.QueryRowContext(ctx, query, numericID, userID).Scan(&matches); err != nil {
		return err
	}
	if matches != 1 {
		return ErrStorageConnectionUnavailable
	}
	return nil
}

// StorageConnectionInUseTx checks retained references while the corresponding
// storage connection row is locked by LockStorageConnectionTx.
func (d *Database) StorageConnectionInUseTx(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	if d == nil || tx == nil || id == "" {
		return false, fmt.Errorf("storage connection reference check is unavailable")
	}
	query := `SELECT (SELECT COUNT(*) FROM artifacts WHERE storage_connection_id = ?) + (SELECT COUNT(*) FROM projects WHERE storage_connection_id = ?)`
	query, err := ResolveSQLTableNames(d.GetType(), query)
	if err != nil {
		return false, err
	}
	query = BindSQLPlaceholders(d.Dialect(), query)
	var count int
	if err := tx.QueryRowContext(ctx, query, id, id).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}
