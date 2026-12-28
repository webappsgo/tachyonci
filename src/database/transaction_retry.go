package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	mysql "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
)

const serializableRetryBaseDelay = 10 * time.Millisecond

// WithSerializableRetry retries a serializable transaction after a known
// database serialization failure or deadlock.
func WithSerializableRetry(ctx context.Context, db *sql.DB, maxRetries int, fn func(*sql.Tx) error) error {
	if db == nil || fn == nil {
		return errors.New("serializable transaction requires a database and callback")
	}
	if maxRetries < 1 {
		return errors.New("serializable transaction requires at least one attempt")
	}
	for attempt := 0; attempt < maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
		if err != nil {
			return err
		}
		if err = fn(tx); err != nil {
			if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
				err = errors.Join(err, fmt.Errorf("rollback serializable transaction: %w", rollbackErr))
			}
			if !isSerializationError(err) || attempt == maxRetries-1 {
				return err
			}
			if err := waitForSerializationRetry(ctx, attempt); err != nil {
				return err
			}
			continue
		}
		if err = tx.Commit(); err != nil {
			if !isSerializationError(err) || attempt == maxRetries-1 {
				return err
			}
			if err := waitForSerializationRetry(ctx, attempt); err != nil {
				return err
			}
			continue
		}
		return nil
	}
	return errors.New("maximum serializable transaction retries exceeded")
}

func isSerializationError(err error) bool {
	if sqliteBusy(err) {
		return true
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) && postgresError.Code == "40001" {
		return true
	}
	var mysqlError *mysql.MySQLError
	if errors.As(err, &mysqlError) && mysqlError.Number == 1213 {
		return true
	}
	var sqlServerError interface {
		error
		SQLErrorNumber() int32
	}
	return errors.As(err, &sqlServerError) && sqlServerError.SQLErrorNumber() == 1205
}

func waitForSerializationRetry(ctx context.Context, attempt int) error {
	delay := time.Duration(attempt+1) * serializableRetryBaseDelay
	if delay == 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}
