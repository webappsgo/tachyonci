package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ConsumeActorRateLimit atomically consumes one fixed-window slot for a
// sensitive action. Only a hash of the actor and operation is persisted.
func (d *Database) ConsumeActorRateLimit(ctx context.Context, actor, operation string, maximum int, now time.Time) (bool, error) {
	actor = strings.TrimSpace(actor)
	operation = strings.TrimSpace(operation)
	if actor == "" || operation == "" || maximum < 1 {
		return false, errors.New("invalid actor rate-limit request")
	}
	window := time.Hour
	windowStart := now.UTC().Truncate(window).Unix()
	digest := sha256.Sum256([]byte("tachyonci_sensitive|" + operation + "|" + actor))
	key := hex.EncodeToString(digest[:])
	table, keyColumn, _, _, err := rateLimitTableColumns(d.Dialect())
	if err != nil {
		return false, err
	}
	var allowed bool
	err = d.WriteForTable(ctx, "rate_limits", func(tx *sql.Tx) error {
		selectSQL := "SELECT count, window_start FROM " + table + " WHERE " + keyColumn + " = ?"
		switch d.Dialect() {
		case "postgres", "postgresql", "mysql", "mariadb":
			selectSQL += " FOR UPDATE"
		case "mssql", "sqlserver":
			selectSQL = "SELECT count, window_start FROM " + table + " WITH (UPDLOCK, HOLDLOCK) WHERE " + keyColumn + " = ?"
		}
		selectSQL = BindSQLPlaceholders(d.Dialect(), selectSQL)
		var count int
		var storedWindow int64
		readErr := tx.QueryRowContext(ctx, selectSQL, key).Scan(&count, &storedWindow)
		if readErr == sql.ErrNoRows {
			insertSQL := BindSQLPlaceholders(d.Dialect(), "INSERT INTO "+table+" ("+keyColumn+", count, prev_count, window_start, updated_at) VALUES (?, 1, 0, ?, ?)")
			if _, err := tx.ExecContext(ctx, insertSQL, key, windowStart, now.UTC().Unix()); err != nil {
				return fmt.Errorf("create actor rate-limit counter: %w", err)
			}
			allowed = true
			return nil
		}
		if readErr != nil {
			return fmt.Errorf("read actor rate-limit counter: %w", readErr)
		}
		if storedWindow != windowStart {
			count = 0
		}
		if count >= maximum {
			return nil
		}
		updateSQL := BindSQLPlaceholders(d.Dialect(), "UPDATE "+table+" SET count = ?, prev_count = 0, window_start = ?, updated_at = ? WHERE "+keyColumn+" = ?")
		if _, err := tx.ExecContext(ctx, updateSQL, count+1, windowStart, now.UTC().Unix(), key); err != nil {
			return fmt.Errorf("update actor rate-limit counter: %w", err)
		}
		allowed = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return allowed, nil
}
