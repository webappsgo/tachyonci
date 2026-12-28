package database

import (
	"context"
	"fmt"
)

func ensureRemoteUserActivitySchema(ctx context.Context, db schemaDB, dialect string) error {
	table, err := ResolveTableName(dialect, "user_activity")
	if err != nil {
		return err
	}
	var createdAt, occurredAt int
	var columnsQuery string
	switch dialect {
	case "postgres", "postgresql":
		columnsQuery = `SELECT COUNT(*) FILTER (WHERE column_name = 'created_at'), COUNT(*) FILTER (WHERE column_name = 'occurred_at') FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ?`
	case "mysql", "mariadb":
		columnsQuery = `SELECT COALESCE(SUM(column_name = 'created_at'), 0), COALESCE(SUM(column_name = 'occurred_at'), 0) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?`
	default:
		return fmt.Errorf("unsupported user activity migration dialect %q", dialect)
	}
	if err := queryRowRemoteSchema(ctx, db, dialect, columnsQuery, table).Scan(&createdAt, &occurredAt); err != nil {
		return fmt.Errorf("inspect user activity columns: %w", err)
	}
	if createdAt == 0 {
		defaultValue := "BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM NOW())::BIGINT)"
		if dialect == "mysql" || dialect == "mariadb" {
			defaultValue = "BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP())"
		}
		if _, err := execRemoteSchema(ctx, db, dialect, `ALTER TABLE user_activity ADD COLUMN created_at `+defaultValue); err != nil {
			return fmt.Errorf("add created_at column: %w", err)
		}
	}
	if occurredAt > 0 {
		if _, err := execRemoteSchema(ctx, db, dialect, `UPDATE user_activity SET created_at = occurred_at WHERE created_at = 0`); err != nil {
			return fmt.Errorf("copy legacy activity timestamps: %w", err)
		}
	}
	if dialect == "postgres" || dialect == "postgresql" {
		_, err := execRemoteSchema(ctx, db, dialect, `CREATE INDEX IF NOT EXISTS idx_user_activity_user ON user_activity(user_id, event_type, created_at DESC)`)
		return err
	}
	var indexCount int
	if err := queryRowRemoteSchema(ctx, db, dialect, `SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, table, "idx_user_activity_user").Scan(&indexCount); err != nil {
		return fmt.Errorf("inspect user activity index: %w", err)
	}
	if indexCount == 0 {
		if _, err := execRemoteSchema(ctx, db, dialect, `CREATE INDEX idx_user_activity_user ON user_activity(user_id, event_type, created_at)`); err != nil {
			return fmt.Errorf("create user activity index: %w", err)
		}
	}
	return nil
}
