package database

import (
	"context"
	"database/sql"
	"fmt"
)

// RecordWebhookDelivery inserts one durable provider delivery identifier.
func (d *Database) RecordWebhookDelivery(ctx context.Context, provider, deliveryID string, receivedAt int64) (bool, error) {
	if provider == "" || deliveryID == "" {
		return false, fmt.Errorf("webhook delivery identity is empty")
	}
	table, err := ResolveTableName(d.GetType(), "webhook_deliveries")
	if err != nil {
		return false, err
	}
	query := "INSERT INTO " + table + " (provider, delivery_id, received_at) VALUES (?, ?, ?) ON CONFLICT (provider, delivery_id) DO NOTHING"
	if d.GetType() == "mysql" || d.GetType() == "mariadb" {
		query = "INSERT IGNORE INTO " + table + " (provider, delivery_id, received_at) VALUES (?, ?, ?)"
	}
	if d.GetType() == "mssql" || d.GetType() == "sqlserver" {
		query = "MERGE " + table + " WITH (HOLDLOCK) AS target USING (SELECT ? AS provider, ? AS delivery_id, ? AS received_at) AS source ON target.provider = source.provider AND target.delivery_id = source.delivery_id WHEN NOT MATCHED THEN INSERT (provider, delivery_id, received_at) VALUES (source.provider, source.delivery_id, source.received_at);"
	}
	var inserted bool
	err = d.WriteForTable(ctx, "webhook_deliveries", func(tx *sql.Tx) error {
		result, execErr := tx.ExecContext(ctx, BindSQLPlaceholders(d.Dialect(), query), provider, deliveryID, receivedAt)
		if execErr != nil {
			return execErr
		}
		count, countErr := result.RowsAffected()
		if countErr != nil {
			return countErr
		}
		inserted = count > 0
		return nil
	})
	return inserted, err
}

// DeleteWebhookDelivery removes a record when the associated event was not queued.
func (d *Database) DeleteWebhookDelivery(ctx context.Context, provider, deliveryID string) error {
	_, err := d.Exec(ctx, "DELETE FROM webhook_deliveries WHERE provider = ? AND delivery_id = ?", provider, deliveryID)
	return err
}

// CleanupWebhookDeliveries removes delivery identifiers outside the replay window.
func (d *Database) CleanupWebhookDeliveries(ctx context.Context, before int64) error {
	_, err := d.Exec(ctx, "DELETE FROM webhook_deliveries WHERE received_at < ?", before)
	return err
}
