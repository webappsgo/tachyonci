package database

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/webappsgo/tachyonci/src/config"
)

const privacyCleanupReferenceContext = "privacy_cleanup_outbox.reference_enc"

type privacyCleanupReference struct {
	id         string
	ciphertext string
}

// ReencryptPrivacyCleanupReferences keeps pending privacy cleanup operations
// readable when the server encryption key changes.
func (d *Database) ReencryptPrivacyCleanupReferences(ctx context.Context, oldKey, newKey string) error {
	if d == nil || oldKey == "" || newKey == "" || oldKey == newKey {
		return fmt.Errorf("privacy cleanup key rotation requires distinct valid keys")
	}
	lastID := ""
	for {
		batchSize := 0
		err := d.WriteForTable(ctx, "privacy_cleanup_outbox", func(tx *sql.Tx) error {
			query := "SELECT id, reference_enc FROM privacy_cleanup_outbox WHERE id > ? ORDER BY id LIMIT 100"
			if d.GetType() == "mssql" || d.GetType() == "sqlserver" {
				query = "SELECT TOP (100) id, reference_enc FROM privacy_cleanup_outbox WHERE id > ? ORDER BY id"
			}
			query = bindMFASQL(query, d.GetType())
			rows, err := tx.QueryContext(ctx, query, lastID)
			if err != nil {
				return fmt.Errorf("read privacy cleanup references: %w", err)
			}
			batch := make([]privacyCleanupReference, 0, 100)
			for rows.Next() {
				var row privacyCleanupReference
				if err := rows.Scan(&row.id, &row.ciphertext); err != nil {
					_ = rows.Close()
					return fmt.Errorf("scan privacy cleanup reference: %w", err)
				}
				batch = append(batch, row)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read privacy cleanup references: %w", err)
			}
			if err := rows.Close(); err != nil {
				return fmt.Errorf("close privacy cleanup reference rows: %w", err)
			}
			batchSize = len(batch)
			for _, row := range batch {
				plaintext, decryptErr := config.DecryptSensitiveValue(row.ciphertext, oldKey, privacyCleanupReferenceContext)
				if decryptErr != nil {
					if _, currentErr := config.DecryptSensitiveValue(row.ciphertext, newKey, privacyCleanupReferenceContext); currentErr != nil {
						return fmt.Errorf("decrypt privacy cleanup reference %q with either rotation key: %w", row.id, decryptErr)
					}
					lastID = row.id
					continue
				}
				reencrypted, err := config.EncryptSensitiveValue(plaintext, newKey, privacyCleanupReferenceContext)
				if err != nil {
					return fmt.Errorf("reencrypt privacy cleanup reference %q: %w", row.id, err)
				}
				update := bindMFASQL("UPDATE privacy_cleanup_outbox SET reference_enc = ? WHERE id = ?", d.GetType())
				if _, err := tx.ExecContext(ctx, update, reencrypted, row.id); err != nil {
					return fmt.Errorf("save reencrypted privacy cleanup reference %q: %w", row.id, err)
				}
				lastID = row.id
			}
			return nil
		})
		if err != nil {
			return err
		}
		if batchSize == 0 {
			return nil
		}
	}
}
