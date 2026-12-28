package database

import (
	"context"
	"fmt"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestReencryptPrivacyCleanupReferencesIsBoundedAndIdempotent(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := (&SQLiteDriver{}).Migrate(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	db := &Database{primary: sqlDB, dbType: "sqlite"}
	oldKey := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	newKey := "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA="
	insert := `INSERT INTO privacy_cleanup_outbox (id, request_id, subject_ref, target_kind, target, action, reference_enc, next_attempt_at, created_at, updated_at) VALUES (?, ?, ?, 'file', 'artifact', 'delete', ?, 1, 1, 1)`
	for i := 0; i < 105; i++ {
		id := fmt.Sprintf("cleanup-%03d", i)
		ciphertext, err := config.EncryptSensitiveValue("/private/reference/"+id, oldKey, privacyCleanupReferenceContext)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, insert, id, "request-1", "subject-1", ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.ReencryptPrivacyCleanupReferences(ctx, oldKey, newKey); err != nil {
		t.Fatalf("ReencryptPrivacyCleanupReferences() error = %v", err)
	}
	if err := db.ReencryptPrivacyCleanupReferences(ctx, oldKey, newKey); err != nil {
		t.Fatalf("second ReencryptPrivacyCleanupReferences() error = %v", err)
	}
	rows, err := db.Query(ctx, `SELECT id, reference_enc FROM privacy_cleanup_outbox ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close privacy cleanup rows: %v", err)
		}
	})
	count := 0
	for rows.Next() {
		var id, ciphertext string
		if err := rows.Scan(&id, &ciphertext); err != nil {
			t.Fatal(err)
		}
		plaintext, err := config.DecryptSensitiveValue(ciphertext, newKey, privacyCleanupReferenceContext)
		if err != nil || plaintext != "/private/reference/"+id {
			t.Fatalf("reference %q did not decrypt under new key: plaintext=%q error=%v", id, plaintext, err)
		}
		if _, err := config.DecryptSensitiveValue(ciphertext, oldKey, privacyCleanupReferenceContext); err == nil {
			t.Fatalf("reference %q still decrypts under old key", id)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 105 {
		t.Fatalf("reencrypted %d references, want 105", count)
	}
}
