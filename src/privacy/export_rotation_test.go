package privacy

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/credential"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestReencryptExportFilesMigratesLegacyAndSkipsCurrent(t *testing.T) {
	ctx := context.Background()
	oldKey := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	newKey := "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA="
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "privacy.db"), MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	exportDir := t.TempDir()
	id := "123e4567-e89b-12d3-a456-426614174000"
	path := filepath.Join(exportDir, id+".json.enc")
	plaintext := "casci-user-export:v1:7:" + id + `:{"email":"person@example.test"}`
	legacyCiphertext, err := credential.NewEncryptor(oldKey).Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(legacyCiphertext), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO privacy_requests (id, kind, subject_ref, status, active_key, file_path, run_after, created_at, updated_at) VALUES (?, 'export', 'subject-7', 'ready', 'subject-7:export:'+?, ?, 1, 1, 1)", id, id, path); err != nil {
		t.Fatal(err)
	}
	if err := ReencryptExportFiles(ctx, db, exportDir, oldKey, newKey); err != nil {
		t.Fatalf("ReencryptExportFiles(): %v", err)
	}
	if err := ReencryptExportFiles(ctx, db, exportDir, oldKey, newKey); err != nil {
		t.Fatalf("second ReencryptExportFiles(): %v", err)
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.DecryptSensitiveValue(string(stored), oldKey, exportFileContext); err == nil {
		t.Fatal("export remained decryptable with the old key")
	}
	got, err := config.DecryptSensitiveValue(string(stored), newKey, exportFileContext)
	if err != nil || got != plaintext {
		t.Fatalf("new-key export plaintext = %q, %v", got, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("export permissions = %v, %v", info, err)
	}
}
