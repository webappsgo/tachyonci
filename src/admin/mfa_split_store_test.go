package admin

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestAdminMFAWritesUseFileBackedUserStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 4, MaxIdleConn: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	repository := NewRepository(db)
	if err := repository.savePendingTOTP(ctx, 1, "enc:v1:test-secret"); err != nil {
		t.Fatalf("save pending TOTP through users.db: %v", err)
	}
	if err := repository.storeUnconfirmedTOTP(ctx, 1, "enc:v1:test-secret", []string{
		"hash-01", "hash-02", "hash-03", "hash-04", "hash-05",
		"hash-06", "hash-07", "hash-08", "hash-09", "hash-10",
	}); err != nil {
		t.Fatalf("store unconfirmed TOTP recovery keys through users.db: %v", err)
	}
	if err := repository.resetMFA(ctx, 1); err != nil {
		t.Fatalf("reset administrator MFA through users.db: %v", err)
	}
}
