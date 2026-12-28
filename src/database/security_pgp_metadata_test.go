package database

import (
	"context"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestEnsureSecurityPGPKeyMetadataCreatesDurableSingletonTable(t *testing.T) {
	ctx := context.Background()
	db, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for range 2 {
		if err := db.EnsureSecurityPGPKeyMetadata(ctx); err != nil {
			t.Fatalf("EnsureSecurityPGPKeyMetadata() error = %v", err)
		}
	}
	if _, err := db.Exec(ctx, "INSERT INTO security_pgp_key_metadata (id, fingerprint, created_at, expires_at) VALUES (1, ?, ?, ?)", "0123456789ABCDEF0123456789ABCDEF01234567", "2026-01-01T00:00:00Z", "2028-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	var revoked bool
	if err := db.QueryRow(ctx, "SELECT revoked FROM security_pgp_key_metadata WHERE id = 1").Scan(&revoked); err != nil || revoked {
		t.Fatalf("new PGP metadata revoked = %v, error = %v; want false", revoked, err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO security_pgp_key_metadata (id, fingerprint, created_at, expires_at) VALUES (2, ?, ?, ?)", "0123456789ABCDEF0123456789ABCDEF01234567", "2026-01-01T00:00:00Z", "2028-01-01T00:00:00Z"); err == nil {
		t.Fatal("metadata table accepted a second PGP keypair")
	}
}
