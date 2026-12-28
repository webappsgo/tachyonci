package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/server"
	"github.com/webappsgo/tachyonci/src/ssl"
)

func TestSSLExpiryReminderPersistsEachCertificateRungOnce(t *testing.T) {
	root := t.TempDir()
	for name, path := range map[string]string{
		"CONFIG_DIR": filepath.Join(root, "config"), "DATA_DIR": filepath.Join(root, "data"),
		"CACHE_DIR": filepath.Join(root, "cache"), "LOG_DIR": filepath.Join(root, "logs"),
		"BACKUP_DIR": filepath.Join(root, "backups"), "DATABASE_DIR": filepath.Join(root, "database"),
	} {
		t.Setenv(name, path)
	}
	ctx := context.Background()
	databasePath := filepath.Join(root, "database", "server.db")
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: databasePath, MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cfg := &config.Config{
		Server:        config.ServerSettings{Host: "127.0.0.1", Port: 64001, Mode: "test", ApplicationName: "TachyonCI test", AdminPath: "administration", APIVersion: "v1"},
		EncryptionKey: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
	}
	srv, err := server.New(cfg, db)
	if err != nil {
		t.Fatalf("server.New() error = %v", err)
	}
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			t.Errorf("server shutdown: %v", err)
		}
	})
	expiresAt := time.Now().UTC().Add(30 * 24 * time.Hour)
	certificate := ssl.Certificate{Pair: tls.Certificate{Leaf: &x509.Certificate{NotAfter: expiresAt}}}
	if err := notifySSLExpiry(ctx, cfg, db, []*server.Server{srv}, certificate); err != nil {
		t.Fatalf("notifySSLExpiry(first reminder) error = %v", err)
	}
	const stateKey = "ssl_expiry_notified_30"
	stored, found, err := db.GetAppSecretValue(ctx, stateKey)
	if err != nil || !found || stored != expiresAt.Format(time.RFC3339) {
		t.Fatalf("saved expiry reminder = (%q, %t, %v), want %q", stored, found, err, expiresAt.Format(time.RFC3339))
	}
	if err := notifySSLExpiry(ctx, cfg, db, []*server.Server{srv}, certificate); err != nil {
		t.Fatalf("notifySSLExpiry(duplicate reminder) error = %v", err)
	}
}
