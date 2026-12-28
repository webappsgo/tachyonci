package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRemoveRetiredPGPKeyAfterThirtyDays(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	securityDir := t.TempDir()
	keyPath := filepath.Join(securityDir, "pgp.priv.old.asc.enc")
	if err := os.WriteFile(keyPath, []byte("encrypted-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-30 * 24 * time.Hour)
	if err := os.Chtimes(keyPath, old, old); err != nil {
		t.Fatal(err)
	}
	if err := removeRetiredPGPKey(securityDir, now); err != nil {
		t.Fatalf("removeRetiredPGPKey() error = %v", err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("expired key still exists (stat error = %v)", err)
	}
}

func TestRemoveRetiredPGPKeyKeepsRecentKey(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	securityDir := t.TempDir()
	keyPath := filepath.Join(securityDir, "pgp.priv.old.asc.enc")
	if err := os.WriteFile(keyPath, []byte("encrypted-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeRetiredPGPKey(securityDir, now); err != nil {
		t.Fatalf("removeRetiredPGPKey() error = %v", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("recent key was removed: %v", err)
	}
}
