package database

import (
	"context"
	"database/sql"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveSQLiteLocationNormalizesURLsAndRelativePaths(t *testing.T) {
	databaseDir := filepath.Join(t.TempDir(), "db files")
	want := filepath.Join(databaseDir, "server database.db")
	for _, input := range []string{
		"server database.db",
		"file:server%20database.db",
		"sqlite:server%20database.db",
	} {
		got, err := ResolveSQLiteLocation(input, databaseDir)
		if err != nil {
			t.Fatalf("ResolveSQLiteLocation(%q): %v", input, err)
		}
		if got != want {
			t.Errorf("ResolveSQLiteLocation(%q) = %q, want %q", input, got, want)
		}
	}
	fileURL := (&url.URL{Scheme: "file", Path: want}).String()
	got, err := ResolveSQLiteLocation(fileURL, databaseDir)
	if err != nil || got != want {
		t.Fatalf("ResolveSQLiteLocation(%q) = %q, %v; want %q", fileURL, got, err, want)
	}
	if _, err := ResolveSQLiteLocation("file:///var/lib/tachyonci/server.db?_pragma=foreign_keys(0)", databaseDir); err == nil || !strings.Contains(err.Error(), "server.database.url") {
		t.Fatalf("query-bearing SQLite URL error = %v; want a server.database.url error", err)
	}
}

func TestSQLiteFileURLAndAbsolutePathOpenSameFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sqlite state.db")
	resolvedPath, err := ResolveSQLiteLocation(path, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fileURL := (&url.URL{Scheme: "file", Path: path}).String()
	resolvedURL, err := ResolveSQLiteLocation(fileURL, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if resolvedPath != resolvedURL {
		t.Fatalf("path resolution differs: absolute=%q file URL=%q", resolvedPath, resolvedURL)
	}
	first, err := OpenSQLiteStore(resolvedPath, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`CREATE TABLE path_probe (value TEXT NOT NULL)`)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO path_probe(value) VALUES ('same-file')`)
		return err
	}); err != nil {
		_ = first.Close()
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := OpenSQLiteStore(resolvedURL, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })
	var got string
	if err := second.Read(context.Background(), func(q ReadQuerier) error {
		return q.QueryRow(`SELECT value FROM path_probe`).Scan(&got)
	}); err != nil {
		t.Fatal(err)
	}
	if got != "same-file" {
		t.Fatalf("value read through file URL = %q, want same-file", got)
	}
}
