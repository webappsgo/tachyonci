package database

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestOpenMaintenanceSessionDatabaseUsesExistingSQLiteStores(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	serverPath := filepath.Join(root, ServerDatabase)
	setup, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: serverPath, MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("create SQLite stores: %v", err)
	}
	if err := setup.Close(); err != nil {
		t.Fatalf("close SQLite stores: %v", err)
	}

	maintenanceDB, usersAvailable, err := OpenMaintenanceSessionDatabase(ctx, config.DatabaseConfig{Type: "sqlite", DSN: serverPath, MaxConns: 2})
	if err != nil {
		t.Fatalf("OpenMaintenanceSessionDatabase: %v", err)
	}
	if !usersAvailable || maintenanceDB == nil {
		t.Fatalf("maintenance database/users availability = (%v, %v), want non-nil/available", maintenanceDB, usersAvailable)
	}
	defer func() { _ = maintenanceDB.Close() }()
	var tableCount int
	if err := maintenanceDB.QueryRow(ctx, "SELECT COUNT(*) FROM admins").Scan(&tableCount); err != nil {
		t.Fatalf("read existing admin store: %v", err)
	}
	if tableCount != 0 {
		t.Fatalf("new admin table row count = %d, want 0", tableCount)
	}
	for name, store := range map[string]*SQLiteStore{"server.db": maintenanceDB.serverStore, "users.db": maintenanceDB.usersStore} {
		if store == nil || !store.readOnly {
			t.Fatalf("%s maintenance store = %+v, want read-only store", name, store)
		}
		if err := store.Write(ctx, func(_ *sql.Tx) error { return nil }); err == nil {
			t.Errorf("%s maintenance store accepted a write", name)
		}
	}
}

func TestOpenMaintenanceSessionDatabaseDoesNotCreateMissingUsersStore(t *testing.T) {
	root := t.TempDir()
	serverPath := filepath.Join(root, ServerDatabase)
	serverDB, err := (&SQLiteDriver{}).Connect(serverPath)
	if err != nil {
		t.Fatalf("create server database: %v", err)
	}
	if err := serverDB.Close(); err != nil {
		t.Fatalf("close server database: %v", err)
	}
	usersPath := filepath.Join(root, UsersDatabase)
	if _, err := os.Stat(usersPath); !os.IsNotExist(err) {
		t.Fatalf("users database before probe: stat error = %v, want not-exist", err)
	}

	maintenanceDB, usersAvailable, err := OpenMaintenanceSessionDatabase(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: serverPath, MaxConns: 1})
	if err != nil || usersAvailable || maintenanceDB != nil {
		t.Fatalf("OpenMaintenanceSessionDatabase = (%v, %v, %v), want nil/unavailable/nil", maintenanceDB, usersAvailable, err)
	}
	if _, err := os.Stat(usersPath); !os.IsNotExist(err) {
		t.Fatalf("users database after probe: stat error = %v, want not-exist", err)
	}
}

func TestOpenMaintenanceSessionDatabaseFailsClosedWhenServerStoreIsUnusable(t *testing.T) {
	root := t.TempDir()
	usersPath := filepath.Join(root, UsersDatabase)
	usersDB, err := (&SQLiteDriver{}).Connect(usersPath)
	if err != nil {
		t.Fatalf("create users database: %v", err)
	}
	if err := usersDB.Close(); err != nil {
		t.Fatalf("close users database: %v", err)
	}
	serverPath := filepath.Join(root, ServerDatabase)
	if err := os.WriteFile(serverPath, []byte("not a SQLite database"), 0o600); err != nil {
		t.Fatalf("write unusable server database fixture: %v", err)
	}

	maintenanceDB, usersAvailable, err := OpenMaintenanceSessionDatabase(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: serverPath, MaxConns: 1})
	if err == nil || !usersAvailable || maintenanceDB != nil {
		if maintenanceDB != nil {
			_ = maintenanceDB.Close()
		}
		t.Fatalf("OpenMaintenanceSessionDatabase = (%v, %v, %v), want nil/available/error", maintenanceDB, usersAvailable, err)
	}
}

func TestOpenMaintenanceSessionDatabaseRepeatedOpenDoesNotChangeSQLiteFiles(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	serverPath := filepath.Join(root, ServerDatabase)
	setup, err := New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: serverPath, MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("create SQLite stores: %v", err)
	}
	if err := setup.Close(); err != nil {
		t.Fatalf("close SQLite stores: %v", err)
	}
	beforeConfig, err := maintenanceSQLiteConfig(ctx, serverPath, filepath.Join(root, UsersDatabase))
	if err != nil {
		t.Fatalf("read SQLite settings before probe: %v", err)
	}
	beforeFiles, err := snapshotSQLiteDirectory(root)
	if err != nil {
		t.Fatalf("snapshot SQLite files before probe: %v", err)
	}

	for attempt := 0; attempt < 3; attempt++ {
		maintenanceDB, usersAvailable, err := OpenMaintenanceSessionDatabase(ctx, config.DatabaseConfig{Type: "sqlite", DSN: serverPath, MaxConns: 2})
		if err != nil || !usersAvailable || maintenanceDB == nil {
			t.Fatalf("maintenance open %d = (%v, %v, %v), want non-nil/available/nil", attempt, maintenanceDB, usersAvailable, err)
		}
		if err := maintenanceDB.Close(); err != nil {
			t.Fatalf("maintenance close %d: %v", attempt, err)
		}
	}

	afterFiles, err := snapshotSQLiteDirectory(root)
	if err != nil {
		t.Fatalf("snapshot SQLite files after probe: %v", err)
	}
	if !reflect.DeepEqual(beforeFiles, afterFiles) {
		t.Fatalf("maintenance probes changed SQLite files:\nbefore=%+v\nafter=%+v", beforeFiles, afterFiles)
	}
	afterConfig, err := maintenanceSQLiteConfig(ctx, serverPath, filepath.Join(root, UsersDatabase))
	if err != nil {
		t.Fatalf("read SQLite settings after probe: %v", err)
	}
	if !reflect.DeepEqual(beforeConfig, afterConfig) {
		t.Fatalf("maintenance probes changed SQLite settings: before=%+v after=%+v", beforeConfig, afterConfig)
	}
}

type maintenanceSQLiteSettings struct {
	JournalMode string
	Synchronous int
	BusyTimeout int
	ForeignKeys int
}

type maintenanceSQLiteFile struct {
	Contents []byte
	Mode     os.FileMode
}

func maintenanceSQLiteConfig(ctx context.Context, paths ...string) (map[string]maintenanceSQLiteSettings, error) {
	settings := make(map[string]maintenanceSQLiteSettings, len(paths))
	for _, path := range paths {
		store, err := OpenSQLiteReadOnlyStore(path, 1)
		if err != nil {
			return nil, err
		}
		var current maintenanceSQLiteSettings
		err = store.Read(ctx, func(query ReadQuerier) error {
			if err := query.QueryRow("PRAGMA journal_mode").Scan(&current.JournalMode); err != nil {
				return err
			}
			if err := query.QueryRow("PRAGMA synchronous").Scan(&current.Synchronous); err != nil {
				return err
			}
			if err := query.QueryRow("PRAGMA busy_timeout").Scan(&current.BusyTimeout); err != nil {
				return err
			}
			return query.QueryRow("PRAGMA foreign_keys").Scan(&current.ForeignKeys)
		})
		closeErr := store.Close()
		if err != nil || closeErr != nil {
			return nil, errors.Join(err, closeErr)
		}
		settings[filepath.Base(path)] = current
	}
	return settings, nil
}

func snapshotSQLiteDirectory(root string) (map[string]maintenanceSQLiteFile, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	files := make(map[string]maintenanceSQLiteFile, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(root, entry.Name())
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		files[entry.Name()] = maintenanceSQLiteFile{Contents: contents, Mode: info.Mode().Perm()}
	}
	return files, nil
}
