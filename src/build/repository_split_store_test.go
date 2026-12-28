package build

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestBuildRepositoryUsesUsersSQLiteStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 4, MaxIdleConn: 2,
	})
	if err != nil {
		t.Fatalf("open split SQLite database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate split SQLite database: %v", err)
	}
	if !db.SQLiteStoresAvailable() {
		t.Fatal("file-backed SQLite stores are unavailable")
	}
	if err := db.WriteForTable(ctx, "users", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO users (username, email, password_hash, role_id) VALUES (?, ?, ?, 3)`, "build-store-owner", "build-store-owner@example.test", "hash"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO projects (user_id, name, repository_url) VALUES (?, ?, ?)`, 1, "build-store-project", "https://example.test/build-store-project")
		return err
	}); err != nil {
		t.Fatalf("seed user-owned project: %v", err)
	}

	repository := NewRepository(db)
	build := &Build{ProjectID: 1, BuildNumber: 1, Status: StatusQueued, Trigger: TriggerManual}
	if err := repository.Create(ctx, build); err != nil {
		t.Fatalf("create build through users store: %v", err)
	}
	if build.ID <= 0 {
		t.Fatalf("created build ID = %d, want a positive ID", build.ID)
	}

	var userStoreBuilds int
	if err := db.ReadSQLiteFile(ctx, database.UsersDatabase, func(read database.ReadQuerier) error {
		return read.QueryRow(`SELECT COUNT(*) FROM builds WHERE id = ? AND project_id = ?`, build.ID, build.ProjectID).Scan(&userStoreBuilds)
	}); err != nil {
		t.Fatalf("read build from users.db: %v", err)
	}
	if userStoreBuilds != 1 {
		t.Fatalf("users.db contains %d created build rows, want 1", userStoreBuilds)
	}

	var serverStoreBuilds int
	if err := db.ReadSQLiteFile(ctx, database.ServerDatabase, func(read database.ReadQuerier) error {
		var tableCount int
		if err := read.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'builds'`).Scan(&tableCount); err != nil {
			return err
		}
		if tableCount == 0 {
			return nil
		}
		return read.QueryRow(`SELECT COUNT(*) FROM builds WHERE id = ?`, build.ID).Scan(&serverStoreBuilds)
	}); err != nil {
		t.Fatalf("inspect server.db for user-owned build: %v", err)
	}
	if serverStoreBuilds != 0 {
		t.Fatalf("server.db contains %d user-owned build rows, want 0", serverStoreBuilds)
	}

	stored, err := repository.GetByID(ctx, build.ID)
	if err != nil || stored.ProjectID != build.ProjectID {
		t.Fatalf("read build via owner-aware repository = (%+v, %v)", stored, err)
	}
	listed, err := repository.ListByProject(ctx, build.ProjectID, 1)
	if err != nil || len(listed) != 1 || listed[0].ID != build.ID {
		t.Fatalf("list build via owner-aware repository = (%+v, %v)", listed, err)
	}
	byNumber, err := repository.GetByProjectAndNumber(ctx, build.ProjectID, build.BuildNumber)
	if err != nil || byNumber.ID != build.ID {
		t.Fatalf("get build by project and number = (%+v, %v)", byNumber, err)
	}
	byStatus, err := repository.ListByStatus(ctx, StatusQueued)
	if err != nil || len(byStatus) != 1 || byStatus[0].ID != build.ID {
		t.Fatalf("list builds by status = (%+v, %v)", byStatus, err)
	}
	if next, err := repository.GetNextBuildNumber(ctx, build.ProjectID); err != nil || next != 2 {
		t.Fatalf("next build number = (%d, %v), want (2, nil)", next, err)
	}
	stats, err := repository.GetStats(ctx, build.ProjectID)
	if err != nil || stats.TotalBuilds != 1 || stats.QueuedBuilds != 1 {
		t.Fatalf("build statistics = (%+v, %v), want one queued build", stats, err)
	}
	build.Status = StatusSuccess
	if err := repository.Update(ctx, build); err != nil {
		t.Fatalf("update build through users store: %v", err)
	}
	if count, err := repository.Count(ctx, build.ProjectID); err != nil || count != 1 {
		t.Fatalf("count owner builds = (%d, %v), want (1, nil)", count, err)
	}
	if err := repository.Delete(ctx, build.ID); err != nil {
		t.Fatalf("delete build through users store: %v", err)
	}
	if count, err := repository.Count(ctx, build.ProjectID); err != nil || count != 0 {
		t.Fatalf("count owner builds after delete = (%d, %v), want (0, nil)", count, err)
	}
}
