package project

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	artifacts "github.com/webappsgo/tachyonci/src/artifact"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func newProjectServiceTest(t *testing.T) (*Service, *database.Database) {
	t.Helper()
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for _, user := range []string{"owner", "other"} {
		if _, err := db.Exec(ctx, "INSERT INTO users(username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", user, user+"@example.test", "hash"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(ctx, "INSERT INTO user_nodes(id, user_id, name, connection_type) VALUES (7, 1, 'project-storage', 'storage')"); err != nil {
		t.Fatal(err)
	}
	return NewService(db), db
}

func TestProjectReadQueryUsesCanonicalTablesAndDialectPlaceholders(t *testing.T) {
	for _, test := range []struct {
		dialect string
		want    string
	}{
		{dialect: "sqlite", want: "SELECT id FROM projects WHERE id = ?"},
		{dialect: "postgres", want: "SELECT id FROM usr_projects WHERE id = $1"},
		{dialect: "mysql", want: "SELECT id FROM usr_projects WHERE id = ?"},
		{dialect: "mssql", want: "SELECT id FROM dbo.usr_projects WHERE id = @p1"},
	} {
		query, err := resolveProjectReadQuery(test.dialect, "SELECT id FROM projects WHERE id = ?")
		if err != nil {
			t.Fatalf("%s resolveProjectReadQuery() error = %v", test.dialect, err)
		}
		if query != test.want {
			t.Errorf("%s project read query = %q, want %q", test.dialect, query, test.want)
		}
	}
}

func TestProjectServiceLifecycleAndOwnership(t *testing.T) {
	ctx := context.Background()
	service, db := newProjectServiceTest(t)
	created, err := service.Create(ctx, 1, &CreateProjectRequest{Name: "first-project", RepositoryURL: "https://example.test/owner/repo"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if created.ID == 0 || created.Branch != "main" || !created.AutoDetect {
		t.Fatalf("created project defaults = %+v", created)
	}
	if _, err := service.Create(ctx, 1, &CreateProjectRequest{Name: "first-project", RepositoryURL: "https://example.test/owner/other"}); !errors.Is(err, ErrProjectNameExists) {
		t.Fatalf("duplicate Create() error = %v", err)
	}
	second, err := service.Create(ctx, 2, &CreateProjectRequest{Name: "first-project", RepositoryURL: "https://example.test/other/repo", Branch: "release", PipelineConfig: []byte(`{"test":true}`)})
	if err != nil || second.ID == created.ID {
		t.Fatalf("other user's project = (%+v, %v)", second, err)
	}
	if err := service.CheckAccess(ctx, created.ID, 2); !errors.Is(err, ErrUnauthorizedAccess) {
		t.Fatalf("CheckAccess(other owner) error = %v", err)
	}
	if owner, err := service.IsOwner(ctx, created.ID, 1); err != nil || !owner {
		t.Fatalf("IsOwner(owner) = (%v, %v)", owner, err)
	}
	if owner, err := service.IsOwner(ctx, 999, 1); err != nil || owner {
		t.Fatalf("IsOwner(missing) = (%v, %v)", owner, err)
	}

	updated, err := service.Update(ctx, created.ID, 1, &UpdateProjectRequest{Name: "renamed-project", Branch: "develop", AutoDetect: boolPointer(false)})
	if err != nil || updated.Name != "renamed-project" || updated.Branch != "develop" || updated.AutoDetect {
		t.Fatalf("Update() = (%+v, %v)", updated, err)
	}
	configured, err := service.Update(ctx, created.ID, 1, &UpdateProjectRequest{PipelineConfig: []byte(`{"steps":["test"]}`), PipelineConfigSet: true})
	if err != nil || string(configured.PipelineConfig) != `{"steps":["test"]}` {
		t.Fatalf("Update(pipeline config) = (%+v, %v)", configured, err)
	}
	cleared, err := service.Update(ctx, created.ID, 1, &UpdateProjectRequest{PipelineConfigSet: true})
	if err != nil || len(cleared.PipelineConfig) != 0 {
		t.Fatalf("Update(clear pipeline config) = (%+v, %v)", cleared, err)
	}
	if _, err := service.Update(ctx, created.ID, 2, &UpdateProjectRequest{Name: "hijack-project"}); !errors.Is(err, ErrNotProjectOwner) {
		t.Fatalf("Update(other owner) error = %v", err)
	}
	if got, err := service.GetByUserAndName(ctx, 1, "renamed-project"); err != nil || got.ID != created.ID {
		t.Fatalf("GetByUserAndName() = (%+v, %v)", got, err)
	}
	if count, err := service.Count(ctx, 1); err != nil || count != 1 {
		t.Fatalf("Count() = (%d, %v)", count, err)
	}
	if results, err := service.Search(ctx, 1, "renamed"); err != nil || len(results) != 1 {
		t.Fatalf("Search(name) = (%+v, %v)", results, err)
	}
	if results, err := service.Search(ctx, 1, "absent"); err != nil || len(results) != 0 {
		t.Fatalf("Search(no match) = (%+v, %v)", results, err)
	}
	if all, err := service.ListAll(ctx); err != nil || len(all) != 2 {
		t.Fatalf("ListAll() = (%+v, %v)", all, err)
	}
	if err := service.Delete(ctx, created.ID, 2); !errors.Is(err, ErrNotProjectOwner) {
		t.Fatalf("Delete(other owner) error = %v", err)
	}
	buildResult, err := db.Exec(ctx, "INSERT INTO builds(project_id, build_number, status, trigger) VALUES (?, ?, ?, ?)", created.ID, 1, "queued", "manual")
	if err != nil {
		t.Fatalf("insert project build: %v", err)
	}
	buildID, err := buildResult.LastInsertId()
	if err != nil {
		t.Fatalf("read project build ID: %v", err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO artifacts(build_id, name, path, size, hash, storage_type, storage_path) VALUES (?, ?, ?, ?, ?, ?, ?)", buildID, "release.zip", "release.zip", 10, "hash", "local", "release.zip"); err != nil {
		t.Fatalf("insert project artifact: %v", err)
	}
	if err := service.Delete(ctx, created.ID, 1); err != nil {
		t.Fatalf("Delete(owner) error = %v", err)
	}
	if _, err := service.GetByID(ctx, created.ID); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("GetByID(deleted) error = %v", err)
	}
	for _, table := range []string{"builds", "artifacts"} {
		query := "SELECT COUNT(*) FROM " + table + " WHERE project_id = ?"
		args := []any{created.ID}
		if table == "artifacts" {
			query = "SELECT COUNT(*) FROM artifacts WHERE build_id = ?"
			args = []any{buildID}
		}
		var count int
		if err := db.QueryRow(ctx, query, args...).Scan(&count); err != nil || count != 0 {
			t.Fatalf("deleted project %s count = (%d, %v), want zero", table, count, err)
		}
	}
}

func TestProjectDeletionUsesUsersStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO users(username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", "project-owner", "project-owner@example.test", "hash"); err != nil {
		t.Fatal(err)
	}
	created, err := NewService(db).Create(ctx, 1, &CreateProjectRequest{
		Name: "split-store-project", RepositoryURL: "https://example.test/owner/repository",
	})
	if err != nil {
		t.Fatal(err)
	}
	build, err := db.Exec(ctx, "INSERT INTO builds(project_id, build_number, status, trigger) VALUES (?, ?, ?, ?)", created.ID, 1, "queued", "manual")
	if err != nil {
		t.Fatal(err)
	}
	buildID, err := build.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO artifacts(build_id, name, path, size, hash, storage_type, storage_path) VALUES (?, ?, ?, ?, ?, ?, ?)", buildID, "release.zip", "release.zip", 1, "hash", "local", "release.zip"); err != nil {
		t.Fatal(err)
	}
	if err := NewRepository(db).Delete(ctx, created.ID); err != nil {
		t.Fatalf("delete project through users.db: %v", err)
	}
	for _, check := range []struct{ table, column string }{{"projects", "id"}, {"builds", "project_id"}} {
		var count int
		if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM "+check.table+" WHERE "+check.column+" = ?", created.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after deletion = %d, %v; want 0", check.table, count, err)
		}
	}
	var count int
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM artifacts WHERE build_id = ?", buildID).Scan(&count); err != nil || count != 0 {
		t.Errorf("artifact rows after deletion = %d, %v; want 0", count, err)
	}
}

func TestProjectServiceRejectsUnsafeRepositoryURLs(t *testing.T) {
	ctx := context.Background()
	service, _ := newProjectServiceTest(t)
	for _, repositoryURL := range []string{
		"http://example.com/owner/repo",
		"https://127.0.0.1/owner/repo",
		"https://metadata.google.internal/owner/repo",
		"https://user:password@example.com/owner/repo",
		"https://example.com:8443/owner/repo",
		"https://example.com/owner/repo?token=secret",
	} {
		if _, err := service.Create(ctx, 1, &CreateProjectRequest{Name: "unsafe-project", RepositoryURL: repositoryURL}); !errors.Is(err, ErrInvalidRepositoryURL) {
			t.Errorf("Create(%q) error = %v, want ErrInvalidRepositoryURL", repositoryURL, err)
		}
	}
	created, err := service.Create(ctx, 1, &CreateProjectRequest{Name: "safe-project", RepositoryURL: "https://example.test/owner/repo"})
	if err != nil {
		t.Fatalf("Create(safe URL) error = %v", err)
	}
	if _, err := service.Update(ctx, created.ID, 1, &UpdateProjectRequest{RepositoryURL: "https://127.0.0.1/owner/repo"}); !errors.Is(err, ErrInvalidRepositoryURL) {
		t.Errorf("Update(private URL) error = %v, want ErrInvalidRepositoryURL", err)
	}
}

func TestProjectStorageBindingIsOwnerValidatedAndPersisted(t *testing.T) {
	ctx := context.Background()
	service, _ := newProjectServiceTest(t)
	service.SetStorageValidator(func(_ context.Context, userID int, connectionID string) error {
		if userID != 1 || connectionID != "storage_7" {
			return ErrInvalidStorageConnection
		}
		return nil
	})
	if _, err := service.Create(ctx, 1, &CreateProjectRequest{Name: "invalid-store", RepositoryURL: "https://example.test/owner/repo", StorageConnectionID: "storage_8"}); !errors.Is(err, ErrInvalidStorageConnection) {
		t.Fatalf("Create() with foreign storage error = %v", err)
	}
	created, err := service.Create(ctx, 1, &CreateProjectRequest{Name: "bound-store", RepositoryURL: "https://example.test/owner/repo", StorageConnectionID: "storage_7"})
	if err != nil {
		t.Fatalf("Create() with owned storage error = %v", err)
	}
	loaded, err := service.GetByID(ctx, created.ID)
	if err != nil || loaded.StorageConnectionID != "storage_7" {
		t.Fatalf("GetByID() storage binding = %q, %v", loaded.StorageConnectionID, err)
	}
	foreign := "storage_8"
	if _, err := service.Update(ctx, created.ID, 1, &UpdateProjectRequest{StorageConnectionID: &foreign}); !errors.Is(err, ErrInvalidStorageConnection) {
		t.Fatalf("Update() with foreign storage error = %v", err)
	}
	local := ""
	if _, err := service.Update(ctx, created.ID, 1, &UpdateProjectRequest{StorageConnectionID: &local}); err != nil {
		t.Fatalf("Update() to local storage error = %v", err)
	}
}

func TestProjectDeletionRemovesArtifactStorage(t *testing.T) {
	ctx := context.Background()
	service, db := newProjectServiceTest(t)
	project, err := service.Create(ctx, 1, &CreateProjectRequest{Name: "artifact-project", RepositoryURL: "https://example.test/owner/artifacts"})
	if err != nil {
		t.Fatal(err)
	}
	result, err := db.Exec(ctx, "INSERT INTO builds(project_id, build_number, status, trigger) VALUES (?, ?, ?, ?)", project.ID, 1, "completed", "manual")
	if err != nil {
		t.Fatal(err)
	}
	buildID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	storagePath := filepath.Join(t.TempDir(), "artifact-storage")
	artifactService := artifacts.NewService(db, &artifacts.StorageConfig{Type: "local", LocalPath: storagePath})
	artifact, err := artifactService.Store(ctx, int(buildID), "release.zip", []byte("release payload"))
	if err != nil {
		t.Fatal(err)
	}
	artifactPath := filepath.Join(storagePath, artifact.StoragePath)
	if _, err := os.Stat(artifactPath); err != nil {
		t.Fatalf("stored artifact is missing before project deletion: %v", err)
	}
	service.SetArtifactCleaner(artifactService)
	if err := service.Delete(ctx, project.ID, 1); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if _, err := os.Stat(artifactPath); !os.IsNotExist(err) {
		t.Fatalf("artifact storage after project deletion error = %v, want not-exist", err)
	}
	if _, err := artifactService.GetByID(ctx, artifact.ID); err == nil {
		t.Fatal("project artifact record still exists after project deletion")
	}
}

func boolPointer(value bool) *bool { return &value }
