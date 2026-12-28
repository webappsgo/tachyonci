package artifact

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

type failingDeleteStorage struct {
	Storage
	err error
}

type countingRetrieveStorage struct {
	Storage
	retrieved int
}

type blockingStoreStorage struct {
	Storage
	started chan struct{}
	release chan struct{}
}

type memoryStorage struct {
	objects map[string][]byte
}

func (s *memoryStorage) Store(_ context.Context, path string, data []byte) error {
	if s.objects == nil {
		s.objects = make(map[string][]byte)
	}
	s.objects[path] = bytes.Clone(data)
	return nil
}

func (s *memoryStorage) Retrieve(_ context.Context, path string) ([]byte, error) {
	data, ok := s.objects[path]
	if !ok {
		return nil, errors.New("object not found")
	}
	return bytes.Clone(data), nil
}

func (s *memoryStorage) Delete(_ context.Context, path string) error {
	delete(s.objects, path)
	return nil
}

func (s *memoryStorage) Exists(_ context.Context, path string) (bool, error) {
	_, ok := s.objects[path]
	return ok, nil
}

func (s *memoryStorage) GetURL(_ context.Context, path string, _ int) (string, error) {
	return path, nil
}

func (s *countingRetrieveStorage) Retrieve(ctx context.Context, path string) ([]byte, error) {
	s.retrieved++
	return s.Storage.Retrieve(ctx, path)
}

func (s *blockingStoreStorage) Store(ctx context.Context, path string, data []byte) error {
	close(s.started)
	select {
	case <-s.release:
		return s.Storage.Store(ctx, path, data)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s failingDeleteStorage) Delete(context.Context, string) error {
	return s.err
}

func newArtifactServiceTest(t *testing.T, options *StorageConfig) (*Service, *database.Database) {
	t.Helper()
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "artifacts.db"), MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return NewService(db, options), db
}

func createArtifactBuild(t *testing.T, db *database.Database, buildID int) {
	t.Helper()
	ctx := context.Background()
	if err := db.WriteForTable(ctx, "users", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO users (id, username, email, password_hash, role_id) VALUES (1, 'artifact-owner', 'artifact-owner@example.test', 'hash', 3) ON CONFLICT(id) DO NOTHING`)
		return err
	}); err != nil {
		t.Fatalf("create artifact owner: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO user_nodes(id, user_id, name, connection_type) VALUES (7, 1, 'artifact-storage', 'storage') ON CONFLICT(id) DO NOTHING`); err != nil {
		t.Fatalf("create artifact storage connection: %v", err)
	}
	if err := db.WriteForTable(ctx, "projects", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO projects (id, user_id, name, repository_url) VALUES (?, 1, ?, 'https://example.test/repo.git') ON CONFLICT(id) DO NOTHING`, buildID, "artifact-project-"+strconv.Itoa(buildID))
		return err
	}); err != nil {
		t.Fatalf("create artifact project: %v", err)
	}
	if err := db.WriteForTable(ctx, "builds", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO builds (id, project_id, build_number) VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING`, buildID, buildID, buildID)
		return err
	}); err != nil {
		t.Fatalf("create artifact build: %v", err)
	}
}

func TestArtifactStoreRejectsInvalidBuildIDsAndNames(t *testing.T) {
	service, _ := newArtifactServiceTest(t, &StorageConfig{Type: "local", LocalPath: filepath.Join(t.TempDir(), "objects")})
	for _, test := range []struct {
		name    string
		buildID int
	}{
		{name: "result.bin", buildID: 0},
		{name: "../other-build/result.bin", buildID: 1},
		{name: "nested/../../other-build/result.bin", buildID: 1},
		{name: "", buildID: 1},
		{name: `nested\\result.bin`, buildID: 1},
	} {
		if _, err := service.Store(context.Background(), test.buildID, test.name, []byte("data")); err == nil {
			t.Errorf("Store(buildID=%d, name=%q) succeeded", test.buildID, test.name)
		} else if test.buildID > 0 && !errors.Is(err, ErrInvalidArtifactName) {
			t.Errorf("Store(name=%q) error = %v, want ErrInvalidArtifactName", test.name, err)
		}
	}
}

func TestArtifactServiceCompressedDeduplicationLifecycle(t *testing.T) {
	ctx := context.Background()
	service, db := newArtifactServiceTest(t, &StorageConfig{
		Type: "local", LocalPath: filepath.Join(t.TempDir(), "objects"), Deduplication: true, Compression: true, RetentionDays: 1,
	})
	createArtifactBuild(t, db, 10)
	createArtifactBuild(t, db, 20)
	data := bytes.Repeat([]byte("artifact-payload-"), 40)
	first, err := service.Store(ctx, 10, "result.bin", data)
	if err != nil {
		t.Fatalf("Store(first) error = %v", err)
	}
	second, err := service.Store(ctx, 20, "copy.bin", data)
	if err != nil {
		t.Fatalf("Store(duplicate) error = %v", err)
	}
	if !first.Compressed || !second.Compressed || first.StoragePath != second.StoragePath || first.Hash != second.Hash || first.Size != int64(len(data)) {
		t.Fatalf("deduplicated artifact records = first %+v, second %+v", first, second)
	}
	gotArtifact, gotData, err := service.Retrieve(ctx, first.ID)
	if err != nil || gotArtifact.ID != first.ID || !bytes.Equal(gotData, data) {
		t.Fatalf("Retrieve() = (%+v, %q, %v)", gotArtifact, gotData, err)
	}
	listed, err := service.ListByBuild(ctx, 20)
	if err != nil || len(listed) != 1 || listed[0].ID != second.ID {
		t.Fatalf("ListByBuild() = (%+v, %v)", listed, err)
	}
	if err := service.Delete(ctx, first.ID); err != nil {
		t.Fatalf("Delete(first reference) error = %v", err)
	}
	if _, gotData, err := service.Retrieve(ctx, second.ID); err != nil || !bytes.Equal(gotData, data) {
		t.Fatalf("Retrieve(second reference) = (%q, %v)", gotData, err)
	}
	stats, err := service.GetStorageStats(ctx)
	if err != nil || stats["total_artifacts"] != int64(1) || stats["unique_files"] != int64(1) {
		t.Fatalf("GetStorageStats() = (%v, %v)", stats, err)
	}
	if _, err := db.Exec(ctx, "UPDATE artifacts SET expires_at = ? WHERE id = ?", time.Now().Add(-time.Hour), second.ID); err != nil {
		t.Fatal(err)
	}
	if err := service.CleanupExpired(ctx); err != nil {
		t.Fatalf("CleanupExpired() error = %v", err)
	}
	if _, err := service.GetByID(ctx, second.ID); err == nil {
		t.Fatal("expired artifact record remained after cleanup")
	}
}

func TestArtifactServiceReportsMissingArtifacts(t *testing.T) {
	ctx := context.Background()
	service, _ := newArtifactServiceTest(t, &StorageConfig{Type: "local", LocalPath: t.TempDir()})
	if _, err := service.GetByID(ctx, -1); err == nil {
		t.Fatal("GetByID() succeeded for a missing artifact")
	}
	if _, _, err := service.Retrieve(ctx, -1); err == nil {
		t.Fatal("Retrieve() succeeded for a missing artifact")
	}
}

func TestRetrieveForBuildChecksOwnershipBeforeStorageRead(t *testing.T) {
	ctx := context.Background()
	service, db := newArtifactServiceTest(t, &StorageConfig{Type: "local", LocalPath: filepath.Join(t.TempDir(), "objects")})
	createArtifactBuild(t, db, 10)
	createArtifactBuild(t, db, 20)
	artifact, err := service.Store(ctx, 10, "result.bin", []byte("private build output"))
	if err != nil {
		t.Fatal(err)
	}
	storage := &countingRetrieveStorage{Storage: service.storage}
	service.storage = storage

	if _, _, err := service.RetrieveForBuild(ctx, artifact.ID, 20); !errors.Is(err, ErrArtifactNotInBuild) {
		t.Fatalf("RetrieveForBuild(other build) error = %v, want ErrArtifactNotInBuild", err)
	}
	if storage.retrieved != 0 {
		t.Fatalf("RetrieveForBuild(other build) read storage %d times, want 0", storage.retrieved)
	}

	_, data, err := service.RetrieveForBuild(ctx, artifact.ID, 10)
	if err != nil || string(data) != "private build output" {
		t.Fatalf("RetrieveForBuild(owner build) = %q, %v", data, err)
	}
	if storage.retrieved != 1 {
		t.Fatalf("RetrieveForBuild(owner build) read storage %d times, want 1", storage.retrieved)
	}
}

func TestArtifactDeleteRetainsRecordWhenStorageDeleteFails(t *testing.T) {
	ctx := context.Background()
	service, db := newArtifactServiceTest(t, &StorageConfig{Type: "local", LocalPath: filepath.Join(t.TempDir(), "objects")})
	createArtifactBuild(t, db, 10)
	artifact, err := service.Store(ctx, 10, "result.bin", []byte("artifact payload"))
	if err != nil {
		t.Fatal(err)
	}
	service.storage = failingDeleteStorage{Storage: service.storage, err: errors.New("storage unavailable")}
	if err := service.Delete(ctx, artifact.ID); err == nil {
		t.Fatal("Delete() succeeded while storage deletion failed")
	}
	if _, err := service.GetByID(ctx, artifact.ID); err != nil {
		t.Fatalf("artifact record after failed storage deletion: %v", err)
	}
	if _, data, err := service.Retrieve(ctx, artifact.ID); err != nil || string(data) != "artifact payload" {
		t.Fatalf("artifact after failed storage deletion = %q, %v", data, err)
	}
}

func TestArtifactDeleteRetriesDeletingStateAndHidesItFromReads(t *testing.T) {
	ctx := context.Background()
	service, db := newArtifactServiceTest(t, &StorageConfig{Type: "local", LocalPath: filepath.Join(t.TempDir(), "objects")})
	createArtifactBuild(t, db, 10)
	artifact, err := service.Store(ctx, 10, "result.bin", []byte("artifact payload"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE artifacts SET storage_state = 'deleting' WHERE id = ?`, artifact.ID); err != nil {
		t.Fatal(err)
	}
	baseStorage := service.storage
	service.storage = failingDeleteStorage{Storage: baseStorage, err: errors.New("temporary storage failure")}
	if err := service.Delete(ctx, artifact.ID); err == nil {
		t.Fatal("Delete() succeeded while the remote delete failed")
	}
	if _, err := service.GetByID(ctx, artifact.ID); err == nil {
		t.Fatal("GetByID() exposed an artifact already marked deleting")
	}
	service.storage = baseStorage
	if err := service.CleanupExpired(ctx); err != nil {
		t.Fatalf("CleanupExpired() retry error = %v", err)
	}
	if _, _, err := service.getArtifactByID(ctx, artifact.ID); err == nil {
		t.Fatal("artifact record remained after successful deletion retry")
	}
}

func TestPendingArtifactReservationProtectsStorageConnectionDuringUpload(t *testing.T) {
	ctx := context.Background()
	service, db := newArtifactServiceTest(t, &StorageConfig{Type: "local", LocalPath: filepath.Join(t.TempDir(), "objects")})
	createArtifactBuild(t, db, 42)
	baseStorage := &memoryStorage{}
	blockingStorage := &blockingStoreStorage{Storage: baseStorage, started: make(chan struct{}), release: make(chan struct{})}
	service.SetStorageResolver(func(_ context.Context, buildID int, connectionID string) (Storage, error) {
		if buildID != 42 || connectionID != "storage_7" {
			return nil, errors.New("unexpected storage resolution request")
		}
		return blockingStorage, nil
	})
	result := make(chan error, 1)
	go func() {
		_, err := service.StoreWithStorage(ctx, 42, "result.bin", []byte("artifact payload"), "storage_7", "s3", blockingStorage)
		result <- err
	}()
	<-blockingStorage.started
	err := db.WriteForTable(ctx, "user_nodes", func(tx *sql.Tx) error {
		if err := db.LockStorageConnectionTx(ctx, tx, 1, "storage_7"); err != nil {
			return err
		}
		inUse, err := db.StorageConnectionInUseTx(ctx, tx, "storage_7")
		if err != nil {
			return err
		}
		if !inUse {
			return errors.New("connection has no reference during upload")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("storage connection reference check during upload: %v", err)
	}
	close(blockingStorage.release)
	if err := <-result; err != nil {
		t.Fatalf("StoreWithStorage() error = %v", err)
	}
}

func TestLocalArtifactStorageDefaultsToConfiguredDataDirectory(t *testing.T) {
	base := t.TempDir()
	t.Setenv("DATA_DIR", base)
	service, _ := newArtifactServiceTest(t, &StorageConfig{})
	if want := filepath.Join(base, "artifacts"); service.config.LocalPath != want {
		t.Fatalf("default local storage path = %q, want %q", service.config.LocalPath, want)
	}
}

func TestArtifactPinsAndResolvesOwnerStorageConnection(t *testing.T) {
	ctx := context.Background()
	service, db := newArtifactServiceTest(t, &StorageConfig{Type: "local", LocalPath: t.TempDir()})
	createArtifactBuild(t, db, 42)
	remote := &memoryStorage{}
	service.SetStorageResolver(func(_ context.Context, buildID int, connectionID string) (Storage, error) {
		if buildID != 42 || connectionID != "storage_7" {
			return nil, errors.New("unexpected storage resolution request")
		}
		return remote, nil
	})
	service.SetProjectStorageResolver(func(_ context.Context, buildID int) (string, string, Storage, error) {
		if buildID != 42 {
			return "", "", nil, errors.New("unexpected project storage resolution request")
		}
		return "storage_7", "s3", remote, nil
	})
	artifact, err := service.StoreForBuild(ctx, 42, "release.bin", []byte("remote payload"))
	if err != nil {
		t.Fatalf("StoreWithStorage() error = %v", err)
	}
	stored, err := service.GetByID(ctx, artifact.ID)
	if err != nil || stored.StorageConnectionID != "storage_7" || stored.StorageType != "s3" {
		t.Fatalf("stored connection pin = (%+v, %v)", stored, err)
	}
	if _, data, err := service.RetrieveForBuild(ctx, artifact.ID, 42); err != nil || string(data) != "remote payload" {
		t.Fatalf("RetrieveForBuild() = %q, %v", data, err)
	}
	if err := service.Delete(ctx, artifact.ID); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
}
