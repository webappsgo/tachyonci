package artifact

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
)

// Service handles artifact business logic
type Service struct {
	db                     *database.Database
	storage                Storage
	storageResolver        func(context.Context, int, string) (Storage, error)
	projectStorageResolver func(context.Context, int) (string, string, Storage, error)
	config                 *StorageConfig
	dedupMu                sync.Mutex
	dedupDB                map[string]deduplicatedArtifact
}

// SetStorageResolver configures owner-scoped access to pinned user storage.
func (s *Service) SetStorageResolver(resolver func(context.Context, int, string) (Storage, error)) {
	s.storageResolver = resolver
}

// SetProjectStorageResolver selects the owner's configured storage for a build.
func (s *Service) SetProjectStorageResolver(resolver func(context.Context, int) (string, string, Storage, error)) {
	s.projectStorageResolver = resolver
}

type deduplicatedArtifact struct {
	storagePath string
	compressed  bool
}

var ErrInvalidArtifactName = errors.New("artifact name must be a relative path without traversal segments")
var ErrArtifactNotInBuild = errors.New("artifact does not belong to the requested build")

// NewService creates a new artifact service
func NewService(db *database.Database, config *StorageConfig) *Service {
	if config == nil {
		config = &StorageConfig{}
	}
	var storage Storage

	switch config.Type {
	case "s3":
		storage = NewS3Storage(config.S3Bucket, config.S3Region, config.S3AccessKey, config.S3SecretKey)
	case "gcs":
		storage = NewGCSStorage(config.GCSBucket, config.GCSCredentials)
	case "azure":
		storage = NewAzureStorage(config.AzureContainer, config.AzureAccountName, config.AzureAccountKey)
	default:
		// Default to local storage
		config.Type = "local"
		if config.LocalPath == "" {
			config.LocalPath = filepath.Join(paths.DataDir(), "artifacts")
		}
		storage = NewLocalStorage(config.LocalPath)
	}

	// Set defaults
	if config.RetentionDays == 0 {
		config.RetentionDays = 30
	}

	return &Service{
		db:      db,
		storage: storage,
		config:  config,
		dedupDB: make(map[string]deduplicatedArtifact),
	}
}

// Store stores an artifact
func (s *Service) Store(ctx context.Context, buildID int, name string, data []byte) (*Artifact, error) {
	return s.StoreWithStorage(ctx, buildID, name, data, "", s.config.Type, s.storage)
}

// StoreForBuild uses the storage connection selected on the build's project.
func (s *Service) StoreForBuild(ctx context.Context, buildID int, name string, data []byte) (*Artifact, error) {
	if s.projectStorageResolver == nil {
		return s.Store(ctx, buildID, name, data)
	}
	connectionID, storageType, storage, err := s.projectStorageResolver(ctx, buildID)
	if err != nil {
		return nil, err
	}
	if connectionID == "" {
		return s.Store(ctx, buildID, name, data)
	}
	return s.StoreWithStorage(ctx, buildID, name, data, connectionID, storageType, storage)
}

// StoreWithStorage persists an artifact using the selected project storage.
func (s *Service) StoreWithStorage(ctx context.Context, buildID int, name string, data []byte, connectionID, storageType string, storage Storage) (*Artifact, error) {
	if buildID <= 0 {
		return nil, fmt.Errorf("build ID must be positive")
	}
	if err := validateArtifactName(name); err != nil {
		return nil, err
	}
	if storage == nil || storageType == "" {
		return nil, errors.New("artifact storage is not configured")
	}
	if s.config.Deduplication {
		s.dedupMu.Lock()
		defer s.dedupMu.Unlock()
	}

	// Calculate hash for deduplication
	hash := CalculateHash(data)

	// Check for existing artifact with same hash (deduplication)
	var storagePath string
	var compressed bool
	if s.config.Deduplication {
		dedupKey := connectionID + ":" + hash
		if existingPath, ok := s.dedupDB[dedupKey]; ok {
			log.Printf("Artifact deduplicated: hash %s already exists", hash[:8])
			storagePath = existingPath.storagePath
			compressed = existingPath.compressed
		}
	}
	deduplicated := storagePath != ""

	// Compress if enabled
	var dataToStore []byte
	if s.config.Compression && storagePath == "" {
		var err error
		dataToStore, err = CompressData(data)
		if err != nil {
			log.Printf("Warning: failed to compress artifact: %v", err)
			dataToStore = data
		} else {
			compressed = true
			log.Printf("Compressed artifact: %d -> %d bytes (%.1f%%)",
				len(data), len(dataToStore),
				float64(len(dataToStore))/float64(len(data))*100)
		}
	} else {
		dataToStore = data
	}

	if storagePath == "" {
		storagePath = filepath.Join(fmt.Sprintf("build-%d", buildID), name)
	}

	// Create artifact record
	artifact := &Artifact{
		BuildID:             buildID,
		Name:                name,
		Path:                name,
		Size:                int64(len(data)), // Original size
		Hash:                hash,
		StorageType:         storageType,
		StoragePath:         storagePath,
		StorageConnectionID: connectionID,
		Compressed:          compressed,
		CreatedAt:           time.Now(),
	}

	// Set expiry
	if s.config.RetentionDays > 0 {
		artifact.ExpiresAt = time.Now().AddDate(0, 0, s.config.RetentionDays)
	}

	// Save to database
	if err := s.createArtifactRecord(ctx, artifact); err != nil {
		return nil, fmt.Errorf("failed to create artifact record: %w", err)
	}
	if connectionID != "" && s.storageResolver != nil {
		resolvedStorage, resolveErr := s.storageResolver(ctx, buildID, connectionID)
		if resolveErr != nil {
			if cleanupErr := s.deletePendingArtifactRecord(ctx, artifact.ID); cleanupErr != nil {
				log.Printf("Warning: failed to remove pending artifact %d: %v", artifact.ID, cleanupErr)
			}
			return nil, fmt.Errorf("resolve pinned artifact storage: %w", resolveErr)
		}
		storage = resolvedStorage
	}
	if !deduplicated {
		if err := storage.Store(ctx, storagePath, dataToStore); err != nil {
			if cleanupErr := storage.Delete(ctx, storagePath); cleanupErr != nil {
				log.Printf("Warning: failed to clean partially stored artifact %d: %v", artifact.ID, cleanupErr)
			} else if cleanupErr := s.deletePendingArtifactRecord(ctx, artifact.ID); cleanupErr != nil {
				log.Printf("Warning: failed to remove pending artifact %d: %v", artifact.ID, cleanupErr)
			}
			return nil, fmt.Errorf("failed to store artifact: %w", err)
		}
	}
	if err := s.markArtifactReady(ctx, artifact.ID); err != nil {
		return nil, fmt.Errorf("failed to finalize artifact record: %w", err)
	}
	if s.config.Deduplication && storagePath != "" {
		s.dedupDB[connectionID+":"+hash] = deduplicatedArtifact{storagePath: storagePath, compressed: compressed}
	}

	log.Printf("Stored artifact: %s (build %d, size %d bytes, hash %s)",
		name, buildID, len(data), hash[:8])

	return artifact, nil
}

func validateArtifactName(name string) error {
	if name == "" || filepath.IsAbs(name) || strings.ContainsRune(name, '\x00') || strings.Contains(name, "\\") {
		return ErrInvalidArtifactName
	}
	if len(name) >= 2 && ((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= 'A' && name[0] <= 'Z')) && name[1] == ':' {
		return ErrInvalidArtifactName
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return ErrInvalidArtifactName
		}
	}
	return nil
}

// Retrieve retrieves an artifact
func (s *Service) Retrieve(ctx context.Context, id int) (*Artifact, []byte, error) {
	// Get artifact record
	artifact, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	return s.retrieveStored(ctx, artifact)
}

// RetrieveForBuild returns artifact data only when its record belongs to the
// build that the caller has already authorized.
func (s *Service) RetrieveForBuild(ctx context.Context, id, buildID int) (*Artifact, []byte, error) {
	if id <= 0 || buildID <= 0 {
		return nil, nil, ErrArtifactNotInBuild
	}
	artifact, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if artifact.BuildID != buildID {
		return nil, nil, ErrArtifactNotInBuild
	}
	return s.retrieveStored(ctx, artifact)
}

// retrieveStored loads data only after the artifact record has been
// authorized for the requested build.
func (s *Service) retrieveStored(ctx context.Context, artifact *Artifact) (*Artifact, []byte, error) {
	storage, err := s.storageForArtifact(ctx, artifact)
	if err != nil {
		return nil, nil, err
	}
	// Retrieve data from storage
	data, err := storage.Retrieve(ctx, artifact.StoragePath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to retrieve artifact: %w", err)
	}

	// Decompress if needed
	if artifact.Compressed {
		data, err = DecompressData(data)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to decompress artifact: %w", err)
		}
	}

	return artifact, data, nil
}

func (s *Service) storageForArtifact(ctx context.Context, artifact *Artifact) (Storage, error) {
	if artifact.StorageConnectionID == "" {
		return s.storage, nil
	}
	if s.storageResolver == nil {
		return nil, errors.New("pinned artifact storage is unavailable")
	}
	return s.storageResolver(ctx, artifact.BuildID, artifact.StorageConnectionID)
}

// GetByID retrieves artifact metadata by ID
func (s *Service) GetByID(ctx context.Context, id int) (*Artifact, error) {
	artifact, state, err := s.getArtifactByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if state != "ready" {
		return nil, errors.New("artifact not found")
	}
	return artifact, nil
}

func (s *Service) getArtifactByID(ctx context.Context, id int) (*Artifact, string, error) {
	query, err := s.resolveQuery(`
		SELECT id, build_id, name, path, size, content_type, hash,
			storage_type, storage_path, storage_connection_id, compressed, expires_at, created_at, storage_state
		FROM artifacts
		WHERE id = ?
	`)
	if err != nil {
		return nil, "", err
	}

	var artifact Artifact
	var expiresAt *time.Time
	var state string

	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, id).Scan(
			&artifact.ID,
			&artifact.BuildID,
			&artifact.Name,
			&artifact.Path,
			&artifact.Size,
			&artifact.ContentType,
			&artifact.Hash,
			&artifact.StorageType,
			&artifact.StoragePath,
			&artifact.StorageConnectionID,
			&artifact.Compressed,
			&expiresAt,
			&artifact.CreatedAt,
			&state,
		)
	})
	if err != nil {
		return nil, "", fmt.Errorf("artifact not found: %w", err)
	}

	if expiresAt != nil {
		artifact.ExpiresAt = *expiresAt
	}

	return &artifact, state, nil
}

// ListByBuild retrieves all artifacts for a build
func (s *Service) ListByBuild(ctx context.Context, buildID int) ([]*Artifact, error) {
	query, err := s.resolveQuery(`
		SELECT id, build_id, name, path, size, content_type, hash,
			storage_type, storage_path, storage_connection_id, compressed, expires_at, created_at
		FROM artifacts
		WHERE build_id = ? AND storage_state = 'ready'
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}

	var artifacts []*Artifact
	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, buildID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var artifact Artifact
			var expiresAt *time.Time
			if err := rows.Scan(
				&artifact.ID,
				&artifact.BuildID,
				&artifact.Name,
				&artifact.Path,
				&artifact.Size,
				&artifact.ContentType,
				&artifact.Hash,
				&artifact.StorageType,
				&artifact.StoragePath,
				&artifact.StorageConnectionID,
				&artifact.Compressed,
				&expiresAt,
				&artifact.CreatedAt,
			); err != nil {
				return fmt.Errorf("failed to scan artifact: %w", err)
			}
			if expiresAt != nil {
				artifact.ExpiresAt = *expiresAt
			}
			artifacts = append(artifacts, &artifact)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list artifacts: %w", err)
	}

	return artifacts, nil
}

// DeleteByProject removes the stored artifacts owned by every build in a project.
func (s *Service) DeleteByProject(ctx context.Context, projectID int) error {
	query, err := s.resolveQuery(`SELECT a.id FROM artifacts a JOIN builds b ON b.id = a.build_id WHERE b.project_id = ? ORDER BY a.id`)
	if err != nil {
		return fmt.Errorf("resolve project artifact query: %w", err)
	}
	ids := make([]int, 0)
	if err := s.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, projectID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id int
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("read project artifact ID: %w", err)
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}); err != nil {
		return fmt.Errorf("list project artifacts for deletion: %w", err)
	}
	for _, id := range ids {
		if err := s.Delete(ctx, id); err != nil {
			return fmt.Errorf("delete project artifact %d: %w", id, err)
		}
	}
	return nil
}

// Delete deletes an artifact
func (s *Service) Delete(ctx context.Context, id int) error {
	if s.config.Deduplication {
		s.dedupMu.Lock()
		defer s.dedupMu.Unlock()
	}

	artifact, state, err := s.getArtifactByID(ctx, id)
	if err != nil {
		return err
	}
	if state != "deleting" {
		query, err := s.resolveQuery(`UPDATE artifacts SET storage_state = 'deleting' WHERE id = ? AND storage_state = ?`)
		if err != nil {
			return err
		}
		if err := s.db.WriteForTable(ctx, "artifacts", func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, query, id, state)
			return err
		}); err != nil {
			return fmt.Errorf("mark artifact for deletion: %w", err)
		}
	}
	restoreState := func(deleteErr error) error {
		if state == "deleting" {
			return deleteErr
		}
		query, err := s.resolveQuery(`UPDATE artifacts SET storage_state = ? WHERE id = ? AND storage_state = 'deleting'`)
		if err != nil {
			return fmt.Errorf("%w (resolve artifact state restore: %v)", deleteErr, err)
		}
		if err := s.db.WriteForTable(ctx, "artifacts", func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, query, state, id)
			return err
		}); err != nil {
			return fmt.Errorf("%w (restore artifact state: %v)", deleteErr, err)
		}
		return deleteErr
	}

	// Check if other artifacts use the same storage path (deduplication)
	if s.config.Deduplication {
		count, err := s.countArtifactsByStoragePath(ctx, artifact.StoragePath, artifact.StorageConnectionID)
		if err != nil {
			return restoreState(err)
		}

		if count == 0 {
			storage, err := s.storageForArtifact(ctx, artifact)
			if err != nil {
				return restoreState(err)
			}
			if err := storage.Delete(ctx, artifact.StoragePath); err != nil {
				return restoreState(fmt.Errorf("failed to delete artifact from storage: %w", err))
			}

			// Remove from dedup database
			delete(s.dedupDB, artifact.StorageConnectionID+":"+artifact.Hash)
		}
	} else {
		// Delete from storage
		storage, err := s.storageForArtifact(ctx, artifact)
		if err != nil {
			return restoreState(err)
		}
		if err := storage.Delete(ctx, artifact.StoragePath); err != nil {
			return restoreState(fmt.Errorf("failed to delete artifact from storage: %w", err))
		}
	}

	// Delete record from database
	return s.db.WriteForTable(ctx, "artifacts", func(tx *sql.Tx) error {
		if artifact.StorageConnectionID != "" {
			ownerQuery, err := database.ResolveSQLTableNames(s.db.GetType(), `SELECT p.user_id FROM builds b JOIN projects p ON p.id = b.project_id WHERE b.id = ?`)
			if err != nil {
				return err
			}
			ownerQuery = database.BindSQLPlaceholders(s.db.Dialect(), ownerQuery)
			var ownerID int
			if err := tx.QueryRowContext(ctx, ownerQuery, artifact.BuildID).Scan(&ownerID); err != nil {
				return fmt.Errorf("resolve artifact storage owner: %w", err)
			}
			if err := s.db.LockStorageConnectionTx(ctx, tx, ownerID, artifact.StorageConnectionID); err != nil {
				return err
			}
		}
		query, err := database.ResolveSQLTableNames(s.db.GetType(), `DELETE FROM artifacts WHERE id = ? AND storage_state = 'deleting'`)
		if err != nil {
			return err
		}
		query = database.BindSQLPlaceholders(s.db.Dialect(), query)
		if _, err := tx.ExecContext(ctx, query, id); err != nil {
			return fmt.Errorf("failed to delete artifact record: %w", err)
		}
		return nil
	})
}

// CleanupExpired removes expired artifacts
func (s *Service) CleanupExpired(ctx context.Context) error {
	query, err := s.resolveQuery(`
		SELECT id FROM artifacts
		WHERE storage_state = 'deleting'
		   OR (storage_state = 'ready' AND expires_at IS NOT NULL AND expires_at < ?)
	   OR (storage_state = 'pending' AND created_at < ?)
	`)
	if err != nil {
		return fmt.Errorf("resolve expired artifact query: %w", err)
	}

	now := time.Now()
	var expiredIDs []int
	if err := s.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, now, now.Add(-time.Hour))
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id int
			if err := rows.Scan(&id); err != nil {
				return err
			}
			expiredIDs = append(expiredIDs, id)
		}
		return rows.Err()
	}); err != nil {
		return fmt.Errorf("failed to query expired artifacts: %w", err)
	}

	log.Printf("Found %d expired artifacts to cleanup", len(expiredIDs))

	for _, id := range expiredIDs {
		if err := s.Delete(ctx, id); err != nil {
			log.Printf("Warning: failed to delete expired artifact %d: %v", id, err)
		}
	}

	return nil
}

// createArtifactRecord creates an artifact record in the database
func (s *Service) createArtifactRecord(ctx context.Context, artifact *Artifact) error {
	query := `
		INSERT INTO artifacts (build_id, name, path, size, content_type, hash,
			storage_type, storage_path, storage_connection_id, compressed, expires_at, created_at, storage_state)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')
	`

	var expiresAt interface{}
	if !artifact.ExpiresAt.IsZero() {
		expiresAt = artifact.ExpiresAt
	}

	return s.db.WriteForTable(ctx, "artifacts", func(tx *sql.Tx) error {
		if artifact.StorageConnectionID != "" {
			ownerQuery, err := database.ResolveSQLTableNames(s.db.GetType(), `SELECT p.user_id FROM builds b JOIN projects p ON p.id = b.project_id WHERE b.id = ?`)
			if err != nil {
				return err
			}
			ownerQuery = database.BindSQLPlaceholders(s.db.Dialect(), ownerQuery)
			var ownerID int
			if err := tx.QueryRowContext(ctx, ownerQuery, artifact.BuildID).Scan(&ownerID); err != nil {
				return fmt.Errorf("resolve artifact storage owner: %w", err)
			}
			if err := s.db.LockStorageConnectionTx(ctx, tx, ownerID, artifact.StorageConnectionID); err != nil {
				return err
			}
		}
		resolved, err := database.ResolveSQLTableNames(s.db.GetType(), query)
		if err != nil {
			return err
		}
		resolved = database.BindSQLPlaceholders(s.db.Dialect(), resolved)
		args := []interface{}{artifact.BuildID, artifact.Name, artifact.Path, artifact.Size, artifact.ContentType, artifact.Hash, artifact.StorageType, artifact.StoragePath, artifact.StorageConnectionID, artifact.Compressed, expiresAt, artifact.CreatedAt}
		if s.db.Dialect() == "postgres" || s.db.Dialect() == "postgresql" {
			return tx.QueryRowContext(ctx, resolved+" RETURNING id", args...).Scan(&artifact.ID)
		}
		result, err := tx.ExecContext(ctx, resolved, args...)
		if err != nil {
			return err
		}
		id, err := result.LastInsertId()
		if err != nil {
			return err
		}
		artifact.ID = int(id)
		return nil
	})
}

func (s *Service) markArtifactReady(ctx context.Context, id int) error {
	query, err := s.resolveQuery(`UPDATE artifacts SET storage_state = 'ready' WHERE id = ? AND storage_state = 'pending'`)
	if err != nil {
		return err
	}
	return s.db.WriteForTable(ctx, "artifacts", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, id)
		return err
	})
}

func (s *Service) deletePendingArtifactRecord(ctx context.Context, id int) error {
	query, err := s.resolveQuery(`DELETE FROM artifacts WHERE id = ? AND storage_state = 'pending'`)
	if err != nil {
		return err
	}
	return s.db.WriteForTable(ctx, "artifacts", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, id)
		return err
	})
}

// countArtifactsByStoragePath counts artifacts using the same storage path
func (s *Service) countArtifactsByStoragePath(ctx context.Context, storagePath, connectionID string) (int, error) {
	query, err := s.resolveQuery(`SELECT COUNT(*) FROM artifacts WHERE storage_path = ? AND storage_connection_id = ? AND storage_state IN ('ready', 'pending')`)
	if err != nil {
		return 0, err
	}

	var count int
	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, storagePath, connectionID).Scan(&count)
	})
	if err != nil {
		return 0, err
	}

	return count, nil
}

// GetStorageStats returns storage statistics
func (s *Service) GetStorageStats(ctx context.Context) (map[string]interface{}, error) {
	query, err := s.resolveQuery(`
		SELECT
			COUNT(*) as total_artifacts,
			SUM(size) as total_size,
			COUNT(DISTINCT storage_path) as unique_files
		FROM artifacts
		WHERE storage_state = 'ready'
	`)
	if err != nil {
		return nil, err
	}

	var totalArtifacts, totalSize, uniqueFiles int64
	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query).Scan(&totalArtifacts, &totalSize, &uniqueFiles)
	})
	if err != nil {
		return nil, err
	}

	dedupRatio := float64(0)
	if totalArtifacts > 0 {
		dedupRatio = (1 - float64(uniqueFiles)/float64(totalArtifacts)) * 100
	}

	stats := map[string]interface{}{
		"total_artifacts": totalArtifacts,
		"total_size":      totalSize,
		"unique_files":    uniqueFiles,
		"dedup_ratio":     fmt.Sprintf("%.1f%%", dedupRatio),
		"storage_type":    s.config.Type,
		"compression":     s.config.Compression,
		"deduplication":   s.config.Deduplication,
		"retention_days":  s.config.RetentionDays,
	}

	return stats, nil
}

func (s *Service) resolveQuery(query string) (string, error) {
	resolved, err := database.ResolveSQLTableNames(s.db.GetType(), query)
	if err != nil {
		return "", err
	}
	return database.BindSQLPlaceholders(s.db.Dialect(), resolved), nil
}
