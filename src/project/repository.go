package project

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

// Repository handles project data operations
type Repository struct {
	db *database.Database
}

// NewRepository creates a new project repository
func NewRepository(db *database.Database) *Repository {
	return &Repository{db: db}
}

// Create creates a new project
func (r *Repository) Create(ctx context.Context, project *Project) error {
	query := `
		INSERT INTO projects (user_id, name, repository_url, branch, pipeline_config, auto_detect, storage_connection_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`

	project.CreatedAt = time.Now()

	// Convert pipeline config to string for storage
	var pipelineStr interface{}
	if len(project.PipelineConfig) > 0 {
		pipelineStr = string(project.PipelineConfig)
	}

	return r.db.WriteForTable(ctx, "projects", func(tx *sql.Tx) error {
		if project.StorageConnectionID != "" {
			if err := r.db.LockStorageConnectionTx(ctx, tx, project.UserID, project.StorageConnectionID); err != nil {
				return fmt.Errorf("%w: %v", ErrInvalidStorageConnection, err)
			}
		}
		resolved, err := database.ResolveSQLTableNames(r.db.GetType(), query)
		if err != nil {
			return err
		}
		resolved = database.BindSQLPlaceholders(r.db.Dialect(), resolved)
		args := []interface{}{project.UserID, project.Name, project.RepositoryURL, project.Branch, pipelineStr, project.AutoDetect, project.StorageConnectionID, project.CreatedAt}
		if r.db.Dialect() == "postgres" || r.db.Dialect() == "postgresql" {
			if err := tx.QueryRowContext(ctx, resolved+" RETURNING id", args...).Scan(&project.ID); err != nil {
				return fmt.Errorf("failed to create project: %w", err)
			}
			return nil
		}
		result, err := tx.ExecContext(ctx, resolved, args...)
		if err != nil {
			return fmt.Errorf("failed to create project: %w", err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			return fmt.Errorf("failed to get project ID: %w", err)
		}
		project.ID = int(id)
		return nil
	})
}

// GetByID retrieves a project by ID
func (r *Repository) GetByID(ctx context.Context, id int) (*Project, error) {
	query := `
		SELECT id, user_id, name, repository_url, branch, pipeline_config, auto_detect, storage_connection_id, created_at
		FROM projects
		WHERE id = ?
	`
	return r.getProject(ctx, query, id)
}

// GetByUserAndName retrieves a project by user ID and name
func (r *Repository) GetByUserAndName(ctx context.Context, userID int, name string) (*Project, error) {
	query := `
		SELECT id, user_id, name, repository_url, branch, pipeline_config, auto_detect, storage_connection_id, created_at
		FROM projects
		WHERE user_id = ? AND name = ?
	`

	return r.getProject(ctx, query, userID, name)
}

// ListByUser retrieves all projects for a user
func (r *Repository) ListByUser(ctx context.Context, userID int) ([]*Project, error) {
	query := `
		SELECT id, user_id, name, repository_url, branch, pipeline_config, auto_detect, storage_connection_id, created_at
		FROM projects
		WHERE user_id = ?
		ORDER BY created_at DESC
	`

	return r.listProjects(ctx, query, userID)
}

// ListAll retrieves all projects (admin only)
func (r *Repository) ListAll(ctx context.Context) ([]*Project, error) {
	query := `
		SELECT id, user_id, name, repository_url, branch, pipeline_config, auto_detect, storage_connection_id, created_at
		FROM projects
		ORDER BY created_at DESC
	`

	return r.listProjects(ctx, query)
}

// Update updates a project
func (r *Repository) Update(ctx context.Context, project *Project) error {
	query := `
		UPDATE projects
		SET name = ?, repository_url = ?, branch = ?, pipeline_config = ?, auto_detect = ?, storage_connection_id = ?
		WHERE id = ?
	`

	var pipelineStr interface{}
	if len(project.PipelineConfig) > 0 {
		pipelineStr = string(project.PipelineConfig)
	}

	return r.db.WriteForTable(ctx, "projects", func(tx *sql.Tx) error {
		selectQuery, err := database.ResolveSQLTableNames(r.db.GetType(), `SELECT user_id, storage_connection_id FROM projects WHERE id = ?`)
		if err != nil {
			return err
		}
		selectQuery = database.BindSQLPlaceholders(r.db.Dialect(), selectQuery)
		var userID int
		var oldConnectionID string
		if err := tx.QueryRowContext(ctx, selectQuery, project.ID).Scan(&userID, &oldConnectionID); err != nil {
			if err == sql.ErrNoRows {
				return ErrProjectNotFound
			}
			return fmt.Errorf("failed to load project for update: %w", err)
		}
		connectionIDs := []string{oldConnectionID, project.StorageConnectionID}
		sort.Strings(connectionIDs)
		previous := ""
		for _, connectionID := range connectionIDs {
			if connectionID == "" || connectionID == previous {
				continue
			}
			if err := r.db.LockStorageConnectionTx(ctx, tx, userID, connectionID); err != nil {
				return fmt.Errorf("%w: %v", ErrInvalidStorageConnection, err)
			}
			previous = connectionID
		}
		resolved, err := database.ResolveSQLTableNames(r.db.GetType(), query)
		if err != nil {
			return err
		}
		resolved = database.BindSQLPlaceholders(r.db.Dialect(), resolved)
		if _, err := tx.ExecContext(ctx, resolved,
			project.Name, project.RepositoryURL, project.Branch, pipelineStr,
			project.AutoDetect, project.StorageConnectionID, project.ID,
		); err != nil {
			return fmt.Errorf("failed to update project: %w", err)
		}
		return nil
	})
}

// Delete deletes a project
func (r *Repository) Delete(ctx context.Context, id int) error {
	projectIDPlaceholder := "?"
	if r.db.GetType() == "postgres" || r.db.GetType() == "postgresql" {
		projectIDPlaceholder = "$1"
	}
	return r.db.WriteForTable(ctx, "projects", func(tx *sql.Tx) error {
		queries := []string{
			"DELETE FROM artifacts WHERE build_id IN (SELECT id FROM builds WHERE project_id = " + projectIDPlaceholder + ")",
			"DELETE FROM builds WHERE project_id = " + projectIDPlaceholder,
			"DELETE FROM projects WHERE id = " + projectIDPlaceholder,
		}
		for _, query := range queries {
			resolved, err := database.ResolveSQLTableNames(r.db.GetType(), query)
			if err != nil {
				return fmt.Errorf("resolve project deletion tables: %w", err)
			}
			resolved = database.BindSQLPlaceholders(r.db.Dialect(), resolved)
			if _, err := tx.ExecContext(ctx, resolved, id); err != nil {
				return fmt.Errorf("failed to delete project and build records: %w", err)
			}
		}
		return nil
	})
}

// Exists checks if a project with the given name exists for a user
func (r *Repository) Exists(ctx context.Context, userID int, name string) (bool, error) {
	query := `SELECT COUNT(*) FROM projects WHERE user_id = ? AND name = ?`

	count, err := r.countProjects(ctx, query, userID, name)
	if err != nil {
		return false, fmt.Errorf("failed to check project existence: %w", err)
	}

	return count > 0, nil
}

// Count returns the total number of projects for a user
func (r *Repository) Count(ctx context.Context, userID int) (int, error) {
	query := `SELECT COUNT(*) FROM projects WHERE user_id = ?`

	count, err := r.countProjects(ctx, query, userID)
	if err != nil {
		return 0, fmt.Errorf("failed to count projects: %w", err)
	}

	return count, nil
}

func (r *Repository) getProject(ctx context.Context, query string, args ...any) (*Project, error) {
	query, err := r.resolveReadQuery(query)
	if err != nil {
		return nil, err
	}
	project := &Project{}
	var pipelineStr sql.NullString
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, args...).Scan(
			&project.ID,
			&project.UserID,
			&project.Name,
			&project.RepositoryURL,
			&project.Branch,
			&pipelineStr,
			&project.AutoDetect,
			&project.StorageConnectionID,
			&project.CreatedAt,
		)
	})
	if err == sql.ErrNoRows {
		return nil, ErrProjectNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get project: %w", err)
	}
	if pipelineStr.Valid {
		project.PipelineConfig = json.RawMessage(pipelineStr.String)
	}
	return project, nil
}

func (r *Repository) listProjects(ctx context.Context, query string, args ...any) ([]*Project, error) {
	query, err := r.resolveReadQuery(query)
	if err != nil {
		return nil, err
	}
	var projects []*Project
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, queryErr := read.Query(query, args...)
		if queryErr != nil {
			return queryErr
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			project := &Project{}
			var pipelineStr sql.NullString
			if scanErr := rows.Scan(
				&project.ID,
				&project.UserID,
				&project.Name,
				&project.RepositoryURL,
				&project.Branch,
				&pipelineStr,
				&project.AutoDetect,
				&project.StorageConnectionID,
				&project.CreatedAt,
			); scanErr != nil {
				return fmt.Errorf("failed to scan project: %w", scanErr)
			}
			if pipelineStr.Valid {
				project.PipelineConfig = json.RawMessage(pipelineStr.String)
			}
			projects = append(projects, project)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return projects, nil
}

func (r *Repository) countProjects(ctx context.Context, query string, args ...any) (int, error) {
	query, err := r.resolveReadQuery(query)
	if err != nil {
		return 0, err
	}
	var count int
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, args...).Scan(&count)
	})
	return count, err
}

func (r *Repository) resolveReadQuery(query string) (string, error) {
	return resolveProjectReadQuery(r.db.GetType(), query)
}

func resolveProjectReadQuery(dialect, query string) (string, error) {
	resolved, err := database.ResolveSQLTableNames(dialect, query)
	if err != nil {
		return "", err
	}
	return database.BindSQLPlaceholders(dialect, resolved), nil
}
