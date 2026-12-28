package build

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/webappsgo/tachyonci/src/database"
)

type rowScanner interface {
	Scan(dest ...any) error
}

// Repository handles build data operations.
type Repository struct {
	db *database.Database
}

func isPostgres(db *database.Database) bool {
	dialect := db.Dialect()
	return dialect == "postgres" || dialect == "postgresql"
}

func isMSSQL(db *database.Database) bool {
	dialect := db.Dialect()
	return dialect == "mssql" || dialect == "sqlserver"
}

// NewRepository creates a new build repository.
func NewRepository(db *database.Database) *Repository {
	return &Repository{db: db}
}

func (r *Repository) resolveQuery(query string) (string, error) {
	resolved, err := database.ResolveSQLTableNames(r.db.GetType(), query)
	if err != nil {
		return "", err
	}
	return database.BindSQLPlaceholders(r.db.Dialect(), resolved), nil
}

func (r *Repository) readRow(ctx context.Context, query string, args []any, scan func(*sql.Row) error) error {
	resolved, err := r.resolveQuery(query)
	if err != nil {
		return err
	}
	return r.db.Read(ctx, func(read database.ReadQuerier) error {
		return scan(read.QueryRow(resolved, args...))
	})
}

func (r *Repository) readBuilds(ctx context.Context, query string, args ...any) ([]*Build, error) {
	resolved, err := r.resolveQuery(query)
	if err != nil {
		return nil, err
	}
	var builds []*Build
	err = r.db.Read(ctx, func(read database.ReadQuerier) (readErr error) {
		rows, queryErr := read.Query(resolved, args...)
		if queryErr != nil {
			return queryErr
		}
		for rows.Next() {
			build, scanErr := scanBuild(rows)
			if scanErr != nil {
				readErr = fmt.Errorf("failed to scan build: %w", scanErr)
				break
			}
			build.CalculateDuration()
			builds = append(builds, build)
		}
		if readErr == nil {
			readErr = rows.Err()
		}
		if closeErr := rows.Close(); readErr == nil && closeErr != nil {
			readErr = closeErr
		}
		return readErr
	})
	if err != nil {
		return nil, err
	}
	return builds, nil
}

func scanBuild(row rowScanner) (*Build, error) {
	build := &Build{}
	var artifactsStr sql.NullString
	var commitMessage, commitAuthor, branch, repoURL, containerImage sql.NullString
	if err := row.Scan(
		&build.ID,
		&build.ProjectID,
		&build.BuildNumber,
		&build.Status,
		&build.Trigger,
		&build.CommitSHA,
		&commitMessage,
		&commitAuthor,
		&branch,
		&repoURL,
		&containerImage,
		&build.StartedAt,
		&build.FinishedAt,
		&build.LogPath,
		&artifactsStr,
		&build.FailureReason,
	); err != nil {
		return nil, err
	}
	if commitMessage.Valid {
		build.CommitMessage = commitMessage.String
	}
	if commitAuthor.Valid {
		build.CommitAuthor = commitAuthor.String
	}
	if branch.Valid {
		build.Branch = branch.String
	}
	if repoURL.Valid {
		build.RepositoryURL = repoURL.String
	}
	if containerImage.Valid {
		build.ContainerImage = containerImage.String
	}
	if artifactsStr.Valid {
		build.Artifacts = json.RawMessage(artifactsStr.String)
	}
	return build, nil
}

// Create creates a new build.
func (r *Repository) Create(ctx context.Context, build *Build) error {
	query := `INSERT INTO builds (project_id, build_number, status, trigger, commit_sha, commit_message, commit_author, branch, repository_url, container_image, started_at, finished_at, log_path, artifacts, failure_reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	if isPostgres(r.db) {
		query += " RETURNING id"
	}
	if isMSSQL(r.db) {
		query = `INSERT INTO builds (project_id, build_number, status, trigger, commit_sha, commit_message, commit_author, branch, repository_url, container_image, started_at, finished_at, log_path, artifacts, failure_reason) OUTPUT INSERTED.id VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	}
	resolved, err := r.resolveQuery(query)
	if err != nil {
		return err
	}
	var artifactsStr any
	if len(build.Artifacts) > 0 {
		artifactsStr = string(build.Artifacts)
	}
	args := []any{
		build.ProjectID, build.BuildNumber, string(build.Status), string(build.Trigger),
		build.CommitSHA, build.CommitMessage, build.CommitAuthor, build.Branch,
		build.RepositoryURL, build.ContainerImage, build.StartedAt, build.FinishedAt,
		build.LogPath, artifactsStr, build.FailureReason,
	}
	return r.db.WriteForTable(ctx, "builds", func(tx *sql.Tx) error {
		if isPostgres(r.db) || isMSSQL(r.db) {
			if err := tx.QueryRowContext(ctx, resolved, args...).Scan(&build.ID); err != nil {
				return fmt.Errorf("failed to create build: %w", err)
			}
			return nil
		}
		result, err := tx.ExecContext(ctx, resolved, args...)
		if err != nil {
			return fmt.Errorf("failed to create build: %w", err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			return fmt.Errorf("failed to get build ID: %w", err)
		}
		build.ID = int(id)
		return nil
	})
}

// GetByID retrieves a build by ID.
func (r *Repository) GetByID(ctx context.Context, id int) (*Build, error) {
	return r.getBuild(ctx, `SELECT id, project_id, build_number, status, trigger, commit_sha, commit_message, commit_author, branch, repository_url, container_image, started_at, finished_at, log_path, artifacts, failure_reason FROM builds WHERE id = ?`, id)
}

// GetByProjectAndNumber retrieves a build by project ID and build number.
func (r *Repository) GetByProjectAndNumber(ctx context.Context, projectID, buildNumber int) (*Build, error) {
	return r.getBuild(ctx, `SELECT id, project_id, build_number, status, trigger, commit_sha, commit_message, commit_author, branch, repository_url, container_image, started_at, finished_at, log_path, artifacts, failure_reason FROM builds WHERE project_id = ? AND build_number = ?`, projectID, buildNumber)
}

func (r *Repository) getBuild(ctx context.Context, query string, args ...any) (*Build, error) {
	var build *Build
	err := r.readRow(ctx, query, args, func(row *sql.Row) error {
		var err error
		build, err = scanBuild(row)
		return err
	})
	if err == sql.ErrNoRows {
		return nil, ErrBuildNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get build: %w", err)
	}
	build.CalculateDuration()
	return build, nil
}

// ListByProject retrieves all builds for a project.
func (r *Repository) ListByProject(ctx context.Context, projectID int, limit int) ([]*Build, error) {
	query := `SELECT id, project_id, build_number, status, trigger, commit_sha, commit_message, commit_author, branch, repository_url, container_image, started_at, finished_at, log_path, artifacts, failure_reason FROM builds WHERE project_id = ? ORDER BY build_number DESC`
	args := []any{projectID}
	if limit > 0 {
		if isMSSQL(r.db) {
			query += " OFFSET 0 ROWS FETCH NEXT ? ROWS ONLY"
		} else {
			query += " LIMIT ?"
		}
		args = append(args, limit)
	}
	return r.readBuilds(ctx, query, args...)
}

// ListByStatus retrieves builds by status.
func (r *Repository) ListByStatus(ctx context.Context, status BuildStatus) ([]*Build, error) {
	return r.readBuilds(ctx, `SELECT id, project_id, build_number, status, trigger, commit_sha, commit_message, commit_author, branch, repository_url, container_image, started_at, finished_at, log_path, artifacts, failure_reason FROM builds WHERE status = ? ORDER BY id ASC`, string(status))
}

// Update updates a build.
func (r *Repository) Update(ctx context.Context, build *Build) error {
	query, err := r.resolveQuery(`UPDATE builds SET status = ?, commit_sha = ?, commit_message = ?, commit_author = ?, branch = ?, repository_url = ?, container_image = ?, started_at = ?, finished_at = ?, log_path = ?, artifacts = ?, failure_reason = ? WHERE id = ?`)
	if err != nil {
		return err
	}
	var artifactsStr any
	if len(build.Artifacts) > 0 {
		artifactsStr = string(build.Artifacts)
	}
	return r.db.WriteForTable(ctx, "builds", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query,
			string(build.Status), build.CommitSHA, build.CommitMessage, build.CommitAuthor,
			build.Branch, build.RepositoryURL, build.ContainerImage, build.StartedAt,
			build.FinishedAt, build.LogPath, artifactsStr, build.FailureReason, build.ID,
		)
		if err != nil {
			return fmt.Errorf("failed to update build: %w", err)
		}
		return nil
	})
}

// Delete deletes a build.
func (r *Repository) Delete(ctx context.Context, id int) error {
	query, err := r.resolveQuery(`DELETE FROM builds WHERE id = ?`)
	if err != nil {
		return err
	}
	return r.db.WriteForTable(ctx, "builds", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, id)
		if err != nil {
			return fmt.Errorf("failed to delete build: %w", err)
		}
		return nil
	})
}

// GetNextBuildNumber returns the next build number for a project.
func (r *Repository) GetNextBuildNumber(ctx context.Context, projectID int) (int, error) {
	var nextNumber int
	err := r.readRow(ctx, `SELECT COALESCE(MAX(build_number), 0) + 1 FROM builds WHERE project_id = ?`, []any{projectID}, func(row *sql.Row) error {
		return row.Scan(&nextNumber)
	})
	if err != nil {
		return 0, fmt.Errorf("failed to get next build number: %w", err)
	}
	return nextNumber, nil
}

// Count returns the total number of builds for a project.
func (r *Repository) Count(ctx context.Context, projectID int) (int, error) {
	var count int
	err := r.readRow(ctx, `SELECT COUNT(*) FROM builds WHERE project_id = ?`, []any{projectID}, func(row *sql.Row) error {
		return row.Scan(&count)
	})
	if err != nil {
		return 0, fmt.Errorf("failed to count builds: %w", err)
	}
	return count, nil
}

// GetStats returns build statistics for a project.
func (r *Repository) GetStats(ctx context.Context, projectID int) (*BuildStats, error) {
	query := `SELECT COUNT(*) AS total, COALESCE(SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END), 0) AS success, COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0) AS failed, COALESCE(SUM(CASE WHEN status = 'queued' THEN 1 ELSE 0 END), 0) AS queued, COALESCE(SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END), 0) AS running FROM builds WHERE project_id = ?`
	stats := &BuildStats{}
	err := r.readRow(ctx, query, []any{projectID}, func(row *sql.Row) error {
		return row.Scan(&stats.TotalBuilds, &stats.SuccessfulBuilds, &stats.FailedBuilds, &stats.QueuedBuilds, &stats.RunningBuilds)
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get build stats: %w", err)
	}
	if stats.TotalBuilds > 0 {
		stats.SuccessRate = float64(stats.SuccessfulBuilds) / float64(stats.TotalBuilds) * 100
	}
	return stats, nil
}
