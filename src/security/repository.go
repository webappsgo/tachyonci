package security

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

// SQLRepository implements Repository using SQL database
type SQLRepository struct {
	ownerDB *database.Database
	dialect string
}

func NewSQLRepositoryWithDatabase(db *database.Database) *SQLRepository {
	if db == nil {
		return &SQLRepository{dialect: "sqlite"}
	}
	return &SQLRepository{ownerDB: db, dialect: db.Dialect()}
}

func (r *SQLRepository) resolveQuery(query string) (string, error) {
	query, err := database.ResolveSQLTableNames(r.dialect, query)
	if err != nil {
		return "", err
	}
	return database.BindSQLPlaceholders(r.dialect, query), nil
}

// CreateReport creates a new security report
func (r *SQLRepository) CreateReport(ctx context.Context, report *SecurityReport) error {
	detailsJSON, err := json.Marshal(report.Details)
	if err != nil {
		return fmt.Errorf("failed to marshal details: %w", err)
	}

	query := `
		INSERT INTO build_security_reports
		(build_id, scan_type, tool, critical_count, high_count, medium_count,
		 low_count, info_count, total_count, passed, details, raw_output, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	query, err = r.resolveQuery(query)
	if err != nil {
		return fmt.Errorf("resolve security report table: %w", err)
	}

	result, err := r.ownerDB.Exec(ctx, query,
		report.BuildID, report.ScanType, report.Tool, report.CriticalCount,
		report.HighCount, report.MediumCount, report.LowCount, report.InfoCount,
		report.TotalCount, report.Passed, detailsJSON, report.RawOutput, report.CreatedAt,
	)

	if err != nil {
		return fmt.Errorf("failed to create report: %w", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return fmt.Errorf("failed to get report ID: %w", err)
	}

	report.ID = int(id)
	return nil
}

// GetReportByBuildID retrieves all reports for a specific build
func (r *SQLRepository) GetReportByBuildID(ctx context.Context, buildID int) ([]*SecurityReport, error) {
	query := `
		SELECT id, build_id, scan_type, tool, critical_count, high_count,
		       medium_count, low_count, info_count, total_count, passed,
		       details, raw_output, created_at
		FROM build_security_reports
		WHERE build_id = ?
		ORDER BY created_at DESC
	`
	query, err := r.resolveQuery(query)
	if err != nil {
		return nil, fmt.Errorf("resolve security report table: %w", err)
	}

	rows, err := r.ownerDB.Query(ctx, query, buildID)
	if err != nil {
		return nil, fmt.Errorf("failed to query reports: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var reports []*SecurityReport
	for rows.Next() {
		report, err := r.scanReport(rows)
		if err != nil {
			return nil, err
		}
		reports = append(reports, report)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("row iteration error: %w", err)
	}

	return reports, nil
}

// GetReportByID retrieves a specific report by ID
func (r *SQLRepository) GetReportByID(ctx context.Context, id int) (*SecurityReport, error) {
	query := `
		SELECT id, build_id, scan_type, tool, critical_count, high_count,
		       medium_count, low_count, info_count, total_count, passed,
		       details, raw_output, created_at
		FROM build_security_reports
		WHERE id = ?
	`
	query, err := r.resolveQuery(query)
	if err != nil {
		return nil, fmt.Errorf("resolve security report table: %w", err)
	}

	row := r.ownerDB.QueryRow(ctx, query, id)
	return r.scanReportRow(row)
}

// ListReports retrieves reports based on filters
func (r *SQLRepository) ListReports(ctx context.Context, filters map[string]interface{}) ([]*SecurityReport, error) {
	query := `
		SELECT id, build_id, scan_type, tool, critical_count, high_count,
		       medium_count, low_count, info_count, total_count, passed,
		       details, raw_output, created_at
		FROM build_security_reports
		WHERE 1=1
	`

	args := []interface{}{}
	if raw, ok := filters["user_id"]; ok {
		userID, valid := raw.(int)
		if !valid || userID < 1 {
			query += " AND 1 = 0"
		} else {
			query += ` AND EXISTS (
				SELECT 1 FROM builds
				JOIN projects ON projects.id = builds.project_id
				WHERE builds.id = build_security_reports.build_id
				AND projects.user_id = ?
			)`
			args = append(args, userID)
		}
	}

	if buildID, ok := filters["build_id"]; ok {
		query += " AND build_id = ?"
		args = append(args, buildID)
	}

	if scanType, ok := filters["scan_type"]; ok {
		query += " AND scan_type = ?"
		args = append(args, scanType)
	}

	if tool, ok := filters["tool"]; ok {
		query += " AND tool = ?"
		args = append(args, tool)
	}

	if passed, ok := filters["passed"]; ok {
		query += " AND passed = ?"
		args = append(args, passed)
	}

	// Comma-ok assertions: a caller passing a non-bool must not panic the
	// request, it must simply not apply the filter
	if raw, ok := filters["has_critical"]; ok {
		if hasCritical, ok := raw.(bool); ok && hasCritical {
			query += " AND critical_count > 0"
		}
	}

	if raw, ok := filters["has_high"]; ok {
		if hasHigh, ok := raw.(bool); ok && hasHigh {
			query += " AND high_count > 0"
		}
	}

	query += " ORDER BY created_at DESC"

	// Bind LIMIT as a parameter and ignore any non-integer value rather than
	// panicking on a bad type assertion
	if raw, ok := filters["limit"]; ok {
		if limit, ok := raw.(int); ok && limit > 0 {
			query += " LIMIT ?"
			args = append(args, limit)
		}
	}
	query, err := r.resolveQuery(query)
	if err != nil {
		return nil, fmt.Errorf("resolve security report tables: %w", err)
	}

	rows, err := r.ownerDB.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query reports: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var reports []*SecurityReport
	for rows.Next() {
		report, err := r.scanReport(rows)
		if err != nil {
			return nil, err
		}
		reports = append(reports, report)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("row iteration error: %w", err)
	}

	return reports, nil
}

// scanReport scans a row into a SecurityReport
func (r *SQLRepository) scanReport(rows *sql.Rows) (*SecurityReport, error) {
	var report SecurityReport
	var detailsJSON []byte
	var rawOutput sql.NullString
	var createdAt time.Time

	err := rows.Scan(
		&report.ID,
		&report.BuildID,
		&report.ScanType,
		&report.Tool,
		&report.CriticalCount,
		&report.HighCount,
		&report.MediumCount,
		&report.LowCount,
		&report.InfoCount,
		&report.TotalCount,
		&report.Passed,
		&detailsJSON,
		&rawOutput,
		&createdAt,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to scan report: %w", err)
	}

	if err := json.Unmarshal(detailsJSON, &report.Details); err != nil {
		return nil, fmt.Errorf("failed to unmarshal details: %w", err)
	}

	if rawOutput.Valid {
		report.RawOutput = rawOutput.String
	}

	report.CreatedAt = createdAt

	return &report, nil
}

// scanReportRow scans a single row into a SecurityReport
func (r *SQLRepository) scanReportRow(row *sql.Row) (*SecurityReport, error) {
	var report SecurityReport
	var detailsJSON []byte
	var rawOutput sql.NullString
	var createdAt time.Time

	err := row.Scan(
		&report.ID,
		&report.BuildID,
		&report.ScanType,
		&report.Tool,
		&report.CriticalCount,
		&report.HighCount,
		&report.MediumCount,
		&report.LowCount,
		&report.InfoCount,
		&report.TotalCount,
		&report.Passed,
		&detailsJSON,
		&rawOutput,
		&createdAt,
	)

	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("report not found")
	}

	if err != nil {
		return nil, fmt.Errorf("failed to scan report: %w", err)
	}

	if err := json.Unmarshal(detailsJSON, &report.Details); err != nil {
		return nil, fmt.Errorf("failed to unmarshal details: %w", err)
	}

	if rawOutput.Valid {
		report.RawOutput = rawOutput.String
	}

	report.CreatedAt = createdAt

	return &report, nil
}

// DeleteReportsByBuildID deletes all reports for a build
func (r *SQLRepository) DeleteReportsByBuildID(ctx context.Context, buildID int) error {
	query := `DELETE FROM build_security_reports WHERE build_id = ?`
	query, err := r.resolveQuery(query)
	if err != nil {
		return fmt.Errorf("resolve security report table: %w", err)
	}

	_, err = r.ownerDB.Exec(ctx, query, buildID)
	if err != nil {
		return fmt.Errorf("failed to delete reports: %w", err)
	}

	return nil
}

// GetStatistics retrieves security statistics
func (r *SQLRepository) GetStatistics(ctx context.Context) (*SecurityStatistics, error) {
	stats := &SecurityStatistics{}
	query, err := r.resolveQuery("SELECT COUNT(*) FROM build_security_reports")
	if err != nil {
		return nil, fmt.Errorf("resolve security report table: %w", err)
	}

	// Total reports
	err = r.ownerDB.QueryRow(ctx, query).Scan(&stats.TotalReports)
	if err != nil {
		return nil, fmt.Errorf("failed to count reports: %w", err)
	}

	// Total vulnerabilities
	query, err = r.resolveQuery("SELECT COALESCE(SUM(total_count), 0) FROM build_security_reports WHERE scan_type = 'vulnerability'")
	if err != nil {
		return nil, fmt.Errorf("resolve security report table: %w", err)
	}
	err = r.ownerDB.QueryRow(ctx, query).Scan(&stats.TotalVulnerabilities)
	if err != nil {
		return nil, fmt.Errorf("failed to count vulnerabilities: %w", err)
	}

	// Critical vulnerabilities
	query, err = r.resolveQuery("SELECT COALESCE(SUM(critical_count), 0) FROM build_security_reports WHERE scan_type = 'vulnerability'")
	if err != nil {
		return nil, fmt.Errorf("resolve security report table: %w", err)
	}
	err = r.ownerDB.QueryRow(ctx, query).Scan(&stats.CriticalVulnerabilities)
	if err != nil {
		return nil, fmt.Errorf("failed to count critical vulnerabilities: %w", err)
	}

	// High vulnerabilities
	query, err = r.resolveQuery("SELECT COALESCE(SUM(high_count), 0) FROM build_security_reports WHERE scan_type = 'vulnerability'")
	if err != nil {
		return nil, fmt.Errorf("resolve security report table: %w", err)
	}
	err = r.ownerDB.QueryRow(ctx, query).Scan(&stats.HighVulnerabilities)
	if err != nil {
		return nil, fmt.Errorf("failed to count high vulnerabilities: %w", err)
	}

	// Failed scans
	query, err = r.resolveQuery("SELECT COUNT(*) FROM build_security_reports WHERE passed = 0")
	if err != nil {
		return nil, fmt.Errorf("resolve security report table: %w", err)
	}
	err = r.ownerDB.QueryRow(ctx, query).Scan(&stats.FailedScans)
	if err != nil {
		return nil, fmt.Errorf("failed to count failed scans: %w", err)
	}

	return stats, nil
}

// SecurityStatistics contains aggregate security statistics
type SecurityStatistics struct {
	TotalReports            int
	TotalVulnerabilities    int
	CriticalVulnerabilities int
	HighVulnerabilities     int
	FailedScans             int
}
