package compliance

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

var (
	ErrRecordNotFound    = errors.New("compliance record not found")
	ErrInvalidTransition = errors.New("invalid breach status transition")
)

// ReportSnapshot is an immutable snapshot of the assessment inventory.
type ReportSnapshot struct {
	ID          string          `json:"id"`
	GeneratedAt time.Time       `json:"generated_at"`
	Standards   []Standard      `json:"standards"`
	Scores      []StandardScore `json:"scores"`
	Findings    []ReportFinding `json:"findings"`
}

type StandardScore struct {
	Standard Standard `json:"standard"`
	Score    *int     `json:"score"`
}

type ReportFinding struct {
	ControlID   string `json:"control_id"`
	Status      string `json:"status"`
	Evidence    string `json:"evidence_reference,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	Severity    string `json:"severity"`
}

type ReportRecord struct {
	ID       string          `json:"report_id"`
	Status   string          `json:"status"`
	Snapshot *ReportSnapshot `json:"snapshot,omitempty"`
}

type reportJob struct {
	id       string
	standard string
}

type BreachStatus string

const (
	BreachDetected      BreachStatus = "detected"
	BreachInvestigating BreachStatus = "investigating"
	BreachContained     BreachStatus = "contained"
	BreachNotifying     BreachStatus = "notifying"
	BreachRemediated    BreachStatus = "remediated"
	BreachResolved      BreachStatus = "resolved"
)

type Breach struct {
	ID              string       `json:"id"`
	Status          BreachStatus `json:"status"`
	Severity        string       `json:"severity"`
	Type            string       `json:"type"`
	Summary         string       `json:"summary"`
	DetectionMethod string       `json:"detection_method"`
	OccurredAt      time.Time    `json:"occurred_at"`
	DiscoveredAt    time.Time    `json:"discovered_at"`
	AffectedData    []string     `json:"affected_data"`
	AffectedCount   int          `json:"affected_count"`
	Description     string       `json:"description"`
	Containment     string       `json:"containment"`
	RootCause       string       `json:"root_cause"`
	Remediation     string       `json:"remediation"`
	CreatedAt       time.Time    `json:"created_at"`
	UpdatedAt       time.Time    `json:"updated_at"`
	Actor           string       `json:"actor"`
}

type BreachEvent struct {
	FromStatus BreachStatus `json:"from_status,omitempty"`
	Status     BreachStatus `json:"status"`
	Actor      string       `json:"actor"`
	CreatedAt  time.Time    `json:"created_at"`
}

func randomRecordID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func persistenceStatements(dialect string) []string {
	timestampType := "TIMESTAMP"
	textType := "TEXT"
	if dialect == "mssql" || dialect == "sqlserver" {
		return []string{
			`IF OBJECT_ID(N'dbo.srv_compliance_reports', N'U') IS NULL CREATE TABLE dbo.srv_compliance_reports (id VARCHAR(64) PRIMARY KEY, status VARCHAR(16) NOT NULL, requested_standard VARCHAR(32) NOT NULL DEFAULT '', snapshot NVARCHAR(MAX) NOT NULL DEFAULT '', created_at DATETIME2 NOT NULL)`,
			`IF OBJECT_ID(N'dbo.srv_compliance_breaches', N'U') IS NULL CREATE TABLE dbo.srv_compliance_breaches (id VARCHAR(64) PRIMARY KEY, status VARCHAR(24) NOT NULL, severity VARCHAR(16) NOT NULL DEFAULT 'medium', breach_type VARCHAR(128) NOT NULL DEFAULT '', summary VARCHAR(512) NOT NULL DEFAULT '', detection_method VARCHAR(24) NOT NULL DEFAULT 'manual', occurred_at DATETIME2 NOT NULL, discovered_at DATETIME2 NOT NULL, categories NVARCHAR(MAX) NOT NULL, affected_count BIGINT NOT NULL, description NVARCHAR(MAX) NOT NULL, containment NVARCHAR(MAX) NOT NULL, root_cause NVARCHAR(MAX) NOT NULL DEFAULT '', remediation NVARCHAR(MAX) NOT NULL DEFAULT '', actor VARCHAR(255) NOT NULL, created_at DATETIME2 NOT NULL, updated_at DATETIME2 NOT NULL)`,
			`IF OBJECT_ID(N'dbo.srv_compliance_breach_events', N'U') IS NULL CREATE TABLE dbo.srv_compliance_breach_events (id VARCHAR(64) PRIMARY KEY, breach_id VARCHAR(64) NOT NULL, from_status VARCHAR(24) NOT NULL DEFAULT '', status VARCHAR(24) NOT NULL, actor VARCHAR(255) NOT NULL DEFAULT '', created_at DATETIME2 NOT NULL)`,
		}
	}
	return []string{
		`CREATE TABLE IF NOT EXISTS compliance_reports (id VARCHAR(64) PRIMARY KEY, status VARCHAR(16) NOT NULL, requested_standard VARCHAR(32) NOT NULL DEFAULT '', snapshot ` + textType + ` NOT NULL DEFAULT '', created_at ` + timestampType + ` NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS compliance_breaches (id VARCHAR(64) PRIMARY KEY, status VARCHAR(24) NOT NULL, severity VARCHAR(16) NOT NULL DEFAULT 'medium', breach_type VARCHAR(128) NOT NULL DEFAULT '', summary VARCHAR(512) NOT NULL DEFAULT '', detection_method VARCHAR(24) NOT NULL DEFAULT 'manual', occurred_at ` + timestampType + ` NOT NULL, discovered_at ` + timestampType + ` NOT NULL, categories ` + textType + ` NOT NULL, affected_count BIGINT NOT NULL, description ` + textType + ` NOT NULL, containment ` + textType + ` NOT NULL, root_cause ` + textType + ` NOT NULL DEFAULT '', remediation ` + textType + ` NOT NULL DEFAULT '', actor VARCHAR(255) NOT NULL, created_at ` + timestampType + ` NOT NULL, updated_at ` + timestampType + ` NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS compliance_breach_events (id VARCHAR(64) PRIMARY KEY, breach_id VARCHAR(64) NOT NULL, from_status VARCHAR(24) NOT NULL DEFAULT '', status VARCHAR(24) NOT NULL, actor VARCHAR(255) NOT NULL DEFAULT '', created_at ` + timestampType + ` NOT NULL)`,
	}
}

func alterAddColumn(dialect, table, name, definition string) string {
	separator := " ADD COLUMN "
	if dialect == "mssql" || dialect == "sqlserver" {
		separator = " ADD "
	}
	return `ALTER TABLE ` + table + separator + name + ` ` + definition
}

// StartReportWorker processes queued reports and retries them after transient
// failures. AttachOwnerDatabase first recovers work left by a prior process.
func (s *Service) StartReportWorker(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			if err := s.ProcessQueuedReports(ctx); err != nil {
				time.Sleep(250 * time.Millisecond)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

type recordStore struct {
	ownerDB *database.Database
	dialect string
}

func (r *recordStore) exec(ctx context.Context, table, query string, args ...any) (sql.Result, error) {
	resolved, err := database.ResolveSQLTableNames(r.dialect, query)
	if err != nil {
		return nil, err
	}
	resolved = r.bind(resolved)
	var result sql.Result
	err = r.ownerDB.WriteForTable(ctx, table, func(tx *sql.Tx) error {
		var execErr error
		result, execErr = tx.ExecContext(ctx, resolved, args...)
		return execErr
	})
	return result, err
}

func (r *recordStore) query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if r.ownerDB != nil {
		return r.ownerDB.Query(ctx, query, args...)
	}
	return nil, fmt.Errorf("compliance database is unavailable")
}

func (r *recordStore) queryRow(ctx context.Context, query string, args ...any) *sql.Row {
	if r.ownerDB != nil {
		return r.ownerDB.QueryRow(ctx, query, args...)
	}
	return nil
}

func (r *recordStore) write(ctx context.Context, fn func(*sql.Tx) error) error {
	return r.ownerDB.WriteForTable(ctx, "compliance_reports", fn)
}

func (s *Service) AttachOwnerDatabase(ctx context.Context, db *database.Database) error {
	if db == nil {
		return fmt.Errorf("compliance database is unavailable")
	}
	s.store = &recordStore{ownerDB: db, dialect: db.GetType()}
	for _, statement := range persistenceStatements(db.GetType()) {
		if _, err := s.store.exec(ctx, "compliance_reports", statement); err != nil {
			return fmt.Errorf("initialize compliance persistence: %w", err)
		}
	}
	if err := s.ensureOwnerBreachColumns(ctx); err != nil {
		return err
	}
	if err := s.ProcessQueuedReports(ctx); err != nil {
		return fmt.Errorf("recover queued compliance reports: %w", err)
	}
	return nil
}

func (s *Service) ensureOwnerBreachColumns(ctx context.Context) error {
	textType := "TEXT"
	if s.store.dialect == "mssql" || s.store.dialect == "sqlserver" {
		textType = "NVARCHAR(MAX)"
	}
	for table, columns := range map[string][]struct{ name, definition string }{
		"compliance_breaches":      {{"severity", `VARCHAR(16) NOT NULL DEFAULT 'medium'`}, {"breach_type", `VARCHAR(128) NOT NULL DEFAULT ''`}, {"summary", `VARCHAR(512) NOT NULL DEFAULT ''`}, {"detection_method", `VARCHAR(24) NOT NULL DEFAULT 'manual'`}, {"root_cause", textType + ` NOT NULL DEFAULT ''`}, {"remediation", textType + ` NOT NULL DEFAULT ''`}},
		"compliance_breach_events": {{"from_status", `VARCHAR(24) NOT NULL DEFAULT ''`}, {"actor", `VARCHAR(255) NOT NULL DEFAULT ''`}},
	} {
		rows, err := s.store.query(ctx, `SELECT * FROM `+table+` WHERE 1=0`)
		if err != nil {
			return err
		}
		found := make(map[string]bool)
		names, err := rows.Columns()
		if err != nil {
			_ = rows.Close()
			return err
		}
		for _, name := range names {
			found[strings.ToLower(name)] = true
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, column := range columns {
			if found[column.name] {
				continue
			}
			if _, err := s.store.exec(ctx, table, alterAddColumn(s.store.dialect, table, column.name, column.definition)); err != nil {
				return fmt.Errorf("add compliance column %s.%s: %w", table, column.name, err)
			}
		}
	}
	return nil
}

func (r *recordStore) bind(query string) string {
	return database.BindSQLPlaceholders(r.dialect, query)
}

func (s *Service) GenerateReport(ctx context.Context, requested *Standard) (*ReportRecord, error) {
	if s.store == nil {
		return nil, fmt.Errorf("compliance persistence is unavailable")
	}
	standard := ""
	if requested != nil {
		if len(ControlsForStandard(*requested)) == 0 {
			return nil, fmt.Errorf("unsupported compliance standard")
		}
		standard = string(*requested)
	}
	id, err := randomRecordID()
	if err != nil {
		return nil, fmt.Errorf("generate report identifier: %w", err)
	}
	createdAt := time.Now().UTC()
	if _, err := s.store.exec(ctx, "compliance_reports", `INSERT INTO compliance_reports (id,status,requested_standard,snapshot,created_at) VALUES (?,?,?,?,?)`, id, "queued", standard, "", createdAt); err != nil {
		return nil, fmt.Errorf("queue compliance report: %w", err)
	}
	return &ReportRecord{ID: id, Status: "queued"}, nil
}

func (s *Service) buildReportSnapshot(requested *Standard) ReportSnapshot {
	assessments := s.Assessments()
	snapshot := ReportSnapshot{GeneratedAt: time.Now().UTC(), Standards: make([]Standard, 0), Scores: make([]StandardScore, 0), Findings: make([]ReportFinding, 0)}
	for _, assessment := range assessments {
		if !assessment.Enabled || requested != nil && assessment.Standard != *requested {
			continue
		}
		snapshot.Standards = append(snapshot.Standards, assessment.Standard)
		snapshot.Scores = append(snapshot.Scores, StandardScore{Standard: assessment.Standard, Score: assessment.Score})
		snapshot.Findings = append(snapshot.Findings, assessment.Findings...)
	}
	return snapshot
}

// ProcessQueuedReports completes all currently queued snapshots. Updating the
// snapshot and state together ensures a ready report is always immutable.
func (s *Service) ProcessQueuedReports(ctx context.Context) error {
	if s.store == nil {
		return fmt.Errorf("compliance persistence is unavailable")
	}
	rows, err := s.store.query(ctx, `SELECT id,requested_standard FROM compliance_reports WHERE status=? ORDER BY created_at,id`, "queued")
	if err != nil {
		return err
	}
	jobs := make([]reportJob, 0)
	for rows.Next() {
		var job reportJob
		if err := rows.Scan(&job.id, &job.standard); err != nil {
			_ = rows.Close()
			return err
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, job := range jobs {
		var requested *Standard
		if job.standard != "" {
			standard := Standard(job.standard)
			requested = &standard
		}
		snapshot := s.buildReportSnapshot(requested)
		snapshot.ID = job.id
		body, err := json.Marshal(snapshot)
		if err != nil {
			return fmt.Errorf("encode compliance report %s: %w", job.id, err)
		}
		if err := s.store.write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, s.store.bind(`UPDATE compliance_reports SET status=?,snapshot=? WHERE id=? AND status=?`), "completed", string(body), job.id, "queued")
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) GetReport(ctx context.Context, id string) (*ReportRecord, error) {
	if s.store == nil {
		return nil, fmt.Errorf("compliance persistence is unavailable")
	}
	var record ReportRecord
	var raw string
	err := s.store.queryRow(ctx, `SELECT id,status,snapshot FROM compliance_reports WHERE id=?`, id).Scan(&record.ID, &record.Status, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRecordNotFound
	}
	if err != nil {
		return nil, err
	}
	if record.Status == "queued" {
		return &record, nil
	}
	var snapshot ReportSnapshot
	if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
		return nil, fmt.Errorf("decode compliance report: %w", err)
	}
	record.Snapshot = &snapshot
	return &record, nil
}

func (s *Service) CreateBreach(ctx context.Context, breach Breach) (*Breach, error) {
	if s.store == nil {
		return nil, fmt.Errorf("compliance persistence is unavailable")
	}
	if !validBreachSeverity(breach.Severity) || breach.Type == "" || len(breach.Type) > 128 || breach.Summary == "" || len(breach.Summary) > 512 || !validBreachDetectionMethod(breach.DetectionMethod) || breach.OccurredAt.IsZero() || breach.DiscoveredAt.IsZero() || len(breach.AffectedData) == 0 || len(breach.AffectedData) > 100 || breach.AffectedCount < 0 || breach.Description == "" || len(breach.Description) > 10000 || len(breach.Containment) > 10000 || len(breach.RootCause) > 4000 || len(breach.Remediation) > 4000 {
		return nil, fmt.Errorf("invalid compliance breach")
	}
	for _, category := range breach.AffectedData {
		if strings.TrimSpace(category) == "" || len(category) > 128 {
			return nil, fmt.Errorf("invalid compliance breach affected-data category")
		}
	}
	id, err := randomRecordID()
	if err != nil {
		return nil, fmt.Errorf("generate breach identifier: %w", err)
	}
	now := time.Now().UTC()
	breach.ID, breach.Status, breach.CreatedAt, breach.UpdatedAt = id, BreachDetected, now, now
	categories, err := json.Marshal(breach.AffectedData)
	if err != nil {
		return nil, err
	}
	if err := s.store.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.store.bind(`INSERT INTO compliance_breaches (id,status,severity,breach_type,summary,detection_method,occurred_at,discovered_at,categories,affected_count,description,containment,root_cause,remediation,actor,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`), breach.ID, breach.Status, breach.Severity, breach.Type, breach.Summary, breach.DetectionMethod, breach.OccurredAt, breach.DiscoveredAt, string(categories), breach.AffectedCount, breach.Description, breach.Containment, breach.RootCause, breach.Remediation, breach.Actor, breach.CreatedAt, breach.UpdatedAt); err != nil {
			return fmt.Errorf("save compliance breach: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.store.bind(`INSERT INTO compliance_breach_events (id,breach_id,from_status,status,actor,created_at) VALUES (?,?,?,?,?,?)`), id, breach.ID, "", breach.Status, breach.Actor, now); err != nil {
			return fmt.Errorf("save breach event: %w", err)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("commit breach creation: %w", err)
	}
	return &breach, nil
}

func validBreachSeverity(value string) bool {
	switch value {
	case "critical", "high", "medium", "low":
		return true
	default:
		return false
	}
}

func validBreachDetectionMethod(value string) bool {
	switch value {
	case "automated", "manual", "external":
		return true
	default:
		return false
	}
}

func (s *Service) UpdateBreach(ctx context.Context, id string, status BreachStatus, containment, rootCause, remediation *string, actor string) (*Breach, BreachStatus, error) {
	if s.store == nil {
		return nil, "", fmt.Errorf("compliance persistence is unavailable")
	}
	var breach Breach
	var previous BreachStatus
	err := s.store.write(ctx, func(tx *sql.Tx) error {
		var categoryJSON string
		if err := tx.QueryRowContext(ctx, s.store.bind(`SELECT id,status,severity,breach_type,summary,detection_method,occurred_at,discovered_at,categories,affected_count,description,containment,root_cause,remediation,actor,created_at,updated_at FROM compliance_breaches WHERE id=?`), id).Scan(&breach.ID, &breach.Status, &breach.Severity, &breach.Type, &breach.Summary, &breach.DetectionMethod, &breach.OccurredAt, &breach.DiscoveredAt, &categoryJSON, &breach.AffectedCount, &breach.Description, &breach.Containment, &breach.RootCause, &breach.Remediation, &breach.Actor, &breach.CreatedAt, &breach.UpdatedAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrRecordNotFound
			}
			return err
		}
		if err := json.Unmarshal([]byte(categoryJSON), &breach.AffectedData); err != nil {
			return err
		}
		previous = breach.Status
		if previous == BreachResolved && (rootCause != nil || remediation != nil) {
			return ErrInvalidTransition
		}
		if status != "" {
			if !ValidBreachStatus(status) || breachStatusOrder(status) < breachStatusOrder(previous) {
				return ErrInvalidTransition
			}
			breach.Status = status
		}
		if containment != nil {
			breach.Containment = *containment
		}
		if rootCause != nil {
			breach.RootCause = *rootCause
		}
		if remediation != nil {
			breach.Remediation = *remediation
		}
		breach.UpdatedAt = time.Now().UTC()
		if _, err := tx.ExecContext(ctx, s.store.bind(`UPDATE compliance_breaches SET status=?,containment=?,root_cause=?,remediation=?,updated_at=? WHERE id=?`), breach.Status, breach.Containment, breach.RootCause, breach.Remediation, breach.UpdatedAt, id); err != nil {
			return err
		}
		if breach.Status != previous {
			eventID, err := randomRecordID()
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.store.bind(`INSERT INTO compliance_breach_events (id,breach_id,from_status,status,actor,created_at) VALUES (?,?,?,?,?,?)`), eventID, breach.ID, previous, breach.Status, actor, breach.UpdatedAt); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, ErrRecordNotFound) || errors.Is(err, ErrInvalidTransition) {
		return nil, previous, err
	}
	if err != nil {
		return nil, "", err
	}
	return &breach, previous, nil
}

func (s *Service) BreachTimeline(ctx context.Context, id string) ([]BreachEvent, error) {
	if s.store == nil {
		return nil, fmt.Errorf("compliance persistence is unavailable")
	}
	rows, err := s.store.query(ctx, `SELECT from_status,status,actor,created_at FROM compliance_breach_events WHERE breach_id=? ORDER BY created_at,id`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	events := make([]BreachEvent, 0)
	for rows.Next() {
		var event BreachEvent
		if err := rows.Scan(&event.FromStatus, &event.Status, &event.Actor, &event.CreatedAt); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func breachStatusOrder(status BreachStatus) int {
	for index, candidate := range []BreachStatus{BreachDetected, BreachInvestigating, BreachContained, BreachNotifying, BreachRemediated, BreachResolved} {
		if status == candidate {
			return index
		}
	}
	return -1
}

func (s *Service) ListBreaches(ctx context.Context, limit int) ([]Breach, error) {
	if s.store == nil {
		return nil, fmt.Errorf("compliance persistence is unavailable")
	}
	if limit < 1 || limit > 100 {
		return nil, fmt.Errorf("limit must be between 1 and 100")
	}
	query := `SELECT id,status,severity,breach_type,summary,detection_method,occurred_at,discovered_at,categories,affected_count,description,containment,root_cause,remediation,actor,created_at,updated_at FROM compliance_breaches ORDER BY created_at DESC,id DESC LIMIT ?`
	if s.store.dialect == "mssql" || s.store.dialect == "sqlserver" {
		query = `SELECT id,status,severity,breach_type,summary,detection_method,occurred_at,discovered_at,categories,affected_count,description,containment,root_cause,remediation,actor,created_at,updated_at FROM compliance_breaches ORDER BY created_at DESC,id DESC OFFSET 0 ROWS FETCH NEXT ? ROWS ONLY`
	}
	rows, err := s.store.query(ctx, query, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := make([]Breach, 0)
	for rows.Next() {
		var breach Breach
		var raw string
		if err := rows.Scan(&breach.ID, &breach.Status, &breach.Severity, &breach.Type, &breach.Summary, &breach.DetectionMethod, &breach.OccurredAt, &breach.DiscoveredAt, &raw, &breach.AffectedCount, &breach.Description, &breach.Containment, &breach.RootCause, &breach.Remediation, &breach.Actor, &breach.CreatedAt, &breach.UpdatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &breach.AffectedData); err != nil {
			return nil, err
		}
		result = append(result, breach)
	}
	return result, rows.Err()
}

func (s *Service) GetBreach(ctx context.Context, id string) (*Breach, error) {
	if s.store == nil {
		return nil, fmt.Errorf("compliance persistence is unavailable")
	}
	var breach Breach
	var categories string
	err := s.store.queryRow(ctx, `SELECT id,status,severity,breach_type,summary,detection_method,occurred_at,discovered_at,categories,affected_count,description,containment,root_cause,remediation,actor,created_at,updated_at FROM compliance_breaches WHERE id=?`, id).Scan(&breach.ID, &breach.Status, &breach.Severity, &breach.Type, &breach.Summary, &breach.DetectionMethod, &breach.OccurredAt, &breach.DiscoveredAt, &categories, &breach.AffectedCount, &breach.Description, &breach.Containment, &breach.RootCause, &breach.Remediation, &breach.Actor, &breach.CreatedAt, &breach.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRecordNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(categories), &breach.AffectedData); err != nil {
		return nil, err
	}
	return &breach, nil
}

func ValidBreachStatus(status BreachStatus) bool {
	switch status {
	case BreachDetected, BreachInvestigating, BreachContained, BreachNotifying, BreachRemediated, BreachResolved:
		return true
	default:
		return false
	}
}
