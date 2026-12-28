package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"

	"github.com/webappsgo/tachyonci/src/database"
)

const defaultTaskTimeout = time.Hour
const minimumLockLease = 10 * time.Minute

var schedulerTasksIdentifier = regexp.MustCompile(`\bscheduler_tasks\b`)
var schedulerHistoryIdentifier = regexp.MustCompile(`\bscheduler_history\b`)

// Task describes one registered background task. Global tasks require primary
// authorization and a database lease in cluster mode; local tasks run per node.
type Task struct {
	ID                 string
	Name               string
	Schedule           string
	Enabled            bool
	Type               string
	Skippable          bool
	RetryOnFail        bool
	RetryDelay         time.Duration
	Timeout            time.Duration
	FailureAuditAction string
	Run                func(context.Context) error
}

// Options controls scheduler timing and cluster behavior.
type Options struct {
	NodeID             string
	ClusterEnabled     bool
	AllowGlobalTask    func(context.Context) (bool, error)
	Timezone           string
	CatchUpWindow      time.Duration
	PollInterval       time.Duration
	Logger             *slog.Logger
	Tasks              []Task
	RecordFailureAudit func(context.Context, string, Task, error) error
}

// Scheduler persists task definitions, execution state, and run history in
// the application's primary database.
type Scheduler struct {
	ownerDB *database.Database
	dialect string
	opts    Options
	loc     *time.Location

	mu       sync.RWMutex
	tasks    map[string]Task
	states   map[string]taskState
	retries  map[string]int
	taskMu   map[string]*sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	started  bool
	closed   bool
	startedW sync.WaitGroup
}

type taskState struct {
	NextRun   int64
	Enabled   bool
	LastRun   sql.NullInt64
	LastError sql.NullString
	Status    sql.NullString
	RunCount  int64
	FailCount int64
	LockedBy  sql.NullString
	LockedAt  sql.NullInt64
}

// NewWithDatabase constructs a scheduler over the application's owner-aware database store.
func NewWithDatabase(ownerDB *database.Database, opts Options) (*Scheduler, error) {
	if ownerDB == nil {
		return nil, errors.New("scheduler database is required")
	}
	dialect := ownerDB.Dialect()
	if opts.NodeID == "" {
		return nil, errors.New("scheduler node ID is required")
	}
	if opts.ClusterEnabled && opts.AllowGlobalTask == nil {
		return nil, errors.New("cluster scheduler requires primary authorization for global tasks")
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(discardWriter{}, nil))
	}
	if opts.Timezone == "" {
		opts.Timezone = "America/New_York"
	}
	loc, err := time.LoadLocation(opts.Timezone)
	if err != nil {
		if opts.Logger != nil {
			opts.Logger.Warn("invalid scheduler.timezone; using America/New_York", "timezone", opts.Timezone)
		}
		opts.Timezone = "America/New_York"
		loc, err = time.LoadLocation(opts.Timezone)
		if err != nil {
			loc = time.UTC
			if opts.Logger != nil {
				opts.Logger.Warn("default scheduler.timezone unavailable; using UTC")
			}
		}
	}
	if opts.CatchUpWindow <= 0 {
		opts.CatchUpWindow = time.Hour
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = time.Second
	}
	dialect = strings.ToLower(dialect)
	if dialect == "postgresql" {
		dialect = "postgres"
	}
	if dialect == "mariadb" {
		dialect = "mysql"
	}
	if dialect == "sqlserver" {
		dialect = "mssql"
	}
	if dialect != "sqlite" && dialect != "postgres" && dialect != "mysql" && dialect != "mssql" {
		return nil, fmt.Errorf("unsupported scheduler database dialect %q", dialect)
	}
	s := &Scheduler{
		ownerDB: ownerDB, dialect: dialect, opts: opts, loc: loc,
		tasks: make(map[string]Task), states: make(map[string]taskState), retries: make(map[string]int), taskMu: make(map[string]*sync.Mutex),
	}
	if err := s.migrate(context.Background()); err != nil {
		return nil, err
	}
	for _, task := range opts.Tasks {
		if err := s.Register(task); err != nil {
			return nil, err
		}
	}
	return s, nil
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func (s *Scheduler) migrate(ctx context.Context) error {
	tasksTable := s.tableName("scheduler_tasks")
	historyTable := s.tableName("scheduler_history")
	var statements []string
	switch s.dialect {
	case "sqlite":
		statements = []string{
			`CREATE TABLE IF NOT EXISTS ` + tasksTable + ` (
				id TEXT PRIMARY KEY, name TEXT NOT NULL, task_type TEXT NOT NULL DEFAULT 'global',
				enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL, last_run INTEGER,
				next_run INTEGER, last_status TEXT, last_error TEXT, run_count INTEGER NOT NULL DEFAULT 0,
				fail_count INTEGER NOT NULL DEFAULT 0, locked_by TEXT, locked_at INTEGER)`,
			`CREATE TABLE IF NOT EXISTS ` + historyTable + ` (
				id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, started_at INTEGER NOT NULL,
				finished_at INTEGER, status TEXT NOT NULL, error TEXT, duration_ms INTEGER)`,
		}
	case "postgres":
		statements = []string{
			`CREATE TABLE IF NOT EXISTS ` + tasksTable + ` (
				id TEXT PRIMARY KEY, name TEXT NOT NULL, task_type TEXT NOT NULL DEFAULT 'global',
				enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL, last_run BIGINT,
				next_run BIGINT, last_status TEXT, last_error TEXT, run_count BIGINT NOT NULL DEFAULT 0,
				fail_count BIGINT NOT NULL DEFAULT 0, locked_by TEXT, locked_at BIGINT)`,
			`CREATE TABLE IF NOT EXISTS ` + historyTable + ` (
				id BIGSERIAL PRIMARY KEY, task_id TEXT NOT NULL, started_at BIGINT NOT NULL,
				finished_at BIGINT, status TEXT NOT NULL, error TEXT, duration_ms BIGINT)`,
		}
	case "mysql":
		statements = []string{
			`CREATE TABLE IF NOT EXISTS ` + tasksTable + ` (
				id VARCHAR(255) PRIMARY KEY, name TEXT NOT NULL, task_type VARCHAR(16) NOT NULL DEFAULT 'global',
				enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL, last_run BIGINT,
				next_run BIGINT, last_status VARCHAR(32), last_error TEXT, run_count BIGINT NOT NULL DEFAULT 0,
				fail_count BIGINT NOT NULL DEFAULT 0, locked_by VARCHAR(255), locked_at BIGINT)`,
			`CREATE TABLE IF NOT EXISTS ` + historyTable + ` (
				id BIGINT AUTO_INCREMENT PRIMARY KEY, task_id VARCHAR(255) NOT NULL, started_at BIGINT NOT NULL,
				finished_at BIGINT, status VARCHAR(32) NOT NULL, error TEXT, duration_ms BIGINT)`,
		}
	case "mssql":
		statements = []string{
			`IF OBJECT_ID(N'dbo.srv_scheduler_tasks', N'U') IS NULL CREATE TABLE dbo.srv_scheduler_tasks (
				id NVARCHAR(255) PRIMARY KEY, name NVARCHAR(255) NOT NULL, task_type NVARCHAR(16) NOT NULL DEFAULT 'global',
				enabled BIT NOT NULL DEFAULT 1, schedule NVARCHAR(255) NOT NULL, last_run BIGINT,
				next_run BIGINT, last_status NVARCHAR(32), last_error NVARCHAR(MAX), run_count BIGINT NOT NULL DEFAULT 0,
				fail_count BIGINT NOT NULL DEFAULT 0, locked_by NVARCHAR(255), locked_at BIGINT)`,
			`IF OBJECT_ID(N'dbo.srv_scheduler_history', N'U') IS NULL CREATE TABLE dbo.srv_scheduler_history (
				id BIGINT IDENTITY(1,1) PRIMARY KEY, task_id NVARCHAR(255) NOT NULL, started_at BIGINT NOT NULL,
				finished_at BIGINT, status NVARCHAR(32) NOT NULL, error NVARCHAR(MAX), duration_ms BIGINT)`,
		}
	}
	for _, statement := range statements {
		if _, err := s.execContext(ctx, statement); err != nil {
			return fmt.Errorf("create scheduler tables: %w", err)
		}
	}
	if err := s.renameCanonicalColumns(ctx, tasksTable, historyTable); err != nil {
		return err
	}
	if err := s.ensureHistoryFinishedAt(ctx, historyTable); err != nil {
		return err
	}
	for _, statement := range []string{
		`CREATE INDEX IF NOT EXISTS idx_scheduler_history_task ON ` + historyTable + `(task_id)`,
		`CREATE INDEX IF NOT EXISTS idx_scheduler_history_started ON ` + historyTable + `(started_at)`,
	} {
		if s.dialect == "mysql" || s.dialect == "mssql" {
			continue
		}
		if _, err := s.execContext(ctx, statement); err != nil {
			return fmt.Errorf("create scheduler history index: %w", err)
		}
	}
	if s.dialect == "mysql" {
		for _, item := range []struct{ name, column string }{{"idx_scheduler_history_task", "task_id"}, {"idx_scheduler_history_started", "started_at"}} {
			_, err := s.execContext(ctx, "CREATE INDEX "+item.name+" ON "+historyTable+"("+item.column+")")
			if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate key name") {
				return fmt.Errorf("create scheduler history index: %w", err)
			}
		}
	}
	if s.dialect == "mssql" {
		for _, item := range []struct{ name, column string }{{"idx_scheduler_history_task", "task_id"}, {"idx_scheduler_history_started", "started_at"}} {
			query := `IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'` + item.name + `' AND object_id = OBJECT_ID(N'dbo.srv_scheduler_history')) CREATE INDEX [` + item.name + `] ON dbo.srv_scheduler_history([` + item.column + `])`
			if _, err := s.execContext(ctx, query); err != nil {
				return fmt.Errorf("create SQL Server scheduler history index: %w", err)
			}
		}
	}
	return nil
}

func (s *Scheduler) execContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	query = s.rewriteTableNames(query)
	return s.ownerDB.Exec(ctx, query, args...)
}

func (s *Scheduler) queryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	query = s.rewriteTableNames(query)
	return s.ownerDB.Query(ctx, query, args...)
}

func (s *Scheduler) queryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	query = s.rewriteTableNames(query)
	return s.ownerDB.QueryRow(ctx, query, args...)
}

func (s *Scheduler) rewriteTableNames(query string) string {
	query = schedulerTasksIdentifier.ReplaceAllString(query, s.tableName("scheduler_tasks"))
	return schedulerHistoryIdentifier.ReplaceAllString(query, s.tableName("scheduler_history"))
}

func (s *Scheduler) tableName(name string) string {
	table, err := database.ResolveTableName(s.dialect, name)
	if err != nil {
		return ""
	}
	return table
}

func (s *Scheduler) renameCanonicalColumns(ctx context.Context, tasksTable, historyTable string) error {
	for _, rename := range []struct{ table, old, canonical string }{
		{tasksTable, "task_id", "id"}, {tasksTable, "task_name", "name"},
		{historyTable, "ran_at", "started_at"},
	} {
		var oldCount, canonicalCount int
		var query string
		switch s.dialect {
		case "sqlite":
			query = `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`
			if err := s.queryRowContext(ctx, query, strings.TrimPrefix(rename.table, "main."), rename.old).Scan(&oldCount); err != nil {
				return fmt.Errorf("inspect SQLite scheduler column %s.%s: %w", rename.table, rename.old, err)
			}
			if err := s.queryRowContext(ctx, query, strings.TrimPrefix(rename.table, "main."), rename.canonical).Scan(&canonicalCount); err != nil {
				return fmt.Errorf("inspect SQLite scheduler column %s.%s: %w", rename.table, rename.canonical, err)
			}
		case "postgres", "mysql":
			query = `SELECT COUNT(*) FROM information_schema.columns WHERE table_name = ` + s.placeholder(1) + ` AND column_name = ` + s.placeholder(2)
			if s.dialect == "postgres" {
				query = `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ` + s.placeholder(1) + ` AND column_name = ` + s.placeholder(2)
			}
			if err := s.queryRowContext(ctx, query, strings.TrimPrefix(rename.table, "srv_"), rename.old).Scan(&oldCount); err != nil {
				return fmt.Errorf("inspect scheduler column %s.%s: %w", rename.table, rename.old, err)
			}
			if err := s.queryRowContext(ctx, query, strings.TrimPrefix(rename.table, "srv_"), rename.canonical).Scan(&canonicalCount); err != nil {
				return fmt.Errorf("inspect scheduler column %s.%s: %w", rename.table, rename.canonical, err)
			}
		case "mssql":
			query = `SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'dbo' AND TABLE_NAME = @p1 AND COLUMN_NAME = @p2`
			if err := s.queryRowContext(ctx, query, strings.TrimPrefix(rename.table, "dbo."), rename.old).Scan(&oldCount); err != nil {
				return fmt.Errorf("inspect SQL Server scheduler column %s.%s: %w", rename.table, rename.old, err)
			}
			if err := s.queryRowContext(ctx, query, strings.TrimPrefix(rename.table, "dbo."), rename.canonical).Scan(&canonicalCount); err != nil {
				return fmt.Errorf("inspect SQL Server scheduler column %s.%s: %w", rename.table, rename.canonical, err)
			}
		}
		if oldCount == 0 || canonicalCount != 0 {
			continue
		}
		var statement string
		switch s.dialect {
		case "mssql":
			statement = `EXEC sp_rename N'dbo.` + strings.TrimPrefix(rename.table, "dbo.") + `.` + rename.old + `', N'` + rename.canonical + `', N'COLUMN'`
		case "mysql":
			statement = "ALTER TABLE " + rename.table + " RENAME COLUMN " + rename.old + " TO " + rename.canonical
		default:
			statement = "ALTER TABLE " + rename.table + " RENAME COLUMN " + rename.old + " TO " + rename.canonical
		}
		if _, err := s.execContext(ctx, statement); err != nil {
			return fmt.Errorf("rename scheduler column %s.%s to %s: %w", rename.table, rename.old, rename.canonical, err)
		}
	}
	return nil
}

func (s *Scheduler) ensureHistoryFinishedAt(ctx context.Context, historyTable string) error {
	var count int
	var query string
	switch s.dialect {
	case "sqlite":
		query = `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = 'finished_at'`
		if err := s.queryRowContext(ctx, query, strings.TrimPrefix(historyTable, "main.")).Scan(&count); err != nil {
			return fmt.Errorf("inspect scheduler history finished_at column: %w", err)
		}
	case "postgres", "mysql":
		query = `SELECT COUNT(*) FROM information_schema.columns WHERE table_name = ` + s.placeholder(1) + ` AND column_name = 'finished_at'`
		if s.dialect == "postgres" {
			query = `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ` + s.placeholder(1) + ` AND column_name = 'finished_at'`
		}
		if err := s.queryRowContext(ctx, query, historyMetadataTableName(s.dialect, historyTable)).Scan(&count); err != nil {
			return fmt.Errorf("inspect scheduler history finished_at column: %w", err)
		}
	case "mssql":
		query = `SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'dbo' AND TABLE_NAME = @p1 AND COLUMN_NAME = 'finished_at'`
		if err := s.queryRowContext(ctx, query, strings.TrimPrefix(historyTable, "dbo.")).Scan(&count); err != nil {
			return fmt.Errorf("inspect SQL Server scheduler history finished_at column: %w", err)
		}
	}
	if count > 0 {
		return nil
	}
	statement := "ALTER TABLE " + historyTable + " ADD COLUMN finished_at BIGINT NULL"
	if s.dialect == "mssql" {
		statement = `IF COL_LENGTH(N'dbo.srv_scheduler_history', N'finished_at') IS NULL ALTER TABLE dbo.srv_scheduler_history ADD finished_at BIGINT NULL`
	}
	if _, err := s.execContext(ctx, statement); err != nil {
		return fmt.Errorf("add scheduler history finished_at column: %w", err)
	}
	return nil
}

func historyMetadataTableName(dialect, table string) string {
	switch dialect {
	case "sqlite":
		return strings.TrimPrefix(table, "main.")
	case "mssql":
		return strings.TrimPrefix(table, "dbo.")
	default:
		return table
	}
}

// Register adds or updates a task definition. It is only valid before Start.
func (s *Scheduler) Register(task Task) error {
	if task.ID == "" || task.Name == "" || task.Schedule == "" || task.Run == nil {
		return errors.New("scheduler task requires ID, name, schedule, and handler")
	}
	if task.Type == "" {
		task.Type = "global"
	}
	if task.Type != "global" && task.Type != "local" {
		return fmt.Errorf("task %q has invalid type %q", task.ID, task.Type)
	}
	if _, err := nextOccurrence(task.Schedule, time.Now().In(s.loc), s.loc); err != nil {
		return fmt.Errorf("task %q schedule: %w", task.ID, err)
	}
	if s.opts.RecordFailureAudit == nil {
		return errors.New("scheduler failure audit recorder is required")
	}
	if task.FailureAuditAction != "" && task.FailureAuditAction != "backup.failed" {
		return fmt.Errorf("task %q has unsupported failure audit action %q", task.ID, task.FailureAuditAction)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.closed {
		return errors.New("scheduler tasks must be registered before Start")
	}
	if _, exists := s.tasks[task.ID]; exists {
		return fmt.Errorf("duplicate scheduler task %q", task.ID)
	}
	if task.RetryDelay <= 0 {
		task.RetryDelay = 5 * time.Minute
	}
	if task.Timeout <= 0 {
		task.Timeout = defaultTaskTimeout
	}
	ctx := context.Background()
	state, err := s.loadOrCreateTask(ctx, task)
	if err != nil {
		return err
	}
	task.Enabled = state.Enabled
	if !task.Enabled && !task.Skippable {
		return fmt.Errorf("critical task %q cannot be disabled", task.ID)
	}
	s.tasks[task.ID] = task
	s.states[task.ID] = state
	s.taskMu[task.ID] = &sync.Mutex{}
	return nil
}

func (s *Scheduler) placeholder(i int) string {
	if s.dialect == "postgres" {
		return fmt.Sprintf("$%d", i)
	}
	return "?"
}

func (s *Scheduler) loadOrCreateTask(ctx context.Context, task Task) (taskState, error) {
	var state taskState
	query := "SELECT schedule, enabled, next_run, last_run, last_error, last_status, run_count, fail_count, locked_by, locked_at FROM scheduler_tasks WHERE id=" + s.placeholder(1)
	var schedule string
	var enabled bool
	var nextRun sql.NullInt64
	err := s.queryRowContext(ctx, query, task.ID).Scan(&schedule, &enabled, &nextRun, &state.LastRun, &state.LastError, &state.Status, &state.RunCount, &state.FailCount, &state.LockedBy, &state.LockedAt)
	if errors.Is(err, sql.ErrNoRows) {
		next, nextErr := nextOccurrence(task.Schedule, time.Now().In(s.loc), s.loc)
		if nextErr != nil {
			return state, nextErr
		}
		insert := "INSERT INTO scheduler_tasks (id,name,task_type,enabled,schedule,next_run) VALUES (" +
			s.placeholder(1) + "," + s.placeholder(2) + "," + s.placeholder(3) + "," + s.placeholder(4) + "," + s.placeholder(5) + "," + s.placeholder(6) + ")"
		if _, err := s.execContext(ctx, insert, task.ID, task.Name, task.Type, boolInt(task.Enabled), task.Schedule, next.Unix()); err != nil {
			return state, fmt.Errorf("insert scheduler task %q: %w", task.ID, err)
		}
		state.NextRun = next.Unix()
		state.Enabled = task.Enabled
		return state, nil
	}
	if err != nil {
		return state, fmt.Errorf("load scheduler task %q: %w", task.ID, err)
	}
	if nextRun.Valid {
		state.NextRun = nextRun.Int64
	}
	if schedule != task.Schedule || state.NextRun == 0 {
		next, nextErr := nextOccurrence(task.Schedule, time.Now().In(s.loc), s.loc)
		if nextErr != nil {
			return state, nextErr
		}
		update := "UPDATE scheduler_tasks SET name=" + s.placeholder(1) + ",task_type=" + s.placeholder(2) + ",schedule=" + s.placeholder(3) + ",next_run=" + s.placeholder(4) + " WHERE id=" + s.placeholder(5)
		if _, err := s.execContext(ctx, update, task.Name, task.Type, task.Schedule, next.Unix(), task.ID); err != nil {
			return state, fmt.Errorf("update scheduler task %q: %w", task.ID, err)
		}
		state.NextRun = next.Unix()
	} else {
		update := "UPDATE scheduler_tasks SET name=" + s.placeholder(1) + ",task_type=" + s.placeholder(2) + " WHERE id=" + s.placeholder(3)
		if _, err := s.execContext(ctx, update, task.Name, task.Type, task.ID); err != nil {
			return state, fmt.Errorf("update scheduler task metadata %q: %w", task.ID, err)
		}
	}
	state.Enabled = enabled
	return state, nil
}

// Start starts the scheduler loop and performs ordered catch-up of missed work.
func (s *Scheduler) Start(parent context.Context) error {
	s.mu.Lock()
	if s.started || s.closed {
		s.mu.Unlock()
		return errors.New("scheduler already started or closed")
	}
	s.started = true
	s.ctx, s.cancel = context.WithCancel(parent)
	ctx := s.ctx
	s.mu.Unlock()
	if err := s.recoverInterrupted(ctx); err != nil {
		s.cancel()
		return err
	}
	if err := s.refreshTaskState(ctx); err != nil {
		s.cancel()
		return err
	}
	if err := s.runCatchUp(ctx); err != nil {
		s.cancel()
		return err
	}
	ids := make([]string, 0, len(s.tasks))
	for id, task := range s.tasks {
		if task.Enabled {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	s.opts.Logger.Info("scheduler started", "tasks", ids)
	s.startedW.Add(1)
	go s.loop(ctx)
	return nil
}

func (s *Scheduler) refreshTaskState(ctx context.Context) error {
	s.mu.RLock()
	ids := make([]string, 0, len(s.tasks))
	for id := range s.tasks {
		ids = append(ids, id)
	}
	s.mu.RUnlock()
	for _, id := range ids {
		query := "SELECT next_run,enabled FROM scheduler_tasks WHERE id=" + s.placeholder(1)
		var nextRun sql.NullInt64
		var enabled bool
		if err := s.queryRowContext(ctx, query, id).Scan(&nextRun, &enabled); err != nil {
			return fmt.Errorf("refresh scheduler task %q: %w", id, err)
		}
		s.mu.Lock()
		state := s.states[id]
		state.Enabled = enabled
		state.NextRun = 0
		if nextRun.Valid {
			state.NextRun = nextRun.Int64
		}
		s.states[id] = state
		task := s.tasks[id]
		task.Enabled = state.Enabled
		s.tasks[id] = task
		s.mu.Unlock()
	}
	return nil
}

func (s *Scheduler) recoverInterrupted(ctx context.Context) error {
	now := time.Now()
	rows, err := s.queryContext(ctx, "SELECT id,locked_by,locked_at FROM scheduler_tasks WHERE last_status='running'")
	if err != nil {
		return fmt.Errorf("load interrupted scheduler tasks: %w", err)
	}
	type interruptedTask struct {
		id       string
		lockedBy string
		lockedAt sql.NullInt64
	}
	var candidates []interruptedTask
	for rows.Next() {
		var task interruptedTask
		if err := rows.Scan(&task.id, &task.lockedBy, &task.lockedAt); err != nil {
			_ = rows.Close()
			return err
		}
		candidates = append(candidates, task)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close interrupted scheduler task rows: %w", err)
	}
	for _, task := range candidates {
		cutoff := now.Add(-s.taskLockLease(task.id)).Unix()
		if task.lockedBy != "" && task.lockedAt.Valid && task.lockedAt.Int64 >= cutoff {
			continue
		}
		var recentRun int
		recentQuery := "SELECT COUNT(*) FROM scheduler_history WHERE task_id=" + s.placeholder(1) + " AND status='running' AND started_at>=" + s.placeholder(2)
		if err := s.queryRowContext(ctx, recentQuery, task.id, cutoff).Scan(&recentRun); err != nil {
			return fmt.Errorf("inspect scheduler history for %q: %w", task.id, err)
		}
		if recentRun != 0 {
			continue
		}
		update := "UPDATE scheduler_tasks SET last_status='interrupted', last_error='process stopped during task', locked_by=NULL, locked_at=NULL WHERE id=" + s.placeholder(1)
		if _, err := s.execContext(ctx, update, task.id); err != nil {
			return fmt.Errorf("recover interrupted scheduler task %q: %w", task.id, err)
		}
		updateHistory := "UPDATE scheduler_history SET status='failed',error='process stopped during task',finished_at=" + s.placeholder(1) + " WHERE task_id=" + s.placeholder(2) + " AND status='running' AND started_at<" + s.placeholder(3)
		if _, err := s.execContext(ctx, updateHistory, time.Now().Unix(), task.id, cutoff); err != nil {
			return fmt.Errorf("recover scheduler history for %q: %w", task.id, err)
		}
	}
	return nil
}

func (s *Scheduler) runCatchUp(ctx context.Context) error {
	now := time.Now()
	type missedTask struct {
		id        string
		scheduled time.Time
	}
	var missed []missedTask
	for id, task := range s.tasks {
		state := s.states[id]
		if !task.Enabled || state.NextRun == 0 || state.NextRun > now.Unix() {
			continue
		}
		scheduled := time.Unix(state.NextRun, 0).In(s.loc)
		if now.Sub(scheduled) <= s.opts.CatchUpWindow {
			missed = append(missed, missedTask{id: id, scheduled: scheduled})
		}
	}
	sort.Slice(missed, func(i, j int) bool { return missed[i].scheduled.Before(missed[j].scheduled) })
	for _, item := range missed {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.runTask(ctx, item.id, item.scheduled, false)
	}
	for id, task := range s.tasks {
		state := s.states[id]
		if !task.Enabled || state.NextRun == 0 || state.NextRun > now.Unix() || now.Sub(time.Unix(state.NextRun, 0)) <= s.opts.CatchUpWindow {
			continue
		}
		next, err := nextOccurrence(task.Schedule, now.In(s.loc), s.loc)
		if err != nil {
			return fmt.Errorf("advance stale scheduler task %q: %w", id, err)
		}
		s.setNextRun(id, next)
		s.opts.Logger.Info("stale scheduled occurrence skipped", "task", id, "scheduled_at", time.Unix(state.NextRun, 0).In(s.loc))
	}
	return nil
}

func (s *Scheduler) loop(ctx context.Context) {
	defer s.startedW.Done()
	ticker := time.NewTicker(s.opts.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			var due []string
			s.mu.RLock()
			for id, task := range s.tasks {
				if task.Enabled && s.states[id].NextRun > 0 && s.states[id].NextRun <= now.Unix() {
					due = append(due, id)
				}
			}
			s.mu.RUnlock()
			sort.Strings(due)
			for _, id := range due {
				id := id
				s.startedW.Add(1)
				go func() {
					defer s.startedW.Done()
					s.runTask(ctx, id, now.In(s.loc), false)
				}()
			}
		}
	}
}

func (s *Scheduler) runTask(parent context.Context, id string, scheduled time.Time, manual bool) {
	s.mu.RLock()
	taskMutex := s.taskMu[id]
	s.mu.RUnlock()
	if taskMutex == nil || !taskMutex.TryLock() {
		return
	}
	defer taskMutex.Unlock()
	s.mu.RLock()
	task, ok := s.tasks[id]
	s.mu.RUnlock()
	if !ok || (!task.Enabled && !manual) {
		return
	}
	ctx := parent
	if ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, taskTimeout(task))
	defer cancel()
	if s.opts.ClusterEnabled && task.Type == "global" && s.opts.AllowGlobalTask != nil {
		allowed, err := s.opts.AllowGlobalTask(ctx)
		if err != nil {
			s.opts.Logger.Warn("scheduler could not verify primary ownership", "task", id, "error", err)
			return
		}
		if !allowed {
			return
		}
	}
	if s.opts.ClusterEnabled && task.Type == "global" {
		acquired, err := s.acquireLock(ctx, id)
		if err != nil {
			s.opts.Logger.Warn("scheduler task lock failed", "task", id, "error", err)
			return
		}
		if !acquired {
			return
		}
	}
	started := time.Now()
	historyID, err := s.beginRun(ctx, id, started)
	if err != nil {
		s.opts.Logger.Warn("scheduler task could not start", "task", id, "error", err)
		if s.opts.ClusterEnabled && task.Type == "global" {
			_ = s.releaseLock(context.Background(), id)
		}
		return
	}
	leaseDone := make(chan struct{})
	if s.opts.ClusterEnabled && task.Type == "global" {
		go s.renewLock(ctx, id, leaseDone)
	}
	result := s.invoke(ctx, task)
	close(leaseDone)
	finished := time.Now()
	status := "success"
	errText := ""
	if result != nil {
		status = "failed"
		errText = result.Error()
	}
	if err := s.finishRun(context.Background(), id, historyID, started, finished, status, errText); err != nil {
		s.opts.Logger.Error("scheduler task state update failed", "task", id, "error", err)
	}
	if result != nil {
		if s.opts.RecordFailureAudit != nil {
			action := task.FailureAuditAction
			if action == "" {
				action = "scheduler.task_failed"
			}
			if err := s.opts.RecordFailureAudit(context.Background(), action, task, result); err != nil {
				s.opts.Logger.Error("scheduler task failure audit could not be recorded", "task", id, "action", action, "error", err)
			}
		}
		if manual {
			s.opts.Logger.Warn("manually triggered scheduler task failed", "task", id, "error", result)
		} else {
			count := s.incrementRetry(id)
			if task.RetryOnFail && count <= 3 && parent.Err() == nil {
				schedule := time.Now().Add(task.RetryDelay * time.Duration(1<<(count-1)))
				s.setNextRun(id, schedule)
				s.opts.Logger.Warn("scheduler task failed; retry scheduled", "task", id, "error", result, "retry", count, "next_run", schedule)
			} else {
				if task.RetryOnFail {
					s.mu.Lock()
					s.retries[id] = 0
					s.mu.Unlock()
				}
				scheduleNext, err := nextOccurrence(task.Schedule, finished.In(s.loc), s.loc)
				if err == nil {
					s.setNextRun(id, scheduleNext)
				}
				s.opts.Logger.Error("scheduler task failed", "task", id, "error", result)
			}
		}
	} else {
		s.mu.Lock()
		s.retries[id] = 0
		s.mu.Unlock()
		if !manual {
			scheduleNext, err := nextOccurrence(task.Schedule, finished.In(s.loc), s.loc)
			if err == nil {
				s.setNextRun(id, scheduleNext)
			}
		}
		s.opts.Logger.Debug("scheduler task completed", "task", id, "scheduled_at", scheduled)
	}
	if s.opts.ClusterEnabled && task.Type == "global" {
		if err := s.releaseLock(context.Background(), id); err != nil {
			s.opts.Logger.Warn("scheduler task lock release failed", "task", id, "error", err)
		}
	}
}

func (s *Scheduler) invoke(ctx context.Context, task Task) (result error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = fmt.Errorf("task panic: %v\n%s", recovered, debug.Stack())
		}
	}()
	return task.Run(ctx)
}

func taskTimeout(task Task) time.Duration {
	if task.Timeout > 0 {
		return task.Timeout
	}
	return defaultTaskTimeout
}

func taskLockLease(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		timeout = defaultTaskTimeout
	}
	if timeout >= time.Duration(1<<62) {
		return time.Duration(1<<63 - 1)
	}
	lease := 2 * timeout
	if lease < minimumLockLease {
		return minimumLockLease
	}
	return lease
}

func (s *Scheduler) taskLockLease(id string) time.Duration {
	s.mu.RLock()
	task := s.tasks[id]
	s.mu.RUnlock()
	return taskLockLease(task.Timeout)
}

func (s *Scheduler) beginRun(ctx context.Context, id string, started time.Time) (int64, error) {
	query := "INSERT INTO scheduler_history(task_id,started_at,status) VALUES (" + s.placeholder(1) + "," + s.placeholder(2) + ",'running')"
	var historyID int64
	switch s.dialect {
	case "postgres":
		query += " RETURNING id"
		if err := s.queryRowContext(ctx, query, id, started.Unix()).Scan(&historyID); err != nil {
			return 0, fmt.Errorf("insert scheduler history: %w", err)
		}
	case "mssql":
		query = strings.Replace(query, " VALUES ", " OUTPUT INSERTED.id VALUES ", 1)
		if err := s.queryRowContext(ctx, query, id, started.Unix()).Scan(&historyID); err != nil {
			return 0, fmt.Errorf("insert SQL Server scheduler history: %w", err)
		}
	default:
		result, err := s.execContext(ctx, query, id, started.Unix())
		if err != nil {
			return 0, fmt.Errorf("insert scheduler history: %w", err)
		}
		historyID, err = result.LastInsertId()
		if err != nil {
			return 0, fmt.Errorf("read scheduler history ID: %w", err)
		}
	}
	update := "UPDATE scheduler_tasks SET last_status='running',last_error=NULL WHERE id=" + s.placeholder(1)
	if _, err := s.execContext(ctx, update, id); err != nil {
		return 0, err
	}
	s.mu.Lock()
	state := s.states[id]
	state.Status = sql.NullString{String: "running", Valid: true}
	state.LastError = sql.NullString{}
	s.states[id] = state
	s.mu.Unlock()
	return historyID, nil
}

func (s *Scheduler) finishRun(ctx context.Context, id string, historyID int64, started, finished time.Time, status, errorText string) error {
	var result error
	updateHistory := "UPDATE scheduler_history SET finished_at=" + s.placeholder(1) + ",status=" + s.placeholder(2) + ",error=" + s.placeholder(3) + ",duration_ms=" + s.placeholder(4) + " WHERE id=" + s.placeholder(5)
	if _, err := s.execContext(ctx, updateHistory, finished.Unix(), status, nullableString(errorText), finished.Sub(started).Milliseconds(), historyID); err != nil {
		result = fmt.Errorf("update scheduler history: %w", err)
	}
	column := "run_count"
	if status != "success" {
		column = "fail_count"
	}
	updateTask := "UPDATE scheduler_tasks SET last_run=" + s.placeholder(1) + ",last_status=" + s.placeholder(2) + ",last_error=" + s.placeholder(3) + "," + column + "=" + column + "+1 WHERE id=" + s.placeholder(4)
	if _, err := s.execContext(ctx, updateTask, finished.Unix(), status, nullableString(errorText), id); err != nil && result == nil {
		result = fmt.Errorf("update scheduler task state: %w", err)
	}
	s.mu.Lock()
	state := s.states[id]
	state.LastRun = sql.NullInt64{Int64: finished.Unix(), Valid: true}
	state.Status = sql.NullString{String: status, Valid: true}
	state.LastError = sql.NullString{String: errorText, Valid: errorText != ""}
	if status == "success" {
		state.RunCount++
	} else {
		state.FailCount++
	}
	s.states[id] = state
	s.mu.Unlock()
	s.trimHistory(ctx, id)
	return result
}

func (s *Scheduler) trimHistory(ctx context.Context, id string) {
	query := "DELETE FROM scheduler_history WHERE task_id=" + s.placeholder(1) + " AND id NOT IN (SELECT id FROM scheduler_history WHERE task_id=" + s.placeholder(2) + " ORDER BY started_at DESC,id DESC LIMIT 100)"
	switch s.dialect {
	case "mysql":
		query = "DELETE FROM scheduler_history WHERE task_id=" + s.placeholder(1) + " AND id NOT IN (SELECT id FROM (SELECT id FROM scheduler_history WHERE task_id=" + s.placeholder(2) + " ORDER BY started_at DESC,id DESC LIMIT 100) AS retained_scheduler_runs)"
	case "mssql":
		query = "DELETE FROM scheduler_history WHERE task_id=" + s.placeholder(1) + " AND id NOT IN (SELECT TOP (100) id FROM scheduler_history WHERE task_id=" + s.placeholder(2) + " ORDER BY started_at DESC,id DESC)"
	}
	_, _ = s.execContext(ctx, query, id, id)
}

func (s *Scheduler) acquireLock(ctx context.Context, id string) (bool, error) {
	now := time.Now().Unix()
	cutoff := now - int64(s.taskLockLease(id).Seconds())
	query := "UPDATE scheduler_tasks SET locked_by=" + s.placeholder(1) + ",locked_at=" + s.placeholder(2) + " WHERE id=" + s.placeholder(3) + " AND (locked_by IS NULL OR locked_at IS NULL OR locked_at<" + s.placeholder(4) + " OR locked_by=" + s.placeholder(5) + ")"
	result, err := s.execContext(ctx, query, s.opts.NodeID, now, id, cutoff, s.opts.NodeID)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

func (s *Scheduler) releaseLock(ctx context.Context, id string) error {
	query := "UPDATE scheduler_tasks SET locked_by=NULL,locked_at=NULL WHERE id=" + s.placeholder(1) + " AND locked_by=" + s.placeholder(2)
	_, err := s.execContext(ctx, query, id, s.opts.NodeID)
	return err
}

func (s *Scheduler) renewLock(ctx context.Context, id string, done <-chan struct{}) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	query := "UPDATE scheduler_tasks SET locked_at=" + s.placeholder(1) + " WHERE id=" + s.placeholder(2) + " AND locked_by=" + s.placeholder(3)
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.execContext(ctx, query, time.Now().Unix(), id, s.opts.NodeID); err != nil {
				s.opts.Logger.Warn("scheduler task lock renewal failed", "task", id, "error", err)
			}
		}
	}
}

func (s *Scheduler) setNextRun(id string, next time.Time) {
	query := "UPDATE scheduler_tasks SET next_run=" + s.placeholder(1) + " WHERE id=" + s.placeholder(2)
	if _, err := s.execContext(context.Background(), query, next.Unix(), id); err != nil {
		s.opts.Logger.Error("scheduler next run update failed", "task", id, "error", err)
		return
	}
	s.mu.Lock()
	state := s.states[id]
	state.NextRun = next.Unix()
	s.states[id] = state
	s.mu.Unlock()
}

func (s *Scheduler) incrementRetry(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retries[id]++
	return s.retries[id]
}

func (s *Scheduler) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() { s.startedW.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// State returns the latest persisted scheduler state for an in-memory task.
func (s *Scheduler) State(id string) (TaskState, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	task, ok := s.tasks[id]
	if !ok {
		return TaskState{}, false
	}
	state := s.states[id]
	return publicTaskState(task, state, s.loc), true
}

// IsRunning reports whether the scheduler loop has started and remains open.
func (s *Scheduler) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.started && !s.closed
}

// TaskState is the public view of one task and its most recent run.
type TaskState struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Schedule    string        `json:"schedule"`
	Enabled     bool          `json:"enabled"`
	Type        string        `json:"task_type"`
	Skippable   bool          `json:"skippable"`
	RetryOnFail bool          `json:"retry_on_fail"`
	RetryDelay  time.Duration `json:"retry_delay"`
	NextRun     time.Time     `json:"next_run"`
	LastRun     *time.Time    `json:"last_run,omitempty"`
	LastStatus  string        `json:"last_status,omitempty"`
	LastError   string        `json:"last_error,omitempty"`
	RunCount    int64         `json:"run_count"`
	FailCount   int64         `json:"fail_count"`
	LockedBy    string        `json:"locked_by,omitempty"`
	LockedAt    *time.Time    `json:"locked_at,omitempty"`
}

// List returns the current registration set and the latest persisted state.
func (s *Scheduler) List(ctx context.Context) ([]TaskState, error) {
	s.mu.RLock()
	ids := make([]string, 0, len(s.tasks))
	tasks := make(map[string]Task, len(s.tasks))
	for id, task := range s.tasks {
		ids = append(ids, id)
		tasks[id] = task
	}
	s.mu.RUnlock()
	sort.Strings(ids)
	states := make([]TaskState, 0, len(ids))
	for _, id := range ids {
		var state taskState
		var enabled bool
		var nextRun sql.NullInt64
		query := "SELECT enabled,next_run,last_run,last_status,last_error,run_count,fail_count,locked_by,locked_at FROM scheduler_tasks WHERE id=" + s.placeholder(1)
		if err := s.queryRowContext(ctx, query, id).Scan(&enabled, &nextRun, &state.LastRun, &state.Status, &state.LastError, &state.RunCount, &state.FailCount, &state.LockedBy, &state.LockedAt); err != nil {
			return nil, fmt.Errorf("load scheduler task %q: %w", id, err)
		}
		state.Enabled = enabled
		if nextRun.Valid {
			state.NextRun = nextRun.Int64
		}
		task := tasks[id]
		task.Enabled = state.Enabled
		states = append(states, publicTaskState(task, state, s.loc))
	}
	return states, nil
}

// History returns the most recent execution records for one registered task.
func (s *Scheduler) History(ctx context.Context, id string, limit int) ([]RunHistory, error) {
	if _, ok := s.State(id); !ok {
		return nil, fmt.Errorf("unknown scheduler task %q", id)
	}
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	query := "SELECT id,started_at,finished_at,status,error,duration_ms FROM scheduler_history WHERE task_id=" + s.placeholder(1) + " ORDER BY started_at DESC,id DESC LIMIT " + fmt.Sprint(limit)
	if s.dialect == "mssql" {
		query = "SELECT id,started_at,finished_at,status,error,duration_ms FROM scheduler_history WHERE task_id=" + s.placeholder(1) + " ORDER BY started_at DESC,id DESC OFFSET 0 ROWS FETCH NEXT " + fmt.Sprint(limit) + " ROWS ONLY"
	}
	rows, err := s.queryContext(ctx, query, id)
	if err != nil {
		return nil, fmt.Errorf("query scheduler history for %q: %w", id, err)
	}
	defer func() { _ = rows.Close() }()
	history := make([]RunHistory, 0, limit)
	for rows.Next() {
		var entry RunHistory
		var started int64
		var finished sql.NullInt64
		var errorText sql.NullString
		var duration sql.NullInt64
		if err := rows.Scan(&entry.ID, &started, &finished, &entry.Status, &errorText, &duration); err != nil {
			return nil, err
		}
		entry.TaskID = id
		entry.StartedAt = time.Unix(started, 0).In(s.loc)
		entry.FinishedAt = nullableTime(finished)
		entry.Error = errorText.String
		entry.DurationMillis = duration.Int64
		history = append(history, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return history, nil
}

// RunHistory is one persisted scheduler execution.
type RunHistory struct {
	ID             int64      `json:"id"`
	TaskID         string     `json:"task_id"`
	StartedAt      time.Time  `json:"started_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
	Status         string     `json:"status"`
	Error          string     `json:"error,omitempty"`
	DurationMillis int64      `json:"duration_ms"`
}

// UpdateTask persists an operator change to schedule or enablement.
func (s *Scheduler) UpdateTask(ctx context.Context, id string, schedule *string, enabled *bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	task, ok := s.tasks[id]
	if !ok {
		return fmt.Errorf("unknown scheduler task %q", id)
	}
	if schedule != nil {
		if _, err := nextOccurrence(*schedule, time.Now().In(s.loc), s.loc); err != nil {
			return fmt.Errorf("invalid task schedule: %w", err)
		}
		task.Schedule = *schedule
	}
	if enabled != nil {
		if !*enabled && !task.Skippable {
			return fmt.Errorf("task %q cannot be disabled", id)
		}
		task.Enabled = *enabled
	}
	state := s.states[id]
	nextRun := time.Unix(state.NextRun, 0).In(s.loc)
	if schedule != nil || (enabled != nil && *enabled) {
		var err error
		nextRun, err = nextOccurrence(task.Schedule, time.Now().In(s.loc), s.loc)
		if err != nil {
			return err
		}
	}
	query := "UPDATE scheduler_tasks SET schedule=" + s.placeholder(1) + ",enabled=" + s.placeholder(2) + ",next_run=" + s.placeholder(3) + " WHERE id=" + s.placeholder(4)
	if _, err := s.execContext(ctx, query, task.Schedule, boolInt(task.Enabled), nextRun.Unix(), id); err != nil {
		return fmt.Errorf("update scheduler task %q: %w", id, err)
	}
	state.Enabled = task.Enabled
	state.NextRun = nextRun.Unix()
	s.tasks[id] = task
	s.states[id] = state
	return nil
}

// Trigger schedules a one-off execution without changing the next scheduled run.
func (s *Scheduler) Trigger(id string) error {
	s.mu.Lock()
	if !s.started || s.closed || s.ctx == nil {
		s.mu.Unlock()
		return errors.New("scheduler is not running")
	}
	taskMutex := s.taskMu[id]
	if _, ok := s.tasks[id]; !ok {
		s.mu.Unlock()
		return fmt.Errorf("unknown scheduler task %q", id)
	}
	if taskMutex == nil || !taskMutex.TryLock() {
		s.mu.Unlock()
		return fmt.Errorf("scheduler task %q is already running", id)
	}
	taskMutex.Unlock()
	ctx := s.ctx
	s.startedW.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.startedW.Done()
		s.runTask(ctx, id, time.Now().In(s.loc), true)
	}()
	return nil
}

func publicTaskState(task Task, state taskState, location *time.Location) TaskState {
	return TaskState{
		ID: task.ID, Name: task.Name, Schedule: task.Schedule, Enabled: state.Enabled,
		Type: task.Type, Skippable: task.Skippable, RetryOnFail: task.RetryOnFail,
		RetryDelay: task.RetryDelay, NextRun: time.Unix(state.NextRun, 0).In(location),
		LastRun: nullableTime(state.LastRun), LastStatus: state.Status.String,
		LastError: state.LastError.String, RunCount: state.RunCount, FailCount: state.FailCount,
		LockedBy: state.LockedBy.String, LockedAt: nullableTime(state.LockedAt),
	}
}

func nullableTime(value sql.NullInt64) *time.Time {
	if !value.Valid {
		return nil
	}
	t := time.Unix(value.Int64, 0)
	return &t
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
