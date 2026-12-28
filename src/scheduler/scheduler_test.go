package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func newSchedulerTestDatabase(t *testing.T) *database.Database {
	t.Helper()
	db, err := database.New(context.Background(), config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestSchedulerUsesOwningServerStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	job, err := NewWithDatabase(db, Options{NodeID: "owner-store-test", RecordFailureAudit: func(context.Context, string, Task, error) error { return nil }, Tasks: []Task{{ID: "owner-test", Name: "Owner store test", Schedule: "@hourly", Enabled: true, Skippable: true, Run: func(context.Context) error { return nil }}}})
	if err != nil {
		t.Fatal(err)
	}
	states, err := job.List(ctx)
	if err != nil || len(states) != 1 || states[0].ID != "owner-test" {
		t.Fatalf("owner store task list = (%+v, %v)", states, err)
	}
	disabled := false
	if err := job.UpdateTask(ctx, "owner-test", nil, &disabled); err != nil {
		t.Fatal(err)
	}
	states, err = job.List(ctx)
	if err != nil || len(states) != 1 || states[0].Enabled {
		t.Fatalf("owner store task update = (%+v, %v)", states, err)
	}
}

func TestNextOccurrenceSupportsCronAliasesAndIntervals(t *testing.T) {
	location := time.UTC
	after := time.Date(2026, time.March, 1, 10, 7, 0, 0, location)
	for _, test := range []struct {
		expression string
		want       time.Time
	}{
		{"@every 15m", time.Date(2026, time.March, 1, 10, 15, 0, 0, location)},
		{"@every 10s", time.Date(2026, time.March, 1, 10, 7, 10, 0, location)},
		{"@hourly", time.Date(2026, time.March, 1, 11, 0, 0, 0, location)},
		{"0 3 * * 0", time.Date(2026, time.March, 8, 3, 0, 0, 0, location)},
		{"*/20 8-10 * * 1-5", time.Date(2026, time.March, 2, 8, 0, 0, 0, location)},
	} {
		got, err := nextOccurrence(test.expression, after, location)
		if err != nil {
			t.Errorf("nextOccurrence(%q): %v", test.expression, err)
			continue
		}
		if !got.Equal(test.want) {
			t.Errorf("nextOccurrence(%q) = %s, want %s", test.expression, got, test.want)
		}
	}
}

func TestNextOccurrenceRejectsInvalidCron(t *testing.T) {
	for _, expression := range []string{"", "not a cron", "61 * * * *", "@every 0s", "*/0 * * * *"} {
		if _, err := nextOccurrence(expression, time.Now(), time.UTC); err == nil {
			t.Errorf("nextOccurrence(%q) accepted an invalid schedule", expression)
		}
	}
}

func TestPanicIsConvertedToTaskFailure(t *testing.T) {
	s := &Scheduler{}
	err := s.invoke(context.Background(), Task{Run: func(context.Context) error { panic("isolated panic") }})
	if err == nil || !strings.Contains(err.Error(), "task panic: isolated panic") || !strings.Contains(err.Error(), "goroutine") {
		t.Fatalf("panic result = %v, want captured panic and stack", err)
	}
	if got := s.invoke(context.Background(), Task{Run: func(context.Context) error { return nil }}); got != nil {
		t.Fatalf("later task result = %v, want nil", got)
	}
}

func TestTaskTimeoutCancelsRunAndUsesConfiguredLockLease(t *testing.T) {
	db := newSchedulerTestDatabase(t)
	s, err := NewWithDatabase(db, Options{
		NodeID: "timeout-test", Timezone: "UTC",
		RecordFailureAudit: func(context.Context, string, Task, error) error { return nil },
		Tasks: []Task{{ID: "timeout", Name: "Timeout", Schedule: "@hourly", Enabled: true, Skippable: true, Timeout: 10 * time.Millisecond, Run: func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.runTask(context.Background(), "timeout", time.Now(), true)
	state, ok := s.State("timeout")
	if !ok || state.LastStatus != "failed" || !strings.Contains(state.LastError, context.DeadlineExceeded.Error()) {
		t.Fatalf("timed task state = %+v, found=%t; want deadline failure", state, ok)
	}
	for _, test := range []struct {
		timeout time.Duration
		want    time.Duration
	}{{time.Second, 10 * time.Minute}, {time.Hour, 2 * time.Hour}, {0, 2 * time.Hour}} {
		if got := taskLockLease(test.timeout); got != test.want {
			t.Errorf("taskLockLease(%s) = %s, want %s", test.timeout, got, test.want)
		}
	}
}

func TestGlobalTasksRequirePrimaryAuthorizationInClusterMode(t *testing.T) {
	db := newSchedulerTestDatabase(t)
	called := false
	allowed := false
	checks := 0
	s, err := NewWithDatabase(db, Options{
		NodeID: "primary-gate-test", Timezone: "UTC", ClusterEnabled: true,
		AllowGlobalTask:    func(context.Context) (bool, error) { checks++; return allowed, nil },
		RecordFailureAudit: func(context.Context, string, Task, error) error { return nil },
		Tasks:              []Task{{ID: "global", Name: "Global task", Schedule: "@hourly", Enabled: true, Type: "global", Run: func(context.Context) error { called = true; return nil }}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.runTask(context.Background(), "global", time.Now(), true)
	if called || checks != 1 {
		t.Fatalf("non-primary run called=%t primary checks=%d; want false and one check", called, checks)
	}
	allowed = true
	s.runTask(context.Background(), "global", time.Now(), true)
	if !called || checks != 2 {
		t.Fatalf("primary run called=%t primary checks=%d; want true and two checks", called, checks)
	}
}

func TestClusterSchedulerRejectsMissingPrimaryAuthorization(t *testing.T) {
	db := newSchedulerTestDatabase(t)
	if _, err := NewWithDatabase(db, Options{NodeID: "missing-primary-gate", ClusterEnabled: true}); err == nil || !strings.Contains(err.Error(), "primary authorization") {
		t.Fatalf("cluster scheduler without primary authorization error = %v", err)
	}
}

func TestSchedulerMigrationRenamesCanonicalColumnsAndPreservesData(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "server.db")
	legacy, err := database.OpenSQLiteStore(path, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Write(ctx, func(tx *sql.Tx) error {
		for _, statement := range []string{
			`CREATE TABLE scheduler_tasks (task_id TEXT PRIMARY KEY, task_name TEXT NOT NULL, task_type TEXT NOT NULL DEFAULT 'global', enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL, last_run INTEGER, next_run INTEGER, last_status TEXT, last_error TEXT, run_count INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0, locked_by TEXT, locked_at INTEGER)`,
			`INSERT INTO scheduler_tasks (task_id,task_name,schedule) VALUES ('legacy','Legacy task','@hourly')`,
			`CREATE TABLE scheduler_history (id INTEGER PRIMARY KEY, task_id TEXT NOT NULL, ran_at INTEGER NOT NULL, status TEXT NOT NULL, error TEXT, duration_ms INTEGER)`,
			`INSERT INTO scheduler_history (id,task_id,ran_at,status) VALUES (9,'legacy',1700000000,'success')`,
		} {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("prepare legacy scheduler schema: %v", err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: path, MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for range 2 {
		if _, err := NewWithDatabase(db, Options{NodeID: "migration-test", Timezone: "UTC"}); err != nil {
			t.Fatalf("migrate legacy scheduler schema: %v", err)
		}
	}
	var taskName string
	if err := db.QueryRow(ctx, `SELECT name FROM scheduler_tasks WHERE id = 'legacy'`).Scan(&taskName); err != nil {
		t.Fatalf("read renamed scheduler task: %v", err)
	}
	if taskName != "Legacy task" {
		t.Fatalf("renamed scheduler task name = %q", taskName)
	}
	var startedAt int64
	if err := db.QueryRow(ctx, `SELECT started_at FROM scheduler_history WHERE id = 9`).Scan(&startedAt); err != nil {
		t.Fatalf("read renamed scheduler history timestamp: %v", err)
	}
	if startedAt != 1700000000 {
		t.Fatalf("renamed scheduler history timestamp = %d", startedAt)
	}
	var finishedAtColumn int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM pragma_table_info('scheduler_history') WHERE name = 'finished_at'`).Scan(&finishedAtColumn); err != nil {
		t.Fatal(err)
	}
	if finishedAtColumn != 1 {
		t.Fatalf("finished_at columns = %d, want 1", finishedAtColumn)
	}
}

func TestSchedulerRemoteTableNamesUseServerPrefix(t *testing.T) {
	for _, test := range []struct{ dialect, want string }{
		{"sqlite", "scheduler_tasks"},
		{"postgres", "srv_scheduler_tasks"},
		{"mysql", "srv_scheduler_tasks"},
		{"mssql", "dbo.srv_scheduler_tasks"},
	} {
		s := &Scheduler{dialect: test.dialect}
		if got := s.tableName("scheduler_tasks"); got != test.want {
			t.Errorf("%s scheduler table = %q, want %q", test.dialect, got, test.want)
		}
		query := s.rewriteTableNames("SELECT id FROM scheduler_tasks")
		if !strings.Contains(query, test.want) {
			t.Errorf("%s scheduler query = %q, want table %q", test.dialect, query, test.want)
		}
	}
}

func TestSchedulerHistoryMetadataUsesCanonicalTableName(t *testing.T) {
	for _, test := range []struct{ dialect, table, want string }{
		{"sqlite", "scheduler_history", "scheduler_history"},
		{"postgres", "srv_scheduler_history", "srv_scheduler_history"},
		{"mysql", "srv_scheduler_history", "srv_scheduler_history"},
		{"mssql", "dbo.srv_scheduler_history", "srv_scheduler_history"},
	} {
		if got := historyMetadataTableName(test.dialect, test.table); got != test.want {
			t.Errorf("%s metadata table = %q, want %q", test.dialect, got, test.want)
		}
	}
}

func TestCatchUpContinuesAfterPanickingTaskAndPersistsHistory(t *testing.T) {
	db := newSchedulerTestDatabase(t)

	var laterTaskRuns atomic.Int32
	var failureAudits []string
	s, err := NewWithDatabase(db, Options{
		NodeID:        "scheduler-test-node",
		Timezone:      "UTC",
		CatchUpWindow: time.Hour,
		RecordFailureAudit: func(_ context.Context, action string, task Task, err error) error {
			failureAudits = append(failureAudits, action+"|"+task.Name+"|"+err.Error())
			return nil
		},
		Tasks: []Task{
			{ID: "panic", Name: "Panicking task", Schedule: "@every 1h", Enabled: true, Run: func(context.Context) error { panic("test panic") }},
			{ID: "next", Name: "Next task", Schedule: "@every 1h", Enabled: true, Run: func(context.Context) error { laterTaskRuns.Add(1); return nil }},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(context.Background(), `UPDATE scheduler_tasks SET next_run=?`, time.Now().Add(-time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.Close(closeCtx); err != nil {
		t.Fatal(err)
	}
	if got := laterTaskRuns.Load(); got != 1 {
		t.Fatalf("following task ran %d times, want 1", got)
	}
	var failedStatus, failure string
	if err := db.QueryRow(context.Background(), `SELECT last_status,last_error FROM scheduler_tasks WHERE id='panic'`).Scan(&failedStatus, &failure); err != nil {
		t.Fatal(err)
	}
	if failedStatus != "failed" || !strings.Contains(failure, "test panic") {
		t.Fatalf("persisted panic status = %q, error %q", failedStatus, failure)
	}
	var historyStatus string
	if err := db.QueryRow(context.Background(), `SELECT status FROM scheduler_history WHERE task_id='panic'`).Scan(&historyStatus); err != nil {
		t.Fatal(err)
	}
	if historyStatus != "failed" {
		t.Fatalf("history status = %q, want failed", historyStatus)
	}
	if !reflect.DeepEqual(failureAudits, []string{"scheduler.task_failed|Panicking task|" + failure}) {
		t.Fatalf("failure audit records = %#v, want the failed task name and stored error", failureAudits)
	}
	var successfulStatus string
	if err := db.QueryRow(context.Background(), `SELECT last_status FROM scheduler_tasks WHERE id='next'`).Scan(&successfulStatus); err != nil {
		t.Fatal(err)
	}
	if successfulStatus != "success" {
		t.Fatalf("following task status = %q, want success", successfulStatus)
	}
}

func TestFailedTasksRecordSchedulerOrSubsystemAuditAction(t *testing.T) {
	db := newSchedulerTestDatabase(t)

	type recordedFailure struct {
		action string
		name   string
		err    string
	}
	var records []recordedFailure
	s, err := NewWithDatabase(db, Options{
		NodeID:   "scheduler-audit-test",
		Timezone: "UTC",
		Tasks: []Task{
			{ID: "ordinary", Name: "Ordinary task", Schedule: "@hourly", Skippable: true, Run: func(context.Context) error { return errors.New("ordinary failure") }},
			{ID: "backup_daily", Name: "Daily backup", Schedule: "@hourly", Skippable: true, FailureAuditAction: "backup.failed", Run: func(context.Context) error { return errors.New("backup failure") }},
		},
		RecordFailureAudit: func(_ context.Context, action string, task Task, err error) error {
			records = append(records, recordedFailure{action: action, name: task.Name, err: err.Error()})
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	s.runTask(context.Background(), "ordinary", time.Now(), true)
	s.runTask(context.Background(), "backup_daily", time.Now(), true)

	want := []recordedFailure{
		{action: "scheduler.task_failed", name: "Ordinary task", err: "ordinary failure"},
		{action: "backup.failed", name: "Daily backup", err: "backup failure"},
	}
	if !reflect.DeepEqual(records, want) {
		t.Fatalf("failure audit records = %#v, want %#v", records, want)
	}
}

func TestTaskRegistrationRequiresHandler(t *testing.T) {
	db := newSchedulerTestDatabase(t)
	s, err := NewWithDatabase(db, Options{NodeID: "test", Timezone: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Register(Task{ID: "bad", Name: "Bad", Schedule: "@hourly"}); err == nil {
		t.Fatal("Register accepted a task without a handler")
	}
	if err := s.Register(Task{ID: "bad-schedule", Name: "Bad schedule", Schedule: "0 99 * * *", Run: func(context.Context) error { return nil }}); err == nil {
		t.Fatal("Register accepted an invalid schedule")
	}
	if err := s.Register(Task{ID: "valid", Name: "Valid", Schedule: "@hourly", Run: func(context.Context) error { return nil }}); err == nil || !strings.Contains(err.Error(), "failure audit recorder") {
		t.Fatalf("Register without audit recorder = %v, want a recorder-required error", err)
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
}
