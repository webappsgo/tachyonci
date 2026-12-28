package build

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func newBuildTestService(t *testing.T) (*Service, *database.Database) {
	t.Helper()
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("database.New() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO users(username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", "owner", "owner@example.test", "hashed"); err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO projects(user_id, name, repository_url) VALUES (?, ?, ?)", 1, "sample", "https://example.test/owner/sample"); err != nil {
		t.Fatalf("insert test project: %v", err)
	}
	return NewService(db), db
}

type buildMetricsRecorder struct {
	queued, started, cancelled int
	completed                  []bool
}

func (m *buildMetricsRecorder) RecordBuildQueued()    { m.queued++ }
func (m *buildMetricsRecorder) RecordBuildStarted()   { m.started++ }
func (m *buildMetricsRecorder) RecordBuildCancelled() { m.cancelled++ }
func (m *buildMetricsRecorder) RecordBuildCompleted(ok bool, _, _ time.Duration) {
	m.completed = append(m.completed, ok)
}

func TestBuildServiceRecordsMetricsForLifecycle(t *testing.T) {
	ctx := context.Background()
	service, _ := newBuildTestService(t)
	metrics := &buildMetricsRecorder{}
	service.SetMetrics(metrics)
	first, err := service.Trigger(ctx, 1, &TriggerBuildRequest{})
	if err != nil {
		t.Fatalf("Trigger() error = %v", err)
	}
	if err := service.Start(ctx, first.ID); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if err := service.Complete(ctx, first.ID, StatusSuccess); err != nil {
		t.Fatalf("Complete(success) error = %v", err)
	}
	second, err := service.Trigger(ctx, 1, &TriggerBuildRequest{})
	if err != nil {
		t.Fatalf("Trigger(second) error = %v", err)
	}
	if err := service.Cancel(ctx, second.ID); err != nil {
		t.Fatalf("Cancel() error = %v", err)
	}
	if metrics.queued != 2 || metrics.started != 1 || metrics.cancelled != 1 || len(metrics.completed) != 1 || !metrics.completed[0] {
		t.Fatalf("recorded build metrics = %+v", metrics)
	}
}

func TestBuildFailureReasonPersistsAndIsOwnerSafe(t *testing.T) {
	ctx := context.Background()
	service, _ := newBuildTestService(t)
	queued, err := service.Trigger(ctx, 1, &TriggerBuildRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Start(ctx, queued.ID); err != nil {
		t.Fatal(err)
	}
	if err := service.CompleteWithReason(ctx, queued.ID, StatusFailed, FailureReasonDiskLimit); err != nil {
		t.Fatal(err)
	}
	failed, err := service.GetByID(ctx, queued.ID)
	if err != nil {
		t.Fatal(err)
	}
	if failed.Status != StatusFailed || failed.FailureReason != FailureReasonDiskLimit {
		t.Fatalf("failed build state = (%q, %q), want failed/disk_limit", failed.Status, failed.FailureReason)
	}
	if failed.PublicResponse().FailureReason != FailureReasonDiskLimit {
		t.Fatal("owner-facing build response omitted the failure reason")
	}
	if err := service.CompleteWithReason(ctx, queued.ID, StatusFailed, "host_path"); err == nil {
		t.Fatal("unsupported build failure reason was accepted")
	}
}

func TestBuildServiceLifecycleAndStatistics(t *testing.T) {
	ctx := context.Background()
	logDir := t.TempDir()
	t.Setenv("LOG_DIR", logDir)
	service, _ := newBuildTestService(t)
	queued, err := service.Trigger(ctx, 1, &TriggerBuildRequest{Branch: "main", CommitSHA: "abc123"})
	if err != nil {
		t.Fatalf("Trigger() error = %v", err)
	}
	if queued.BuildNumber != 1 || queued.Status != StatusQueued || queued.Trigger != TriggerManual {
		t.Fatalf("Trigger() returned unexpected build: %+v", queued)
	}
	if want := filepath.Join(logDir, "builds", "project-1", "build-1.log"); queued.LogPath != want {
		t.Fatalf("Trigger() log path = %q, want %q", queued.LogPath, want)
	}

	if err := service.Start(ctx, queued.ID); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if err := service.Start(ctx, queued.ID); !errors.Is(err, ErrBuildAlreadyRunning) {
		t.Fatalf("Start() on running build error = %v, want ErrBuildAlreadyRunning", err)
	}
	if err := service.UpdateCommit(ctx, queued.ID, "def456", "commit message", "author"); err != nil {
		t.Fatalf("UpdateCommit() error = %v", err)
	}
	if err := service.SetArtifacts(ctx, queued.ID, []string{"artifact.tar"}); err != nil {
		t.Fatalf("SetArtifacts() error = %v", err)
	}
	if err := service.Complete(ctx, queued.ID, StatusSuccess); err != nil {
		t.Fatalf("Complete() error = %v", err)
	}
	if err := service.Complete(ctx, queued.ID, StatusFailed); err == nil {
		t.Fatal("Complete() accepted an already completed build")
	}

	got, err := service.GetByProjectAndNumber(ctx, 1, 1)
	if err != nil {
		t.Fatalf("GetByProjectAndNumber() error = %v", err)
	}
	if got.CommitSHA != "def456" || got.CommitMessage != "commit message" || got.CommitAuthor != "author" || string(got.Artifacts) != `["artifact.tar"]` {
		t.Fatalf("updated build fields not persisted: %+v", got)
	}
	if got.StartedAt == nil || got.FinishedAt == nil {
		t.Fatal("completed build is missing lifecycle timestamps")
	}

	stats, err := service.GetStats(ctx, 1)
	if err != nil {
		t.Fatalf("GetStats() error = %v", err)
	}
	if stats.TotalBuilds != 1 || stats.SuccessfulBuilds != 1 || stats.SuccessRate != 100 {
		t.Fatalf("GetStats() = %+v", stats)
	}
	latest, err := service.GetLatestSuccessful(ctx, 1)
	if err != nil || latest.ID != queued.ID {
		t.Fatalf("GetLatestSuccessful() = (%+v, %v)", latest, err)
	}
	if count, err := service.Count(ctx, 1); err != nil || count != 1 {
		t.Fatalf("Count() = (%d, %v), want (1, nil)", count, err)
	}

	restarted, err := service.Restart(ctx, queued.ID)
	if err != nil {
		t.Fatalf("Restart() error = %v", err)
	}
	if restarted.BuildNumber != 2 || restarted.Trigger != TriggerManual || restarted.Branch != got.Branch || restarted.CommitSHA != got.CommitSHA {
		t.Fatalf("Restart() did not carry forward source revision: %+v", restarted)
	}
	if err := service.Cancel(ctx, restarted.ID); err != nil {
		t.Fatalf("Cancel() queued build error = %v", err)
	}
	if err := service.Cancel(ctx, restarted.ID); !errors.Is(err, ErrCannotCancelBuild) {
		t.Fatalf("Cancel() completed build error = %v, want ErrCannotCancelBuild", err)
	}
	if err := service.Delete(ctx, restarted.ID); err != nil {
		t.Fatalf("Delete() canceled build error = %v", err)
	}
	if _, err := service.GetByID(ctx, restarted.ID); !errors.Is(err, ErrBuildNotFound) {
		t.Fatalf("GetByID() after Delete() error = %v, want ErrBuildNotFound", err)
	}
}

func TestBuildServiceDefaultsAndRejectsUnsafeTransitions(t *testing.T) {
	ctx := context.Background()
	service, _ := newBuildTestService(t)
	build := &Build{ProjectID: 1, BuildNumber: 1, Trigger: TriggerAPI}
	if err := service.Create(ctx, build); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if build.Status != StatusQueued {
		t.Fatalf("Create() status = %q, want queued", build.Status)
	}
	if err := service.Delete(ctx, build.ID); err == nil {
		t.Fatal("Delete() accepted a queued build")
	}
	if _, err := service.GetLogPath(ctx, build.ID); err != nil {
		t.Fatalf("GetLogPath() error = %v", err)
	}
	if err := service.UpdateStatus(ctx, build.ID, StatusRunning); err != nil {
		t.Fatalf("UpdateStatus(running) error = %v", err)
	}
	if err := service.UpdateStatus(ctx, build.ID, StatusFailed); err != nil {
		t.Fatalf("UpdateStatus(failed) error = %v", err)
	}
	if err := service.Delete(ctx, build.ID); err != nil {
		t.Fatalf("Delete() completed build error = %v", err)
	}
	if _, err := service.GetLatest(ctx, 1); !errors.Is(err, ErrBuildNotFound) {
		t.Fatalf("GetLatest() empty project error = %v, want ErrBuildNotFound", err)
	}
	if _, err := service.GetLatestSuccessful(ctx, 1); !errors.Is(err, ErrBuildNotFound) {
		t.Fatalf("GetLatestSuccessful() empty project error = %v, want ErrBuildNotFound", err)
	}
}
