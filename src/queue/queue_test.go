package queue

import (
	"context"
	"errors"
	"testing"
	"time"

	builds "github.com/webappsgo/tachyonci/src/build"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

type testExecutor struct{ err error }

func (e testExecutor) Execute(context.Context, *builds.Build) error { return e.err }

type cancelAwareExecutor struct {
	started  chan struct{}
	canceled chan struct{}
}

func (e cancelAwareExecutor) Execute(ctx context.Context, _ *builds.Build) error {
	close(e.started)
	<-ctx.Done()
	close(e.canceled)
	return ctx.Err()
}

func newQueueTestService(t *testing.T) (*builds.Service, *database.Database) {
	t.Helper()
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("database.New() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := db.Exec(context.Background(), "INSERT INTO users(username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", "queue-owner", "queue@example.test", "hashed"); err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	if _, err := db.Exec(context.Background(), "INSERT INTO projects(user_id, name, repository_url) VALUES (?, ?, ?)", 1, "queue-project", "https://example.test/queue"); err != nil {
		t.Fatalf("insert test project: %v", err)
	}
	return builds.NewService(db), db
}

func setTestOwnerResolver(queue *BuildQueue) {
	queue.SetOwnerResolver(OwnerResolverFunc(func(_ context.Context, projectID int) (int, error) {
		if projectID <= 0 {
			return 1, nil
		}
		return projectID, nil
	}))
}

func TestQueueEnqueueSnapshotAndExecutionOutcomes(t *testing.T) {
	ctx := context.Background()
	service, _ := newQueueTestService(t)
	queue := NewBuildQueue(service, testExecutor{}, 0)
	setTestOwnerResolver(queue)
	if queue.workers != 5 {
		t.Fatalf("nonpositive worker count default = %d, want 5", queue.workers)
	}
	first, err := service.Trigger(ctx, 1, &builds.TriggerBuildRequest{Branch: "main"})
	if err != nil {
		t.Fatalf("Trigger(first) error = %v", err)
	}
	second, err := service.Trigger(ctx, 1, &builds.TriggerBuildRequest{Branch: "release"})
	if err != nil {
		t.Fatalf("Trigger(second) error = %v", err)
	}
	if err := queue.Enqueue(first); err != nil {
		t.Fatalf("Enqueue(first) error = %v", err)
	}
	if err := queue.Enqueue(second); err != nil {
		t.Fatalf("Enqueue(second) error = %v", err)
	}
	if queue.GetQueueLength() != 2 || !queue.isInQueue(first.ID) {
		t.Fatalf("queue membership/length = %d, first present=%t", queue.GetQueueLength(), queue.isInQueue(first.ID))
	}
	snapshot := queue.GetQueuedBuilds()
	snapshot[0] = nil
	if queue.GetQueuedBuilds()[0] == nil {
		t.Fatal("GetQueuedBuilds() exposed the queue's backing slice")
	}
	queue.removeFromQueue(first.ID)
	if queue.isInQueue(first.ID) || queue.GetQueueLength() != 1 {
		t.Fatal("removeFromQueue() did not remove the requested build")
	}

	queue.executor = testExecutor{}
	queue.processBuild(ctx, 0, first)
	completed, err := service.GetByID(ctx, first.ID)
	if err != nil || completed.Status != builds.StatusSuccess {
		t.Fatalf("successful process result = (%+v, %v)", completed, err)
	}

	queue.executor = testExecutor{err: errors.New("executor failure")}
	queue.processBuild(ctx, 1, second)
	failed, err := service.GetByID(ctx, second.ID)
	if err != nil || failed.Status != builds.StatusFailed {
		t.Fatalf("failed process result = (%+v, %v)", failed, err)
	}
	diskLimited, err := service.Trigger(ctx, 1, &builds.TriggerBuildRequest{Branch: "disk-limit"})
	if err != nil {
		t.Fatal(err)
	}
	queue.executor = testExecutor{err: builds.ErrDiskLimit}
	queue.processBuild(ctx, 2, diskLimited)
	diskFailure, err := service.GetByID(ctx, diskLimited.ID)
	if err != nil || diskFailure.Status != builds.StatusFailed || diskFailure.FailureReason != builds.FailureReasonDiskLimit {
		t.Fatalf("disk-limited process result = (%+v, %v)", diskFailure, err)
	}
}

func TestQueueCancelBuildCancelsExecutingWork(t *testing.T) {
	ctx := context.Background()
	service, _ := newQueueTestService(t)
	build, err := service.Trigger(ctx, 1, &builds.TriggerBuildRequest{Branch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	queuedBuild, err := service.Trigger(ctx, 1, &builds.TriggerBuildRequest{Branch: "release"})
	if err != nil {
		t.Fatal(err)
	}
	executor := cancelAwareExecutor{started: make(chan struct{}), canceled: make(chan struct{})}
	queue := NewBuildQueue(service, executor, 1)
	setTestOwnerResolver(queue)
	if err := queue.Enqueue(build); err != nil {
		t.Fatal(err)
	}
	if err := queue.Enqueue(queuedBuild); err != nil {
		t.Fatal(err)
	}
	workerContext, stopWorkers := context.WithCancel(ctx)
	defer stopWorkers()
	defer queue.Stop()
	queue.Start(workerContext)
	select {
	case <-executor.started:
	case <-time.After(5 * time.Second):
		t.Fatal("build executor did not start")
	}
	if err := queue.CancelProject(ctx, build.ProjectID); err != nil {
		t.Fatalf("CancelProject() error = %v", err)
	}
	select {
	case <-executor.canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("build executor did not receive cancellation")
	}
	for _, id := range []int{build.ID, queuedBuild.ID} {
		canceled, err := service.GetByID(ctx, id)
		if err != nil || canceled.Status != builds.StatusCanceled {
			t.Fatalf("canceled build %d = (%+v, %v)", id, canceled, err)
		}
	}
	if queue.GetQueueLength() != 0 {
		t.Fatalf("queue length after project cancellation = %d, want zero", queue.GetQueueLength())
	}
}

func TestQueueRejectsInvalidAndExcessBuildsWithoutChangingItsSnapshot(t *testing.T) {
	queue := NewBuildQueueWithPolicy(nil, nil, 1, QueuePolicy{QueueLimit: 3, PerUserQueueLimit: 3})
	setTestOwnerResolver(queue)
	if err := queue.Enqueue(nil); err == nil {
		t.Fatal("Enqueue(nil) succeeded")
	}
	for index := 0; index < queue.policy.QueueLimit; index++ {
		if err := queue.Enqueue(&builds.Build{ID: index + 1}); err != nil {
			t.Fatalf("Enqueue(%d) error = %v", index, err)
		}
	}
	if err := queue.Enqueue(&builds.Build{ID: queue.policy.QueueLimit + 1}); !errors.Is(err, ErrQueueFull) {
		t.Fatal("Enqueue() succeeded after the bounded channel was full")
	}
	if got := queue.GetQueueLength(); got != queue.policy.QueueLimit {
		t.Fatalf("queue length after full enqueue rejection = %d, want %d", got, queue.policy.QueueLimit)
	}
}

func TestQueueRequiresOwnerResolutionAndRejectsDuplicateBuilds(t *testing.T) {
	queue := NewBuildQueue(nil, nil, 1)
	build := &builds.Build{ID: 1, ProjectID: 10}
	if err := queue.Enqueue(build); err == nil {
		t.Fatal("Enqueue() accepted a build without resolving its owner")
	}
	setTestOwnerResolver(queue)
	if err := queue.Enqueue(build); err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}
	if err := queue.Enqueue(build); err == nil {
		t.Fatal("Enqueue() accepted a duplicate build")
	}
	if queue.GetQueueLength() != 1 {
		t.Fatalf("queue length after duplicate rejection = %d, want 1", queue.GetQueueLength())
	}
}

func TestQueueSchedulesOwnersRoundRobinAndRespectsRunningQuota(t *testing.T) {
	queue := NewBuildQueueWithPolicy(nil, nil, 3, QueuePolicy{QueueLimit: 10, PerUserQueueLimit: 5, PerUserRunningLimit: 1})
	setTestOwnerResolver(queue)
	for _, build := range []*builds.Build{
		{ID: 1, ProjectID: 10},
		{ID: 2, ProjectID: 10},
		{ID: 3, ProjectID: 20},
	} {
		if err := queue.Enqueue(build); err != nil {
			t.Fatalf("Enqueue(%d) error = %v", build.ID, err)
		}
	}

	first := queue.nextBuild()
	if first == nil || first.ID != 1 {
		t.Fatalf("first scheduled build = %v, want build 1", first)
	}
	second := queue.nextBuild()
	if second == nil || second.ID != 3 {
		t.Fatalf("second scheduled build = %v, want owner 20 build 3 while owner 10 is running", second)
	}
	third := queue.nextBuild()
	if third != nil {
		t.Fatalf("scheduled build while both owners are at quota = %d, want nil", third.ID)
	}

	queue.releaseBuild(first.ID)
	third = queue.nextBuild()
	if third == nil || third.ID != 2 {
		t.Fatalf("third scheduled build after owner 10 released = %v, want build 2", third)
	}
}

func TestQueueEnforcesPerOwnerPendingQuotaWithoutBlockingOtherOwners(t *testing.T) {
	queue := NewBuildQueueWithPolicy(nil, nil, 1, QueuePolicy{QueueLimit: 5, PerUserQueueLimit: 2})
	setTestOwnerResolver(queue)
	for _, id := range []int{1, 2} {
		if err := queue.Enqueue(&builds.Build{ID: id, ProjectID: 10}); err != nil {
			t.Fatalf("Enqueue(owner 10, build %d) error = %v", id, err)
		}
	}
	if err := queue.Enqueue(&builds.Build{ID: 3, ProjectID: 10}); !errors.Is(err, ErrPerUserQueueFull) {
		t.Fatalf("third owner 10 enqueue error = %v, want ErrPerUserQueueFull", err)
	}
	if err := queue.Enqueue(&builds.Build{ID: 4, ProjectID: 20}); err != nil {
		t.Fatalf("Enqueue(owner 20) error = %v", err)
	}
	if got := queue.GetQueueLength(); got != 3 {
		t.Fatalf("queue length after quota checks = %d, want 3", got)
	}
}

func TestEnqueueContextHonorsCancellationDuringOwnerLookup(t *testing.T) {
	queue := NewBuildQueue(nil, nil, 1)
	queue.SetOwnerResolver(OwnerResolverFunc(func(ctx context.Context, _ int) (int, error) {
		<-ctx.Done()
		return 0, ctx.Err()
	}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := queue.EnqueueContext(ctx, &builds.Build{ID: 1, ProjectID: 10}); !errors.Is(err, context.Canceled) {
		t.Fatalf("EnqueueContext() error = %v, want context.Canceled", err)
	}
}

func TestQueueStopIsIdempotent(t *testing.T) {
	queue := NewBuildQueue(nil, nil, 1)
	queue.Stop()
	queue.Stop()
}

func TestQueueMonitorReconcilesQueuedBuildsAndWorkersCompleteThem(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service, _ := newQueueTestService(t)
	build, err := service.Trigger(ctx, 1, &builds.TriggerBuildRequest{Branch: "main"})
	if err != nil {
		t.Fatalf("Trigger() error = %v", err)
	}
	queue := NewBuildQueue(service, testExecutor{}, 1)
	setTestOwnerResolver(queue)
	queue.checkQueuedBuilds(ctx)
	queue.checkQueuedBuilds(ctx)
	if got := queue.GetQueueLength(); got != 1 {
		t.Fatalf("monitor queued %d copies of one build, want one", got)
	}

	queue.Start(ctx)
	t.Cleanup(queue.Stop)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		completed, err := service.GetByID(ctx, build.ID)
		if err != nil {
			t.Fatalf("GetByID() error = %v", err)
		}
		if completed.Status == builds.StatusSuccess {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("queue worker did not complete the reconciled build")
}
