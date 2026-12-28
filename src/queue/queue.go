package queue

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	builds "github.com/webappsgo/tachyonci/src/build"
)

const (
	defaultQueueLimit          = 100
	defaultPerUserQueueLimit   = 25
	defaultPerUserRunningLimit = 1
)

var (
	ErrQueueFull        = errors.New("build queue is full")
	ErrPerUserQueueFull = errors.New("per-user build queue quota is full")
)

// QueuePolicy sets global and per-user admission and execution limits.
type QueuePolicy struct {
	QueueLimit          int
	PerUserQueueLimit   int
	PerUserRunningLimit int
}

// OwnerResolver maps a project to its owning user for fair scheduling.
type OwnerResolver interface {
	OwnerID(ctx context.Context, projectID int) (int, error)
}

// OwnerResolverFunc adapts a function to OwnerResolver.
type OwnerResolverFunc func(ctx context.Context, projectID int) (int, error)

// OwnerID implements OwnerResolver.
func (f OwnerResolverFunc) OwnerID(ctx context.Context, projectID int) (int, error) {
	return f(ctx, projectID)
}

// BuildQueue manages queued builds with per-user quotas and round-robin dispatch.
type BuildQueue struct {
	builds        []*builds.Build
	queuedByUser  map[int][]*builds.Build
	userOrder     []int
	nextUser      int
	runningByUser map[int]int
	runningBuilds map[int]int
	activeCancels map[int]context.CancelFunc
	mu            sync.RWMutex
	ready         chan struct{}
	stopChan      chan struct{}
	stopOnce      sync.Once
	workers       int
	policy        QueuePolicy
	ownerResolver OwnerResolver
	buildSvc      *builds.Service
	executor      Executor
}

// Executor interface for build execution.
type Executor interface {
	Execute(ctx context.Context, build *builds.Build) error
}

// NewBuildQueue creates a queue with bounded default per-user and global limits.
func NewBuildQueue(buildSvc *builds.Service, executor Executor, workers int) *BuildQueue {
	return NewBuildQueueWithPolicy(buildSvc, executor, workers, QueuePolicy{})
}

// NewBuildQueueWithPolicy creates a queue with explicit admission and execution limits.
func NewBuildQueueWithPolicy(buildSvc *builds.Service, executor Executor, workers int, policy QueuePolicy) *BuildQueue {
	if workers <= 0 {
		workers = 5
	}
	if policy.QueueLimit <= 0 {
		policy.QueueLimit = defaultQueueLimit
	}
	if policy.PerUserQueueLimit <= 0 || policy.PerUserQueueLimit > policy.QueueLimit {
		policy.PerUserQueueLimit = defaultPerUserQueueLimit
		if policy.PerUserQueueLimit > policy.QueueLimit {
			policy.PerUserQueueLimit = policy.QueueLimit
		}
	}
	if policy.PerUserRunningLimit <= 0 {
		policy.PerUserRunningLimit = defaultPerUserRunningLimit
	}
	return &BuildQueue{
		builds:        make([]*builds.Build, 0),
		queuedByUser:  make(map[int][]*builds.Build),
		runningByUser: make(map[int]int),
		runningBuilds: make(map[int]int),
		activeCancels: make(map[int]context.CancelFunc),
		ready:         make(chan struct{}, 1),
		stopChan:      make(chan struct{}),
		workers:       workers,
		policy:        policy,
		buildSvc:      buildSvc,
		executor:      executor,
	}
}

// SetOwnerResolver installs the project-owner lookup used by Enqueue.
// It must be called before Start and before builds are enqueued.
func (q *BuildQueue) SetOwnerResolver(resolver OwnerResolver) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.ownerResolver = resolver
}

// Start starts the queue workers and database monitor.
func (q *BuildQueue) Start(ctx context.Context) {
	log.Printf("Starting build queue with %d workers", q.workers)
	for i := 0; i < q.workers; i++ {
		go q.worker(ctx, i)
	}
	go q.monitor(ctx)
}

// Stop stops the queue.
func (q *BuildQueue) Stop() {
	q.stopOnce.Do(func() { close(q.stopChan) })
}

// Enqueue adds a build after resolving and checking its owner's quotas.
func (q *BuildQueue) Enqueue(build *builds.Build) error {
	return q.EnqueueContext(context.Background(), build)
}

// EnqueueContext adds a build after resolving and checking its owner's quotas.
// The owner lookup observes cancellation from the caller that discovered it.
func (q *BuildQueue) EnqueueContext(ctx context.Context, build *builds.Build) error {
	if build == nil {
		return fmt.Errorf("build is required")
	}
	if ctx == nil {
		return fmt.Errorf("enqueue context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	q.mu.RLock()
	resolver := q.ownerResolver
	q.mu.RUnlock()
	if resolver == nil {
		return fmt.Errorf("build owner resolver is required")
	}
	ownerID, err := resolver.OwnerID(ctx, build.ProjectID)
	if err != nil {
		return fmt.Errorf("resolve build owner: %w", err)
	}
	if ownerID <= 0 {
		return fmt.Errorf("build owner resolver returned an invalid owner")
	}

	q.mu.Lock()
	defer q.mu.Unlock()
	if q.isQueuedOrRunningLocked(build.ID) {
		return fmt.Errorf("build is already queued or running")
	}
	if len(q.builds) >= q.policy.QueueLimit {
		return ErrQueueFull
	}
	if len(q.queuedByUser[ownerID]) >= q.policy.PerUserQueueLimit {
		return ErrPerUserQueueFull
	}
	if _, exists := q.queuedByUser[ownerID]; !exists {
		q.userOrder = append(q.userOrder, ownerID)
	}
	q.queuedByUser[ownerID] = append(q.queuedByUser[ownerID], build)
	q.builds = append(q.builds, build)
	log.Printf("Build #%d for project %d enqueued", build.BuildNumber, build.ProjectID)
	q.signalReady()
	return nil
}

func (q *BuildQueue) signalReady() {
	select {
	case q.ready <- struct{}{}:
	default:
	}
}

func (q *BuildQueue) worker(ctx context.Context, id int) {
	log.Printf("Build queue worker %d started", id)
	for {
		select {
		case <-q.stopChan:
			log.Printf("Build queue worker %d stopped", id)
			return
		case <-ctx.Done():
			log.Printf("Build queue worker %d context canceled", id)
			return
		default:
		}
		build := q.nextBuild()
		if build != nil {
			q.processBuild(ctx, id, build)
			continue
		}
		select {
		case <-q.stopChan:
			log.Printf("Build queue worker %d stopped", id)
			return
		case <-ctx.Done():
			log.Printf("Build queue worker %d context canceled", id)
			return
		case <-q.ready:
		}
	}
}

func (q *BuildQueue) nextBuild() *builds.Build {
	q.mu.Lock()
	defer q.mu.Unlock()
	for checked := 0; checked < len(q.userOrder); {
		if q.nextUser >= len(q.userOrder) {
			q.nextUser = 0
		}
		userID := q.userOrder[q.nextUser]
		pending := q.queuedByUser[userID]
		if len(pending) == 0 {
			if q.runningByUser[userID] == 0 {
				q.removeUserAt(q.nextUser)
				continue
			}
			q.nextUser = (q.nextUser + 1) % len(q.userOrder)
			checked++
			continue
		}
		if q.runningByUser[userID] >= q.policy.PerUserRunningLimit {
			q.nextUser = (q.nextUser + 1) % len(q.userOrder)
			checked++
			continue
		}
		build := pending[0]
		q.queuedByUser[userID] = pending[1:]
		q.removeQueuedBuildLocked(build.ID)
		q.runningByUser[userID]++
		q.runningBuilds[build.ID] = userID
		q.nextUser = (q.nextUser + 1) % len(q.userOrder)
		return build
	}
	return nil
}

func (q *BuildQueue) removeUserAt(index int) {
	userID := q.userOrder[index]
	delete(q.queuedByUser, userID)
	q.userOrder = append(q.userOrder[:index], q.userOrder[index+1:]...)
	if index < q.nextUser {
		q.nextUser--
	}
	if len(q.userOrder) == 0 || q.nextUser >= len(q.userOrder) {
		q.nextUser = 0
	}
}

func (q *BuildQueue) removeQueuedBuildLocked(buildID int) {
	for i, build := range q.builds {
		if build.ID == buildID {
			q.builds = append(q.builds[:i], q.builds[i+1:]...)
			return
		}
	}
}

func (q *BuildQueue) releaseBuild(buildID int) {
	q.mu.Lock()
	userID, ok := q.runningBuilds[buildID]
	if ok {
		delete(q.runningBuilds, buildID)
		if q.runningByUser[userID] > 1 {
			q.runningByUser[userID]--
		} else {
			delete(q.runningByUser, userID)
			if len(q.queuedByUser[userID]) == 0 {
				for index, current := range q.userOrder {
					if current == userID {
						q.removeUserAt(index)
						break
					}
				}
			}
		}
	}
	q.mu.Unlock()
	if ok {
		q.signalReady()
	}
}

func (q *BuildQueue) processBuild(ctx context.Context, workerID int, build *builds.Build) {
	defer q.releaseBuild(build.ID)
	defer func() {
		if recovered := recover(); recovered != nil {
			_ = recovered
			log.Printf("Build #%d panicked during execution", build.BuildNumber)
			if q.buildSvc == nil {
				return
			}
			completeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := q.buildSvc.CompleteWithReason(completeCtx, build.ID, builds.StatusFailed, ""); err != nil {
				log.Printf("Failed to mark panicked build as failed: %v", err)
			}
		}
	}()
	buildCtx, cancel := context.WithCancel(ctx)
	q.mu.Lock()
	q.activeCancels[build.ID] = cancel
	q.mu.Unlock()
	defer func() {
		cancel()
		q.mu.Lock()
		delete(q.activeCancels, build.ID)
		q.mu.Unlock()
	}()
	log.Printf("Worker %d processing build #%d for project %d", workerID, build.BuildNumber, build.ProjectID)
	if err := q.buildSvc.Start(buildCtx, build.ID); err != nil {
		log.Printf("Failed to mark build as started: %v", err)
		return
	}
	var err error
	if q.executor == nil {
		err = errors.New("build execution is unavailable")
	} else {
		err = q.executor.Execute(buildCtx, build)
	}
	if err != nil {
		log.Printf("Build #%d failed: %v", build.BuildNumber, err)
		failureReason := ""
		if errors.Is(err, builds.ErrDiskLimit) {
			failureReason = builds.FailureReasonDiskLimit
		} else if errors.Is(err, builds.ErrBuildToolsUnavailable) {
			failureReason = builds.FailureReasonBuildToolsUnavailable
		}
		completeCtx, completeCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer completeCancel()
		if err := q.buildSvc.CompleteWithReason(completeCtx, build.ID, builds.StatusFailed, failureReason); err != nil {
			log.Printf("Failed to mark build as failed: %v", err)
		}
	} else {
		log.Printf("Build #%d completed successfully", build.BuildNumber)
		completeCtx, completeCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer completeCancel()
		if err := q.buildSvc.Complete(completeCtx, build.ID, builds.StatusSuccess); err != nil {
			log.Printf("Failed to mark build as complete: %v", err)
		}
	}
}

// CancelBuild cancels a queued or executing build and propagates cancellation
// to the executor context when a worker is running it.
func (q *BuildQueue) CancelBuild(ctx context.Context, buildID int) error {
	q.removeFromQueue(buildID)
	if err := q.buildSvc.Cancel(ctx, buildID); err != nil {
		return err
	}
	q.mu.RLock()
	cancel := q.activeCancels[buildID]
	q.mu.RUnlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

// CancelProject stops every queued or executing build before project data is
// removed, then waits for executing workers to release their resources.
func (q *BuildQueue) CancelProject(ctx context.Context, projectID int) error {
	projectBuilds, err := q.buildSvc.ListByProject(ctx, projectID, 0)
	if err != nil {
		return fmt.Errorf("list project builds for cancellation: %w", err)
	}
	active := make(map[int]struct{})
	for _, build := range projectBuilds {
		if !build.IsRunning() {
			continue
		}
		active[build.ID] = struct{}{}
		if err := q.CancelBuild(ctx, build.ID); err != nil {
			if errors.Is(err, builds.ErrCannotCancelBuild) {
				current, getErr := q.buildSvc.GetByID(ctx, build.ID)
				if getErr == nil && !current.IsRunning() {
					continue
				}
			}
			return fmt.Errorf("cancel project build %d: %w", build.ID, err)
		}
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		q.mu.RLock()
		stillRunning := false
		for buildID := range active {
			if _, ok := q.runningBuilds[buildID]; ok {
				stillRunning = true
				break
			}
		}
		q.mu.RUnlock()
		if !stillRunning {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// removeFromQueue removes a build from the queue list and owner-specific queue.
func (q *BuildQueue) removeFromQueue(buildID int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for userID, pending := range q.queuedByUser {
		for index, build := range pending {
			if build.ID == buildID {
				q.queuedByUser[userID] = append(pending[:index], pending[index+1:]...)
				q.removeQueuedBuildLocked(buildID)
				if len(q.queuedByUser[userID]) == 0 && q.runningByUser[userID] == 0 {
					for orderIndex, current := range q.userOrder {
						if current == userID {
							q.removeUserAt(orderIndex)
							break
						}
					}
				}
				return
			}
		}
	}
}

func (q *BuildQueue) monitor(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-q.stopChan:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			q.checkQueuedBuilds(ctx)
		}
	}
}

func (q *BuildQueue) checkQueuedBuilds(ctx context.Context) {
	queuedBuilds, err := q.buildSvc.ListQueued(ctx)
	if err != nil {
		log.Printf("Failed to list queued builds: %v", err)
		return
	}
	for _, build := range queuedBuilds {
		if !q.isInQueue(build.ID) {
			if err := q.EnqueueContext(ctx, build); err != nil {
				log.Printf("Failed to enqueue build #%d: %v", build.BuildNumber, err)
			}
		}
	}
}

func (q *BuildQueue) isInQueue(buildID int) bool {
	q.mu.RLock()
	defer q.mu.RUnlock()
	for _, build := range q.builds {
		if build.ID == buildID {
			return true
		}
	}
	return false
}

func (q *BuildQueue) isQueuedOrRunningLocked(buildID int) bool {
	if _, exists := q.runningBuilds[buildID]; exists {
		return true
	}
	for _, queued := range q.builds {
		if queued.ID == buildID {
			return true
		}
	}
	return false
}

// GetQueueLength returns the current queue length.
func (q *BuildQueue) GetQueueLength() int {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return len(q.builds)
}

// GetQueuedBuilds returns a copy of all builds currently waiting to run.
func (q *BuildQueue) GetQueuedBuilds() []*builds.Build {
	q.mu.RLock()
	defer q.mu.RUnlock()
	result := make([]*builds.Build, len(q.builds))
	copy(result, q.builds)
	return result
}
