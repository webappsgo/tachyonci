package notification

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

var contactWebhookRetryDelays = [...]time.Duration{
	time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	time.Hour,
	6 * time.Hour,
	24 * time.Hour,
}

type ContactWebhookRetry struct {
	Transport         string
	Endpoint          string
	Secret            string
	Event             ContactWebhookEvent
	Client            *http.Client
	InitialRetryAfter time.Duration
}

type ContactWebhookRetryQueue struct {
	ctx       context.Context
	cancel    context.CancelFunc
	pending   chan struct{}
	workers   chan struct{}
	onFailure func(ContactWebhookRetry)
	delays    []time.Duration
	mu        sync.Mutex
	closed    bool
	wait      sync.WaitGroup
}

func NewContactWebhookRetryQueue(ctx context.Context, capacity, concurrency int, onFailure func(ContactWebhookRetry)) *ContactWebhookRetryQueue {
	if capacity < 1 {
		capacity = 1
	}
	if concurrency < 1 {
		concurrency = 1
	}
	if ctx == nil {
		ctx = context.Background()
	}
	queueCtx, cancel := context.WithCancel(ctx)
	return &ContactWebhookRetryQueue{
		ctx: queueCtx, cancel: cancel, pending: make(chan struct{}, capacity),
		workers: make(chan struct{}, concurrency), onFailure: onFailure,
		delays: append([]time.Duration(nil), contactWebhookRetryDelays[:]...),
	}
}

func (queue *ContactWebhookRetryQueue) Pending() int {
	if queue == nil {
		return 0
	}
	return len(queue.pending)
}

func (queue *ContactWebhookRetryQueue) Enqueue(job ContactWebhookRetry) bool {
	if queue == nil || job.Event.DeliveryID == "" {
		return false
	}
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if queue.closed {
		return false
	}
	select {
	case queue.pending <- struct{}{}:
	default:
		return false
	}
	queue.wait.Add(1)
	go queue.run(job)
	return true
}

func (queue *ContactWebhookRetryQueue) run(job ContactWebhookRetry) {
	defer queue.wait.Done()
	defer func() { <-queue.pending }()
	retryAfter := job.InitialRetryAfter
	for retryIndex, scheduledDelay := range queue.delays {
		delay := scheduledDelay
		if retryAfter > delay {
			delay = retryAfter
		}
		if err := waitContactWebhookRetry(queue.ctx, delay); err != nil {
			return
		}
		select {
		case queue.workers <- struct{}{}:
		case <-queue.ctx.Done():
			return
		}
		err := SendContactWebhook(queue.ctx, job.Transport, job.Endpoint, job.Secret, job.Event, job.Client)
		<-queue.workers
		if err == nil {
			return
		}
		var deliveryErr *ContactWebhookDeliveryError
		if !errors.As(err, &deliveryErr) || !deliveryErr.Retryable {
			if queue.ctx.Err() == nil {
				queue.fail(job)
			}
			return
		}
		if retryIndex == len(queue.delays)-1 {
			queue.fail(job)
			return
		}
		retryAfter = deliveryErr.RetryAfter
	}
}

func (queue *ContactWebhookRetryQueue) fail(job ContactWebhookRetry) {
	if queue.onFailure != nil {
		queue.onFailure(job)
	}
}

func (queue *ContactWebhookRetryQueue) Close() {
	if queue == nil {
		return
	}
	queue.mu.Lock()
	if !queue.closed {
		queue.closed = true
		queue.cancel()
	}
	queue.mu.Unlock()
	queue.wait.Wait()
}

func waitContactWebhookRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
