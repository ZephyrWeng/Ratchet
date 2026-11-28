package task

import (
	"context"
	"errors"
	"time"
)

// ErrNoTask means the queue is empty right now; the worker should back off and
// ask again rather than treat it as a failure.
var ErrNoTask = errors.New("no task available")

// Queue hands runnable task ids to workers. The interface exists so the same
// manager serves a single process (in-memory) and several replicas (Postgres
// with SKIP LOCKED), without the manager knowing which.
type Queue interface {
	Enqueue(ctx context.Context, id string) error
	// Claim returns a task id this worker now owns. Ownership is a lease: if the
	// worker dies, the lease expires and another replica picks the task up.
	Claim(ctx context.Context, worker string) (string, error)
	// Release drops ownership after the run finished.
	Release(ctx context.Context, id string) error
	// Heartbeat extends the lease of a long-running task.
	Heartbeat(ctx context.Context, id, worker string) error
}

// MemoryQueue is the single-process implementation. It carries no lease, so
// interrupted work is recovered by Manager.Recover at startup instead.
type MemoryQueue struct {
	ch chan string
}

func NewMemoryQueue(size int) *MemoryQueue {
	if size <= 0 {
		size = 256
	}
	return &MemoryQueue{ch: make(chan string, size)}
}

func (q *MemoryQueue) Enqueue(ctx context.Context, id string) error {
	select {
	case q.ch <- id:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (q *MemoryQueue) Claim(_ context.Context, _ string) (string, error) {
	select {
	case id := <-q.ch:
		return id, nil
	default:
		return "", ErrNoTask
	}
}

func (q *MemoryQueue) Release(context.Context, string) error { return nil }

func (q *MemoryQueue) Heartbeat(context.Context, string, string) error { return nil }

// pollInterval is how long a worker waits before asking an empty queue again.
const pollInterval = 150 * time.Millisecond
