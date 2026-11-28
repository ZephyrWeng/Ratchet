package task

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeQueue struct {
	mu         sync.Mutex
	pending    []string
	claimed    map[string]string
	heartbeats int
	released   int
}

func newFakeQueue() *fakeQueue {
	return &fakeQueue{claimed: map[string]string{}}
}

func (q *fakeQueue) Enqueue(_ context.Context, id string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pending = append(q.pending, id)
	return nil
}

func (q *fakeQueue) Claim(_ context.Context, worker string) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.pending) == 0 {
		return "", ErrNoTask
	}
	id := q.pending[0]
	q.pending = q.pending[1:]
	q.claimed[id] = worker
	return id, nil
}

func (q *fakeQueue) Release(_ context.Context, id string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.claimed, id)
	q.released++
	return nil
}

func (q *fakeQueue) Heartbeat(_ context.Context, _, _ string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.heartbeats++
	return nil
}

func (q *fakeQueue) claimedNow() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.claimed)
}

// countingHandler records how many times each task id ran.
type countingHandler struct {
	mu    sync.Mutex
	seen  map[string]int
	delay time.Duration
}

func (h *countingHandler) handle(_ context.Context, t *Task) error {
	if h.delay > 0 {
		time.Sleep(h.delay)
	}
	h.mu.Lock()
	h.seen[t.ID]++
	h.mu.Unlock()
	for _, s := range []State{StateScoping, StateScanning, StateAggregating, StateCompleted} {
		if err := t.Transition(s); err != nil {
			return err
		}
	}
	return nil
}

func (h *countingHandler) count(id string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.seen[id]
}

func TestTwoManagersShareOneQueueWithoutDoubleRunning(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	queue := newFakeQueue()
	handler := &countingHandler{seen: map[string]int{}, delay: 2 * time.Millisecond}

	// Two managers model two replicas: same store, same shared queue.
	var managers []*Manager
	for i := 0; i < 2; i++ {
		m := NewManager(store, 4)
		m.SetQueue(queue)
		m.Register(TypeScan, handler.handle)
		managers = append(managers, m)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var submitted []string
	for i := 0; i < 6; i++ {
		tk := &Task{Type: TypeScan, RepoDir: "/repo", HeadRef: "HEAD"}
		if err := managers[0].Submit(tk); err != nil {
			t.Fatalf("submit: %v", err)
		}
		submitted = append(submitted, tk.ID)
	}

	var wg sync.WaitGroup
	for _, m := range managers {
		wg.Add(1)
		go func(m *Manager) {
			defer wg.Done()
			m.Run(ctx, 1)
		}(m)
	}

	waitAllTerminal(t, store, submitted)
	cancel()
	wg.Wait()

	for _, id := range submitted {
		if got := handler.count(id); got != 1 {
			t.Errorf("task %s ran %d time(s); a shared queue must hand each task out once", id, got)
		}
	}
	if queue.claimedNow() != 0 {
		t.Errorf("leases were not released: %d still claimed", queue.claimedNow())
	}
}

func TestHeartbeatKeepsALeaseAlive(t *testing.T) {
	old := heartbeatPeriod
	heartbeatPeriod = 5 * time.Millisecond
	defer func() { heartbeatPeriod = old }()

	store, _ := NewFileStore(t.TempDir())
	queue := newFakeQueue()
	handler := &countingHandler{seen: map[string]int{}, delay: 40 * time.Millisecond}

	m := NewManager(store, 4)
	m.SetQueue(queue)
	m.Register(TypeScan, handler.handle)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx, 1)

	tk := &Task{Type: TypeScan, RepoDir: "/repo", HeadRef: "HEAD"}
	if err := m.Submit(tk); err != nil {
		t.Fatal(err)
	}
	waitAllTerminal(t, store, []string{tk.ID})
	cancel()

	if queue.heartbeats == 0 {
		t.Fatal("a run longer than the lease must renew it")
	}
}

func TestInterruptedTaskIsRestartedNotResumed(t *testing.T) {
	store, _ := NewFileStore(t.TempDir())
	queue := newFakeQueue()
	handler := &countingHandler{seen: map[string]int{}}

	// A task left mid-scan by another replica comes back with a non-queued state.
	stale := &Task{ID: "stale", Type: TypeScan, State: StateScanning, RepoDir: "/repo"}
	if err := store.Save(stale); err != nil {
		t.Fatal(err)
	}

	m := NewManager(store, 4)
	m.SetQueue(queue)
	m.Register(TypeScan, handler.handle)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx, 1)

	if err := queue.Enqueue(ctx, "stale"); err != nil {
		t.Fatal(err)
	}
	waitAllTerminal(t, store, []string{"stale"})
	cancel()

	got, _ := store.Get("stale")
	if got.State != StateCompleted {
		t.Fatalf("state = %s", got.State)
	}
	if !hasLog(got, "restarting an interrupted run") {
		t.Error("the restart must be recorded in the audit log")
	}
}

func waitAllTerminal(t *testing.T, store Store, ids []string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		done := 0
		for _, id := range ids {
			if tk, err := store.Get(id); err == nil && tk.State.Terminal() {
				done++
			}
		}
		if done == len(ids) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d task(s)", len(ids))
}

func hasLog(t *Task, substr string) bool {
	for _, l := range t.Logs {
		if strings.Contains(l.Message, substr) {
			return true
		}
	}
	return false
}
