package task

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Handler executes one task. It owns the state transitions inside the run; the
// manager only guarantees that the terminal state is written and persisted.
type Handler func(ctx context.Context, t *Task) error

// ResumeValidator re-derives what a task examines and compares it with the
// recorded identity. Returning task.ErrIdentityMismatch lets callers map the
// failure onto RESUME_IDENTITY_MISMATCH.
type ResumeValidator func(ctx context.Context, t *Task) error

const (
	// leaseWindow must exceed the longest expected task, or a healthy run gets
	// stolen mid-flight. Heartbeats extend it for anything longer.
	leaseWindow = 5 * time.Minute
)

// heartbeatPeriod is a variable so tests can shorten it; production keeps one
// minute, well inside the lease.
var heartbeatPeriod = 60 * time.Second

// Manager owns the async half of the API: submit returns a task id immediately,
// work happens on a bounded pool, and every transition is persisted before it
// is observable. A crashed process leaves a readable task, never a silent one.
type Manager struct {
	store    Store
	queue    Queue
	handlers map[Type]Handler

	mu         sync.RWMutex
	cancel     map[string]context.CancelFunc
	validators map[Type]ResumeValidator
}

func NewManager(store Store, queueSize int) *Manager {
	return &Manager{
		store:      store,
		queue:      NewMemoryQueue(queueSize),
		handlers:   map[Type]Handler{},
		cancel:     map[string]context.CancelFunc{},
		validators: map[Type]ResumeValidator{},
	}
}

// SetQueue swaps the in-memory queue for a shared one (Postgres). Call it before
// Run; the manager does not care which implementation it gets.
func (m *Manager) SetQueue(q Queue) {
	if q != nil {
		m.queue = q
	}
}

func (m *Manager) Register(t Type, h Handler) {
	m.handlers[t] = h
}

func (m *Manager) RegisterResumeValidator(t Type, fn ResumeValidator) {
	m.validators[t] = fn
}

// Submit persists the task and enqueues it. Persistence comes first so a task
// returned to the caller always exists in the store.
func (m *Manager) Submit(t *Task) error {
	if t.ID == "" {
		t.ID = NewID(string(t.Type))
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	t.State = StateQueued
	t.Progress = 0
	if err := m.store.Save(t); err != nil {
		return err
	}
	return m.queue.Enqueue(context.Background(), t.ID)
}

// Run blocks until ctx is cancelled, serving the queue with the given number of
// workers.
func (m *Manager) Run(ctx context.Context, workers int) {
	if workers <= 0 {
		workers = 1
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.worker(ctx, NewID("w"))
		}()
	}
	wg.Wait()
}

func (m *Manager) worker(ctx context.Context, workerID string) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		id, err := m.queue.Claim(ctx, workerID)
		switch {
		case err == nil:
			m.execute(ctx, id, workerID)
			_ = m.queue.Release(context.WithoutCancel(ctx), id)
		case errors.Is(err, ErrNoTask):
			select {
			case <-time.After(pollInterval):
			case <-ctx.Done():
				return
			}
		default:
			if ctx.Err() != nil {
				return
			}
			// A failing queue must not spin: back off and keep the worker alive.
			select {
			case <-time.After(time.Second):
			case <-ctx.Done():
				return
			}
		}
	}
}

func (m *Manager) execute(ctx context.Context, id, workerID string) {
	t, err := m.store.Get(id)
	if err != nil {
		return
	}

	// A shared queue can hand back a task interrupted on another replica; restart
	// it from the beginning rather than continuing a half-written phase.
	if t.State != StateQueued && !t.State.Terminal() {
		t.Log("warn", "recover", "restarting an interrupted run (was "+string(t.State)+")")
		t.State = StateQueued
	}

	runCtx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	m.cancel[id] = cancel
	m.mu.Unlock()
	defer func() {
		cancel()
		m.mu.Lock()
		delete(m.cancel, id)
		m.mu.Unlock()
	}()

	now := time.Now().UTC()
	t.StartedAt = &now
	if err := m.store.Save(t); err != nil {
		return
	}

	stopHeartbeat := m.startHeartbeat(runCtx, id, workerID)
	defer stopHeartbeat()

	h, ok := m.handlers[t.Type]
	if !ok {
		t.Fail(CodeInternal, "no handler registered for task type "+string(t.Type))
		m.store.Save(t)
		return
	}

	if err := h(runCtx, t); err != nil && !t.State.Terminal() {
		t.Fail(CodeInternal, err.Error())
	}
	if !t.State.Terminal() {
		// A handler that returns without deciding the outcome is a bug, not a
		// success: silently marking it completed would hide the missing verdict.
		t.Fail(CodeInternal, "handler returned without a terminal state")
	}
	t.Progress = 100
	fin := time.Now().UTC()
	t.FinishedAt = &fin
	m.store.Save(t)
}

// startHeartbeat keeps the lease alive while a task runs. Without it a long scan
// would be re-claimed by another replica halfway through.
func (m *Manager) startHeartbeat(ctx context.Context, id, workerID string) func() {
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(heartbeatPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = m.queue.Heartbeat(context.WithoutCancel(ctx), id, workerID)
			}
		}
	}()
	return func() { close(done) }
}

// Recover re-enqueues work that was in flight when a single-process deployment
// stopped. Shared-queue deployments do not need it: the lease expires and any
// replica can claim the task again.
//
// A fix interrupted while committing is not re-run: it may already have pushed a
// branch, and repeating that is worse than asking a human to look.
func (m *Manager) Recover(ctx context.Context) (int, error) {
	list, err := m.store.List()
	if err != nil {
		return 0, err
	}

	recovered := 0
	for _, t := range list {
		if t.State.Terminal() {
			continue
		}
		previous := t.State

		if t.Type == TypeFix && t.State == StateCommitting {
			t.Fail(CodeInternal, "interrupted while committing; check the branch before retrying")
			if err := m.store.Save(t); err != nil {
				return recovered, err
			}
			continue
		}

		// A fix interrupted while verifying or rescanning has already edited the
		// sandbox. Re-running the verification can be the most expensive thing
		// the service does (WebGoat's suite on a small host took the machine
		// down), and retrying it automatically turns one crash into a loop.
		// Someone has to look before it runs again.
		if t.Type == TypeFix && (t.State == StateVerifying || t.State == StateRescanning) {
			reason := "interrupted during " + string(t.State) + "; check the workspace and re-run manually"
			if t.Result == nil {
				t.Result = &FixResult{}
			}
			t.Result.Reason = reason
			t.Log("warn", "recover", reason)
			if err := t.Transition(StateNeedHuman); err != nil {
				t.Fail(CodeInternal, reason)
			}
			if err := m.store.Save(t); err != nil {
				return recovered, err
			}
			continue
		}

		t.State = StateQueued
		t.Log("warn", "recover", "requeued after restart (was "+string(previous)+")")
		if err := m.store.Save(t); err != nil {
			return recovered, err
		}
		if err := m.queue.Enqueue(ctx, t.ID); err != nil {
			return recovered, err
		}
		recovered++
	}
	return recovered, nil
}

// prepareResume validates identity then resets the task to queued. The reset is
// a deliberate bypass of the state machine: resume is not a forward transition,
// and it is allowed only after the validator confirms the input is unchanged.
func (m *Manager) prepareResume(ctx context.Context, id string) error {
	t, err := m.store.Get(id)
	if err != nil {
		return err
	}

	if fn := m.validators[t.Type]; fn != nil {
		if err := fn(ctx, t); err != nil {
			return err
		}
	}

	t.State = StateQueued
	t.ErrorCode = ""
	t.ErrorMsg = ""
	t.Result = nil
	t.FinishedAt = nil
	t.Progress = 0
	t.Log("info", "resume", "requeued")
	return m.store.Save(t)
}

// Resume re-queues a task on a running manager.
func (m *Manager) Resume(ctx context.Context, id string) error {
	if err := m.prepareResume(ctx, id); err != nil {
		return err
	}
	return m.queue.Enqueue(ctx, id)
}

// ResumeSync is the CLI path: the process does not outlive the call, so the task
// is executed inline instead of being handed to a worker that will never run.
func (m *Manager) ResumeSync(ctx context.Context, id string) error {
	if err := m.prepareResume(ctx, id); err != nil {
		return err
	}
	m.execute(ctx, id, "cli")
	return nil
}

// Cancel asks a running task to stop. It is advisory: the handler must honour
// its context, which the scan pipeline does between engine calls.
func (m *Manager) Cancel(id string) bool {
	m.mu.RLock()
	cancel, ok := m.cancel[id]
	m.mu.RUnlock()
	if ok {
		cancel()
	}
	return ok
}

// Get returns the current task state.
func (m *Manager) Get(id string) (*Task, error) { return m.store.Get(id) }

// List returns tasks, newest first.
func (m *Manager) List() ([]*Task, error) { return m.store.List() }

// leaseWindow is referenced by queue implementations that need the same number.
func LeaseWindow() time.Duration { return leaseWindow }
