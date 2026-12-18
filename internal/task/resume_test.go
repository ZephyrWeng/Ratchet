package task

import (
	"context"
	"errors"
	"testing"
)

func TestInputIdentityIsStable(t *testing.T) {
	a := InputIdentity("/repo/x", "base1", "head1", []string{"b", "a"}, []string{".java"})
	b := InputIdentity("/repo/x", "base1", "head1", []string{"a", "b"}, []string{".java"})
	if a != b {
		t.Fatalf("engine order must not change identity: %s != %s", a, b)
	}
}

func TestInputIdentityNormalizesPath(t *testing.T) {
	a := InputIdentity("/repo/x/", "", "head", nil, nil)
	b := InputIdentity(`/repo\x`, "", "head", nil, nil)
	if a != b {
		t.Fatalf("equivalent paths must hash the same: %s != %s", a, b)
	}
}

func TestInputIdentityChangesWithEveryInput(t *testing.T) {
	base := InputIdentity("/repo", "b", "h", []string{"e"}, []string{".java"})
	cases := map[string]string{
		"repo":    InputIdentity("/repo2", "b", "h", []string{"e"}, []string{".java"}),
		"base":    InputIdentity("/repo", "b2", "h", []string{"e"}, []string{".java"}),
		"head":    InputIdentity("/repo", "b", "h2", []string{"e"}, []string{".java"}),
		"engines": InputIdentity("/repo", "b", "h", []string{"e", "f"}, []string{".java"}),
		"scope":   InputIdentity("/repo", "b", "h", []string{"e"}, []string{".java", ".kt"}),
	}
	for name, got := range cases {
		if got == base {
			t.Errorf("changing %s must change the identity", name)
		}
	}
}

func TestFixIdentityCoversRefAndVulnerability(t *testing.T) {
	a := FixIdentity("/repo", "sha1", "v1")
	if a != FixIdentity("/repo/", "sha1", "v1") {
		t.Error("path normalization missing")
	}
	if a == FixIdentity("/repo", "sha2", "v1") {
		t.Error("ref must be part of the identity")
	}
	if a == FixIdentity("/repo", "sha1", "v2") {
		t.Error("target vulnerability must be part of the identity")
	}
}

type recordHandler struct {
	calls int
	state State
}

func (h *recordHandler) handle(_ context.Context, t *Task) error {
	h.calls++
	// Walk a legal path: the state machine rejects a jump straight to a terminal
	// state, which is exactly what the manager test should exercise.
	for _, s := range []State{StateScoping, StateScanning, StateAggregating, StateCompleted} {
		if err := t.Transition(s); err != nil {
			return err
		}
	}
	return nil
}

func TestRecoverRequeuesInterruptedWork(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// One queued, one mid-scan, one finished, one interrupted while committing.
	tasks := []*Task{
		{ID: "queued", Type: TypeScan, State: StateQueued},
		{ID: "scanning", Type: TypeScan, State: StateScanning},
		{ID: "done", Type: TypeScan, State: StateCompleted},
		{ID: "committing", Type: TypeFix, State: StateCommitting},
		{ID: "verifying", Type: TypeFix, State: StateVerifying},
		{ID: "rescanning", Type: TypeFix, State: StateRescanning},
	}
	for _, tk := range tasks {
		if err := store.Save(tk); err != nil {
			t.Fatal(err)
		}
	}

	m := NewManager(store, 8)
	recovered, err := m.Recover(context.Background())
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if recovered != 2 {
		t.Fatalf("recovered = %d, want 2 (queued + scanning)", recovered)
	}

	done, _ := store.Get("done")
	if done.State != StateCompleted {
		t.Errorf("terminal task was touched: %s", done.State)
	}

	committing, _ := store.Get("committing")
	if committing.State != StateFailed {
		t.Errorf("interrupted commit must not be retried blindly, got %s", committing.State)
	}
	if committing.ErrorCode != CodeInternal {
		t.Errorf("error code = %s", committing.ErrorCode)
	}

	for _, id := range []string{"verifying", "rescanning"} {
		tk, _ := store.Get(id)
		if tk.State != StateNeedHuman {
			t.Errorf("%s: state = %s, want need_human (must not be re-run automatically)", id, tk.State)
		}
		if tk.Result == nil || tk.Result.Reason == "" {
			t.Errorf("%s: no reason recorded for the interruption", id)
		}
	}
}

func TestResumeSyncRunsTheTaskAgain(t *testing.T) {
	store, _ := NewFileStore(t.TempDir())
	failed := &Task{ID: "t1", Type: TypeScan, State: StateFailed, InputIdentity: "abc"}
	if err := store.Save(failed); err != nil {
		t.Fatal(err)
	}

	h := &recordHandler{state: StateCompleted}
	m := NewManager(store, 4)
	m.Register(TypeScan, h.handle)
	m.RegisterResumeValidator(TypeScan, func(context.Context, *Task) error { return nil })

	if err := m.ResumeSync(context.Background(), "t1"); err != nil {
		t.Fatalf("resume: %v", err)
	}

	got, _ := store.Get("t1")
	if h.calls != 1 {
		t.Errorf("handler ran %d time(s), want 1", h.calls)
	}
	if got.State != StateCompleted {
		t.Errorf("state = %s", got.State)
	}
	if got.ErrorCode != "" {
		t.Errorf("stale error code survived the resume: %s", got.ErrorCode)
	}
}

func TestResumeRefusesWhenIdentityMoved(t *testing.T) {
	store, _ := NewFileStore(t.TempDir())
	original := &Task{ID: "t1", Type: TypeScan, State: StatePartial, InputIdentity: "abc"}
	if err := store.Save(original); err != nil {
		t.Fatal(err)
	}

	h := &recordHandler{state: StateCompleted}
	m := NewManager(store, 4)
	m.Register(TypeScan, h.handle)
	m.RegisterResumeValidator(TypeScan, func(context.Context, *Task) error {
		return ErrIdentityMismatch
	})

	err := m.ResumeSync(context.Background(), "t1")
	if !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("expected identity mismatch, got %v", err)
	}
	if h.calls != 0 {
		t.Error("the handler must not run when the input moved")
	}

	got, _ := store.Get("t1")
	if got.State != StatePartial {
		t.Errorf("a refused resume must leave the task untouched, got %s", got.State)
	}
}

func TestResumeUnknownTaskFails(t *testing.T) {
	store, _ := NewFileStore(t.TempDir())
	m := NewManager(store, 2)
	if err := m.ResumeSync(context.Background(), "nope"); err == nil {
		t.Fatal("unknown task must fail")
	}
}
