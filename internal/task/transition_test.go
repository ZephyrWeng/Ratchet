package task

import "testing"

func TestScanHappyPathTransitions(t *testing.T) {
	tk := &Task{ID: "x", State: StateQueued}
	for _, to := range []State{StateScoping, StateScanning, StateAggregating, StateCompleted} {
		if err := tk.Transition(to); err != nil {
			t.Fatalf("queued -> %s should be allowed: %v", to, err)
		}
	}
	if tk.State != StateCompleted {
		t.Fatalf("state = %s", tk.State)
	}
}

func TestFixHappyPathTransitions(t *testing.T) {
	tk := &Task{ID: "x", State: StateQueued}
	for _, to := range []State{StatePreparing, StateEditing, StateVerifying, StateRescanning, StateCommitting, StateCompleted} {
		if err := tk.Transition(to); err != nil {
			t.Fatalf("%s rejected: %v", to, err)
		}
	}
}

func TestRetryLoopIsAllowed(t *testing.T) {
	tk := &Task{ID: "x", State: StateQueued}
	must := func(to State) {
		t.Helper()
		if err := tk.Transition(to); err != nil {
			t.Fatalf("%s rejected: %v", to, err)
		}
	}
	must(StatePreparing)
	must(StateEditing)
	must(StateVerifying)
	must(StateEditing) // verify failed, try again
	must(StateVerifying)
	must(StateRescanning)
	must(StateEditing) // rescan failed, try again
}

func TestSkippedScanTransition(t *testing.T) {
	tk := &Task{ID: "x", State: StateQueued}
	if err := tk.Transition(StateScoping); err != nil {
		t.Fatal(err)
	}
	if err := tk.Transition(StateSkipped); err != nil {
		t.Fatalf("scoping -> skipped should be allowed: %v", err)
	}
}

func TestIllegalJumpIsRejected(t *testing.T) {
	tk := &Task{ID: "x", State: StateQueued}
	if err := tk.Transition(StateCompleted); err == nil {
		t.Fatal("queued -> completed must be rejected: the work never ran")
	}
	if tk.State != StateQueued {
		t.Errorf("rejected transition changed state to %s", tk.State)
	}
}

func TestTerminalStatesAreImmutable(t *testing.T) {
	for _, terminal := range []State{StateCompleted, StatePartial, StateFailed, StateSkipped, StateNeedHuman, StateCancelled} {
		tk := &Task{ID: "x", State: terminal}
		if err := tk.Transition(StateScanning); err == nil {
			t.Errorf("%s must be immutable", terminal)
		}
		if tk.State != terminal {
			t.Errorf("%s was overwritten by %s", terminal, tk.State)
		}
	}
}

func TestFailWorksFromEveryNonTerminalState(t *testing.T) {
	states := []State{
		StateQueued, StateScoping, StateScanning, StateAggregating,
		StatePreparing, StateEditing, StateVerifying, StateRescanning, StateCommitting,
	}
	for _, from := range states {
		tk := &Task{ID: "x", State: from}
		tk.Fail(CodeInternal, "boom")
		if tk.State != StateFailed {
			t.Errorf("%s -> failed was refused (state=%s)", from, tk.State)
		}
	}
}

func TestEmptyStateIsTreatedAsQueued(t *testing.T) {
	tk := &Task{ID: "x"}
	if err := tk.Transition(StateScoping); err != nil {
		t.Fatalf("unstarted task should behave like queued: %v", err)
	}
}

func TestReenteringSameStateIsANoOp(t *testing.T) {
	tk := &Task{ID: "x", State: StateEditing}
	if err := tk.Transition(StateEditing); err != nil {
		t.Fatalf("idempotent transition rejected: %v", err)
	}
}
