package task

import (
	"testing"

	"ratchet/internal/core/vuln"
)

func newStore(t *testing.T) *FileStore {
	t.Helper()
	s, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	return s
}

func TestSaveAndGetRoundTrip(t *testing.T) {
	s := newStore(t)
	task := &Task{ID: "scn_1", Type: TypeScan, State: StateQueued, RepoDir: "/repo"}
	task.Log("info", "test", "hello")

	if err := s.Save(task); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := s.Get("scn_1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.RepoDir != "/repo" || len(got.Logs) != 1 {
		t.Fatalf("round trip lost data: %+v", got)
	}
}

func TestGetUnknownReturnsNotFound(t *testing.T) {
	s := newStore(t)
	if _, err := s.Get("nope"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestGetRejectsPathTraversal(t *testing.T) {
	s := newStore(t)
	if _, err := s.Get("../escape"); err == nil {
		t.Fatal("task id with separators must be rejected")
	}
}

func TestBaselineRoundTrip(t *testing.T) {
	s := newStore(t)
	findings := []vuln.Finding{{VulnID: "abc", ContentFP: "fp", Status: vuln.StatusNew}}

	if err := s.SaveBaseline("/repo/a", findings); err != nil {
		t.Fatalf("save baseline: %v", err)
	}
	got, err := s.LoadBaseline("/repo/a")
	if err != nil {
		t.Fatalf("load baseline: %v", err)
	}
	if len(got) != 1 || got[0].VulnID != "abc" {
		t.Fatalf("baseline round trip failed: %+v", got)
	}
}

func TestLoadMissingBaselineIsEmpty(t *testing.T) {
	s := newStore(t)
	got, err := s.LoadBaseline("/repo/none")
	if err != nil || got != nil {
		t.Fatalf("missing baseline should be empty, got %v %v", got, err)
	}
}

func TestTerminalStates(t *testing.T) {
	for _, st := range []State{StateCompleted, StatePartial, StateFailed, StateSkipped, StateNeedHuman, StateCancelled} {
		if !st.Terminal() {
			t.Errorf("%s should be terminal", st)
		}
	}
	for _, st := range []State{StateQueued, StateScoping, StateScanning, StateAggregating, StateEditing} {
		if st.Terminal() {
			t.Errorf("%s should not be terminal", st)
		}
	}
}

func TestFailIsIdempotent(t *testing.T) {
	task := &Task{State: StateScanning}
	task.Fail(CodeEngineUnavail, "first")
	task.Fail(CodeInternal, "second")
	if task.ErrorCode != CodeEngineUnavail {
		t.Fatalf("second failure overwrote the real cause: %s", task.ErrorCode)
	}
}
