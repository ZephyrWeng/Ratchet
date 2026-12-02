package scan

import (
	"context"
	"errors"
	"strings"
	"testing"

	"ratchet/internal/core/coverage"
	"ratchet/internal/core/scope"
	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
	"ratchet/internal/engine/mock"
	"ratchet/internal/task"
)

type fakeGit struct {
	tree string
	sha  string
}

func (f fakeGit) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	key := strings.Join(args, " ")
	switch {
	case strings.HasPrefix(key, "rev-parse"):
		sha := f.sha
		if sha == "" {
			sha = "deadbeef"
		}
		return []byte(sha + "\n"), nil
	case strings.HasPrefix(key, "ls-tree"):
		return []byte(f.tree), nil
	}
	return nil, errors.New("unexpected git call: " + key)
}

func newPlan(t *testing.T, tree string, engines ...engine.Adapter) (*task.Task, Deps) {
	t.Helper()
	store, err := task.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	reg := engine.NewRegistry()
	names := make([]string, 0, len(engines))
	for _, a := range engines {
		reg.Register(a)
		names = append(names, a.Name())
	}

	tk := &task.Task{
		ID: "scn_test", Type: task.TypeScan, RepoDir: t.TempDir(),
		HeadRef: "HEAD", Mode: scope.ModeFull, Engines: names,
	}
	deps := Deps{
		Git: fakeGit{tree: tree}, Registry: reg, Store: store,
		Save: store.Save, Extensions: []string{".java"},
	}
	return tk, deps
}

func TestSuccessfulScanCompletes(t *testing.T) {
	tk, deps := newPlan(t, "src/A.java\x00", mock.NewDemo("mock"))

	if err := Run(context.Background(), tk, deps); err != nil {
		t.Fatalf("run: %v", err)
	}
	if tk.State != task.StateCompleted {
		t.Fatalf("state = %s, want completed", tk.State)
	}
	if tk.Coverage == nil || !tk.Coverage.Complete() {
		t.Fatalf("coverage should be complete: %+v", tk.Coverage)
	}
	if len(tk.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(tk.Findings))
	}
	for _, f := range tk.Findings {
		if f.Status != vuln.StatusNew {
			t.Errorf("first scan must mark new, got %s", f.Status)
		}
	}
}

func TestOnlyFailingEnginesFailsTheTask(t *testing.T) {
	broken := &mock.Engine{ID: "broken", FailWith: errors.New("engine down")}
	tk, deps := newPlan(t, "src/A.java\x00", broken)

	if err := Run(context.Background(), tk, deps); err != nil {
		t.Fatalf("run: %v", err)
	}

	// Nothing was scanned, so "partial" would overstate the result: a caller
	// seeing partial assumes some engines produced findings.
	if tk.State != task.StateFailed {
		t.Fatalf("state = %s, want failed", tk.State)
	}
	if tk.ErrorCode != task.CodeEngineUnavail {
		t.Errorf("error code = %s", tk.ErrorCode)
	}
	if len(tk.Findings) != 0 {
		t.Errorf("failed task still lists %d finding(s)", len(tk.Findings))
	}
	if tk.Coverage == nil || len(tk.Coverage.EnginesFailed) != 1 {
		t.Fatalf("failed engine must be recorded: %+v", tk.Coverage)
	}
}

func TestOneFailingEngineAmongHealthyOnesIsPartial(t *testing.T) {
	ok := &mock.Engine{ID: "ok", Findings: []vuln.Raw{{
		Engine: "ok", RuleID: "r", CWE: "CWE-89", Severity: vuln.SeverityHigh,
		Path: "src/A.java", Symbol: "A.f", Line: 3,
	}}}
	broken := &mock.Engine{ID: "broken", FailWith: errors.New("engine down")}
	tk, deps := newPlan(t, "src/A.java\x00", ok, broken)

	if err := Run(context.Background(), tk, deps); err != nil {
		t.Fatalf("run: %v", err)
	}

	// Half an answer is still worth having, but it must not look complete.
	if tk.State != task.StatePartial {
		t.Fatalf("state = %s, want partial", tk.State)
	}
	if len(tk.Findings) != 1 {
		t.Errorf("healthy engine's finding was dropped: %d", len(tk.Findings))
	}
	if len(tk.Coverage.EnginesFailed) != 1 {
		t.Errorf("failed engine not recorded: %+v", tk.Coverage)
	}
}

func TestUnregisteredEngineIsNotSilent(t *testing.T) {
	tk, deps := newPlan(t, "src/A.java\x00")
	tk.Engines = []string{"ghost"}

	if err := Run(context.Background(), tk, deps); err != nil {
		t.Fatalf("run: %v", err)
	}
	// A typo in the engine name scans nothing; the task must say so loudly.
	if tk.State != task.StateFailed {
		t.Fatalf("state = %s, want failed", tk.State)
	}
	if tk.ErrorCode != task.CodeEngineUnavail {
		t.Errorf("error code = %s", tk.ErrorCode)
	}
	if len(tk.Coverage.EnginesFailed) != 1 || tk.Coverage.EnginesFailed[0].Reason == "" {
		t.Fatalf("missing reason for a ghost engine: %+v", tk.Coverage)
	}
}

func TestNoScannableFilesSkips(t *testing.T) {
	tk, deps := newPlan(t, "README.md\x00src/config.yaml\x00", mock.NewDemo("mock"))

	if err := Run(context.Background(), tk, deps); err != nil {
		t.Fatalf("run: %v", err)
	}
	if tk.State != task.StateSkipped {
		t.Fatalf("state = %s, want skipped", tk.State)
	}
	if tk.Coverage.FilesSkipped != 2 {
		t.Errorf("skipped files = %d", tk.Coverage.FilesSkipped)
	}
}

func TestSecondScanReusesBaseline(t *testing.T) {
	tk, deps := newPlan(t, "src/A.java\x00", mock.NewDemo("mock"))
	if err := Run(context.Background(), tk, deps); err != nil {
		t.Fatalf("first run: %v", err)
	}

	second := &task.Task{
		ID: "scn_second", Type: task.TypeScan, RepoDir: tk.RepoDir,
		HeadRef: "HEAD", Mode: scope.ModeFull, Engines: []string{"mock"},
	}
	if err := Run(context.Background(), second, deps); err != nil {
		t.Fatalf("second run: %v", err)
	}

	for _, f := range second.Findings {
		if f.Status != vuln.StatusExisting {
			t.Errorf("unchanged findings must be existing, got %s for %s", f.Status, f.VulnID)
		}
	}
}

func TestPartialCoverageIsNotComplete(t *testing.T) {
	c := coverage.Coverage{EnginesFailed: []coverage.EngineFailure{{Engine: "x", Reason: "down"}}}
	if c.Complete() {
		t.Fatal("coverage with a failed engine must not be complete")
	}
}

func TestRunRefusesATaskInTheWrongPhase(t *testing.T) {
	tk, deps := newPlan(t, "src/A.java\x00", mock.NewDemo("mock"))
	// A scan task can never be in a fix-phase state; the state machine must stop
	// it before any git or engine call happens.
	tk.State = task.StateEditing

	if err := Run(context.Background(), tk, deps); err != nil {
		t.Fatalf("run: %v", err)
	}
	if tk.State != task.StateFailed {
		t.Fatalf("state = %s, want failed", tk.State)
	}
	if tk.ErrorCode != task.CodeInternal {
		t.Errorf("error code = %s, want INTERNAL", tk.ErrorCode)
	}
}

func TestScanRecordsInputIdentity(t *testing.T) {
	tk, deps := newPlan(t, "src/A.java\x00", mock.NewDemo("mock"))
	if err := Run(context.Background(), tk, deps); err != nil {
		t.Fatalf("run: %v", err)
	}

	if tk.InputIdentity == "" {
		t.Fatal("a finished scan must record what it examined")
	}
	if len(tk.Extensions) == 0 {
		t.Error("the file scope must be persisted with the task, not only in config")
	}

	current, err := CurrentIdentity(context.Background(), deps.Git, tk)
	if err != nil {
		t.Fatalf("current identity: %v", err)
	}
	if current != tk.InputIdentity {
		t.Fatalf("identity is not reproducible: %s != %s", current, tk.InputIdentity)
	}
}

func TestCurrentIdentityDetectsAMovedRef(t *testing.T) {
	tk, deps := newPlan(t, "src/A.java\x00", mock.NewDemo("mock"))
	if err := Run(context.Background(), tk, deps); err != nil {
		t.Fatalf("run: %v", err)
	}

	moved := Deps{
		Git:      fakeGit{tree: "src/A.java\x00", sha: "feedface"},
		Registry: deps.Registry, Store: deps.Store, Save: deps.Save, Extensions: deps.Extensions,
	}
	current, err := CurrentIdentity(context.Background(), moved.Git, tk)
	if err != nil {
		t.Fatalf("current identity: %v", err)
	}
	if current == tk.InputIdentity {
		t.Fatal("a moved head must change the identity; otherwise resume is unsafe")
	}
}

func TestCurrentIdentityDetectsAScopeChange(t *testing.T) {
	tk, deps := newPlan(t, "src/A.java\x00", mock.NewDemo("mock"))
	if err := Run(context.Background(), tk, deps); err != nil {
		t.Fatalf("run: %v", err)
	}

	tk.Extensions = append(tk.Extensions, ".kt")
	current, err := CurrentIdentity(context.Background(), deps.Git, tk)
	if err != nil {
		t.Fatalf("current identity: %v", err)
	}
	if current == tk.InputIdentity {
		t.Fatal("widening the file scope must invalidate the old identity")
	}
}
