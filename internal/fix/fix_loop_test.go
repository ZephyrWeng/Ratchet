package fix

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ratchet/internal/core/vuln"
	"ratchet/internal/sandbox"
	"ratchet/internal/task"
)

type fakeSandbox struct {
	dir      string
	reverts  int
	verified int
	commitOK bool
}

func (f *fakeSandbox) Prepare(_ context.Context, spec sandbox.Spec) (sandbox.Session, error) {
	// fix.Run does not pass BaseDir, so a fake that used it would write into the
	// package directory. Always own a temp dir.
	base := spec.BaseDir
	if base == "" {
		dir, err := os.MkdirTemp("", "fakefix-")
		if err != nil {
			return sandbox.Session{}, err
		}
		base = dir
	}
	f.dir = base
	if err := os.MkdirAll(filepath.Join(f.dir, "src"), 0o755); err != nil {
		return sandbox.Session{}, err
	}
	p := filepath.Join(f.dir, "src", "A.java")
	if err := os.WriteFile(p, []byte("class A {}\n"), 0o644); err != nil {
		return sandbox.Session{}, err
	}
	return sandbox.Session{ID: "s1", Dir: f.dir}, nil
}

func (f *fakeSandbox) Exec(_ context.Context, _ sandbox.Session, cmd sandbox.Cmd) (sandbox.Result, error) {
	switch cmd.Kind {
	case sandbox.CmdGitRevert:
		f.reverts++
		return sandbox.Result{}, nil
	case sandbox.CmdGitDiff:
		return sandbox.Result{Output: "diff --git a/src/A.java b/src/A.java\n"}, nil
	case sandbox.CmdGitRevParse:
		return sandbox.Result{Output: "cafe1234\n"}, nil
	case sandbox.CmdGitCheckoutBranch, sandbox.CmdGitCommit:
		f.commitOK = true
		return sandbox.Result{}, nil
	case sandbox.CmdMavenOfflineCompile, sandbox.CmdMavenOfflineTest:
		f.verified++
		return sandbox.Result{}, nil
	}
	return sandbox.Result{}, nil
}

func (f *fakeSandbox) Destroy(_ context.Context, s sandbox.Session) error {
	return os.RemoveAll(s.Dir)
}

type fakePlanner struct {
	patches []Patch
	errs    []error
	calls   int
}

func (p *fakePlanner) Plan(context.Context, PlanRequest) (Patch, error) {
	i := p.calls
	p.calls++
	if i < len(p.errs) && p.errs[i] != nil {
		return Patch{}, p.errs[i]
	}
	if i < len(p.patches) {
		return p.patches[i], nil
	}
	return Patch{Diff: validDiff()}, nil
}

type fakeRescanner struct {
	results []RescanResult
	calls   int
	err     error
}

func (r *fakeRescanner) Rescan(context.Context, string, vuln.Finding) (RescanResult, error) {
	if r.err != nil {
		return RescanResult{}, r.err
	}
	i := r.calls
	r.calls++
	if i < len(r.results) {
		return r.results[i], nil
	}
	return RescanResult{TargetPresent: false}, nil
}

func validDiff() string {
	return "--- a/src/A.java\n+++ b/src/A.java\n@@ -1 +1 @@\n-class A {}\n+class A { /* fixed */ }\n"
}

func newFixTask() *task.Task {
	return &task.Task{
		ID: "fix_1", Type: task.TypeFix, RepoDir: tTempDir(),
		Ref: "deadbeefdeadbeef", VulnID: "v1", MaxIterations: 3,
		VerifyCommands: []string{string(sandbox.CmdMavenOfflineCompile)},
		CommitMode:     "branch",
		Target: &vuln.Finding{
			VulnID: "v1", CWE: "CWE-89", Severity: vuln.SeverityHigh,
			Path: "src/A.java", Symbol: "A#f()", Sink: "execute(q)",
		},
	}
}

func tTempDir() string {
	dir, err := os.MkdirTemp("", "fixloop")
	if err != nil {
		panic(err)
	}
	return dir
}

func TestFixCompletesOnVerifiedPatch(t *testing.T) {
	tk := newFixTask()
	sb := &fakeSandbox{}
	rs := &fakeRescanner{results: []RescanResult{{TargetPresent: false}}}

	if err := Run(context.Background(), tk, Deps{Sandbox: sb, Planner: &fakePlanner{}, Rescanner: rs}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if tk.State != task.StateCompleted {
		t.Fatalf("state = %s, want completed (reason=%v)", tk.State, tk.Result)
	}
	if tk.Result == nil || !tk.Result.Patched {
		t.Fatalf("result not marked patched: %+v", tk.Result)
	}
	if !strings.HasPrefix(tk.Result.Branch, "fix/") {
		t.Errorf("branch = %q", tk.Result.Branch)
	}
	if !sb.commitOK {
		t.Errorf("commit was never executed")
	}
}

func TestFixedPatchThatLeavesVulnBehindIsReverted(t *testing.T) {
	tk := newFixTask()
	tk.MaxIterations = 2
	sb := &fakeSandbox{}
	rs := &fakeRescanner{results: []RescanResult{{TargetPresent: true}, {TargetPresent: true}}}

	_ = Run(context.Background(), tk, Deps{Sandbox: sb, Planner: &fakePlanner{}, Rescanner: rs})

	if tk.State != task.StateNeedHuman {
		t.Fatalf("state = %s, want need_human", tk.State)
	}
	if sb.reverts != 2 {
		t.Errorf("every rejected patch must be reverted, got %d reverts", sb.reverts)
	}
	if tk.Result == nil || !strings.Contains(tk.Result.Reason, "still present") {
		t.Errorf("reason should explain the failure: %+v", tk.Result)
	}
}

func TestPatchIntroducingNewFindingsIsReverted(t *testing.T) {
	tk := newFixTask()
	tk.MaxIterations = 1
	sb := &fakeSandbox{}
	rs := &fakeRescanner{results: []RescanResult{{
		TargetPresent: false,
		Introduced:    []vuln.Finding{{VulnID: "new", CWE: "CWE-78", Path: "src/A.java"}},
	}}}

	_ = Run(context.Background(), tk, Deps{Sandbox: sb, Planner: &fakePlanner{}, Rescanner: rs})

	if tk.State != task.StateNeedHuman {
		t.Fatalf("state = %s, want need_human", tk.State)
	}
	if sb.reverts != 1 {
		t.Errorf("a patch that introduces a regression must be reverted")
	}
}

func TestPlannerErrorRetriesWithinBudget(t *testing.T) {
	tk := newFixTask()
	sb := &fakeSandbox{}
	planner := &fakePlanner{errs: []error{errors.New("model timeout"), nil}}
	rs := &fakeRescanner{}

	_ = Run(context.Background(), tk, Deps{Sandbox: sb, Planner: planner, Rescanner: rs})

	if planner.calls != 2 {
		t.Errorf("expected a retry after a planner error, got %d call(s)", planner.calls)
	}
	if tk.State != task.StateCompleted {
		t.Errorf("state = %s, want completed", tk.State)
	}
}

func TestMissingRescannerEscalatesInsteadOfClaimingSuccess(t *testing.T) {
	tk := newFixTask()
	sb := &fakeSandbox{}

	_ = Run(context.Background(), tk, Deps{Sandbox: sb, Planner: &fakePlanner{}})

	if tk.State != task.StateNeedHuman {
		t.Fatalf("state = %s, want need_human", tk.State)
	}
	if tk.Result == nil || !strings.Contains(tk.Result.Reason, "no rescan engine") {
		t.Errorf("missing rescan must be stated plainly: %+v", tk.Result)
	}
}

func TestMissingTargetFailsImmediately(t *testing.T) {
	tk := newFixTask()
	tk.Target = nil
	sb := &fakeSandbox{}

	_ = Run(context.Background(), tk, Deps{Sandbox: sb})

	if tk.State != task.StateFailed || tk.ErrorCode != task.CodeVulnNotFound {
		t.Fatalf("expected VULN_NOT_FOUND failure, got %s/%s", tk.State, tk.ErrorCode)
	}
}

func TestPatchOnlyModeSkipsCommit(t *testing.T) {
	tk := newFixTask()
	tk.CommitMode = "patch_only"
	sb := &fakeSandbox{}

	_ = Run(context.Background(), tk, Deps{Sandbox: sb, Planner: &fakePlanner{}, Rescanner: &fakeRescanner{}})

	if tk.State != task.StateCompleted {
		t.Fatalf("state = %s", tk.State)
	}
	if sb.commitOK {
		t.Error("patch_only must not create a branch or commit")
	}
}

func TestFixRefusesATaskInTheWrongPhase(t *testing.T) {
	tk := newFixTask()
	tk.State = task.StateScanning // a scan phase is not a fix phase
	sb := &fakeSandbox{}

	_ = Run(context.Background(), tk, Deps{Sandbox: sb})

	if tk.State != task.StateFailed || tk.ErrorCode != task.CodeInternal {
		t.Fatalf("expected INTERNAL failure, got %s/%s", tk.State, tk.ErrorCode)
	}
}

type failPublisher struct {
	pushed bool
	err    error
}

func (f failPublisher) Publish(context.Context, PublishRequest) (PublishResult, error) {
	return PublishResult{Pushed: f.pushed}, f.err
}

func TestPublishFailureLeavesTheFixCompletedButReportsWhy(t *testing.T) {
	tk := newFixTask()
	sb := &fakeSandbox{}

	_ = Run(context.Background(), tk, Deps{
		Sandbox: sb, Planner: &fakePlanner{}, Rescanner: &fakeRescanner{},
		Publisher: failPublisher{err: errors.New("gitlab unreachable")},
	})

	if tk.State != task.StateCompleted {
		t.Fatalf("the patch itself succeeded, state should stay completed: %s", tk.State)
	}
	if tk.Result == nil || !strings.Contains(tk.Result.Reason, "publish failed") {
		t.Fatalf("publish failure must be visible: %+v", tk.Result)
	}
	if tk.Result.PRURL != "" {
		t.Errorf("a failed publish must not produce a URL: %q", tk.Result.PRURL)
	}
}

func TestPushSucceededButMRFailedIsADifferentReason(t *testing.T) {
	tk := newFixTask()
	sb := &fakeSandbox{}

	_ = Run(context.Background(), tk, Deps{
		Sandbox: sb, Planner: &fakePlanner{}, Rescanner: &fakeRescanner{},
		Publisher: failPublisher{pushed: true, err: errors.New("401")},
	})

	if tk.Result == nil || !strings.Contains(tk.Result.Reason, "merge request failed") {
		t.Fatalf("a pushed branch with a failed MR needs its own message: %+v", tk.Result)
	}
}
