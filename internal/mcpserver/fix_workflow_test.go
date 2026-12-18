package mcpserver_test

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"

	"ratchet/internal/api"
	"ratchet/internal/core/scope"
	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
	"ratchet/internal/engine/mock"
	"ratchet/internal/fix"
	"ratchet/internal/sandbox"
	"ratchet/internal/task"
)

// This file drives fix_vulnerability through the MCP surface: tool call →
// task → sandbox → patch → verify → rescan → commit → publish. The gate itself
// is covered by unit tests in internal/fix; what is asserted here is the
// wiring a platform actually touches.

// The verify command is deliberately a git no-op: this test is about the
// workflow, and requiring Maven would make it depend on a JDK, a local
// repository and a network mirror that have nothing to do with the assertion.
const verifyNoop = "git_rev_parse"

type scriptedPlanner struct {
	diffs []string
	calls int
	last  fix.PlanRequest
}

func (p *scriptedPlanner) Plan(ctx context.Context, req fix.PlanRequest) (fix.Patch, error) {
	p.last = req
	if p.calls >= len(p.diffs) {
		return fix.Patch{}, errors.New("out of scripted patches")
	}
	d := p.diffs[p.calls]
	p.calls++
	return fix.Patch{Diff: d, Explanation: "scripted"}, nil
}

type fakeRescanner struct {
	present    bool
	introduced []vuln.Finding
	calls      int
}

func (r *fakeRescanner) Rescan(ctx context.Context, dir string, target vuln.Finding) (fix.RescanResult, error) {
	r.calls++
	return fix.RescanResult{TargetPresent: r.present, Introduced: r.introduced}, nil
}

type recordingPublisher struct {
	calls int
	req   fix.PublishRequest
	mrURL string
}

func (p *recordingPublisher) Publish(ctx context.Context, req fix.PublishRequest) (fix.PublishResult, error) {
	p.calls++
	p.req = req
	url := p.mrURL
	if url == "" {
		url = "https://example.invalid/merge_requests/1"
	}
	return fix.PublishResult{Pushed: true, MRURL: url}, nil
}

func newFixHarness(t *testing.T, planner fix.Planner, rescanner fix.Rescanner, publisher fix.Publisher, engines ...engine.Adapter) *harness {
	t.Helper()
	return newFixHarnessWithVerify(t, nil, planner, rescanner, publisher, engines...)
}

func newFixHarnessWithVerify(t *testing.T, verify []string, planner fix.Planner, rescanner fix.Rescanner, publisher fix.Publisher, engines ...engine.Adapter) *harness {
	t.Helper()

	// The sandbox runs git as a subprocess and inherits the process env, so the
	// identity has to be present here for the commit step to work.
	for _, kv := range [][2]string{
		{"GIT_AUTHOR_NAME", "ratchet-test"}, {"GIT_AUTHOR_EMAIL", "test@example.com"},
		{"GIT_COMMITTER_NAME", "ratchet-test"}, {"GIT_COMMITTER_EMAIL", "test@example.com"},
	} {
		t.Setenv(kv[0], kv[1])
	}

	store, err := task.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	reg := engine.NewRegistry()
	for _, e := range engines {
		reg.Register(e)
	}

	mgr := task.NewManager(store, 16)
	mgr.Register(task.TypeScan, func(ctx context.Context, tk *task.Task) error {
		return runScan(ctx, tk, reg, store)
	})
	mgr.Register(task.TypeFix, func(ctx context.Context, tk *task.Task) error {
		return fix.Run(ctx, tk, fix.Deps{
			Sandbox:       sandbox.Local{},
			Planner:       planner,
			Rescanner:     rescanner,
			Publisher:     publisher,
			Git:           scope.ExecGit{},
			DefaultVerify: verify,
			Save:          store.Save,
		})
	})

	return serveHarnessWith(t, store, reg, mgr, verify)
}

func headOf(t *testing.T, repo string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("rev-parse: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// fixInput builds the tool arguments the way a platform would: a real SHA, a
// finding id taken from a scan, and whitelisted verify commands only.
func (h *harness) fixInput(t *testing.T, repo, vulnID string) map[string]any {
	t.Helper()
	return map[string]any{
		"vuln_id":         vulnID,
		"repo_url":        repo,
		"ref":             headOf(t, repo),
		"verify_commands": []string{verifyNoop},
		"max_iterations":  2,
	}
}

const patchedDiff = `diff --git a/src/main/java/demo/UserService.java b/src/main/java/demo/UserService.java
--- a/src/main/java/demo/UserService.java
+++ b/src/main/java/demo/UserService.java
@@ -1,2 +1,2 @@
 package demo;
-class UserService { void f(String n) { } }
+class UserService { void f(String n) { st.execute("q ?", n); } }
`

func TestFixWorkflowReachesCommittedAndPublished(t *testing.T) {
	repo := makeRepo(t)
	scanner := &mock.Engine{ID: "alpha", Findings: []vuln.Raw{
		raw("alpha", "CWE-89", "src/main/java/demo/UserService.java", "UserService.f", vuln.SeverityHigh, 2),
	}}
	planner := &scriptedPlanner{diffs: []string{patchedDiff}}
	rescanner := &fakeRescanner{}
	publisher := &recordingPublisher{}
	h := newFixHarness(t, planner, rescanner, publisher, scanner)

	scan := h.scanAndWait(t, repo, []string{"alpha"})
	rep := h.report(t, scan.TaskID, nil)
	if rep.Total != 1 {
		t.Fatalf("scan total = %d, want 1", rep.Total)
	}

	start := call[api.FixOutput](t, h, "fix_vulnerability", h.fixInput(t, repo, rep.Items[0].VulnID))
	if !start.Success || start.TaskID == "" {
		t.Fatalf("fix did not start: %+v", start.Error)
	}

	st := h.waitForTerminal(t, start.TaskID)
	if st.State != "completed" {
		t.Fatalf("state = %s (%s / %s)", st.State, st.ErrorCode, st.ErrorMsg)
	}
	if st.Result == nil || !st.Result.Patched {
		t.Fatalf("result = %+v", st.Result)
	}
	if len(st.Result.CommitSHA) != 40 {
		t.Errorf("commit sha = %q", st.Result.CommitSHA)
	}
	if !strings.HasPrefix(st.Result.Branch, "fix/CWE-89-") {
		t.Errorf("branch = %q, want a fix/CWE-89-* branch", st.Result.Branch)
	}
	if st.Result.PRURL == "" {
		t.Error("result carries no merge request url; publish step did not report back")
	}
	if publisher.calls != 1 {
		t.Errorf("publisher called %d times, want 1", publisher.calls)
	}
	if publisher.req.Branch != st.Result.Branch {
		t.Errorf("published branch %q, task reports %q", publisher.req.Branch, st.Result.Branch)
	}

	// Only the stages reached on a clean run are asserted; the intermediate ones
	// are logged on failure, and internal/fix covers their semantics.
	seen := map[string]bool{}
	for _, l := range st.Logs {
		seen[l.Stage] = true
	}
	for _, want := range []string{"preparing", "committing"} {
		if !seen[want] {
			t.Errorf("audit log never mentions state %q", want)
		}
	}

	if rescanner.calls == 0 {
		t.Error("rescan never ran; a fix may not be declared successful without it")
	}
}

func TestFixWorkflowEscalatesWhenThePatchDoesNotHelp(t *testing.T) {
	repo := makeRepo(t)
	scanner := &mock.Engine{ID: "alpha", Findings: []vuln.Raw{
		raw("alpha", "CWE-89", "src/main/java/demo/UserService.java", "UserService.f", vuln.SeverityHigh, 2),
	}}
	planner := &scriptedPlanner{diffs: []string{patchedDiff, patchedDiff}}
	// The patch applies and compiles, but the vulnerability survives.
	rescanner := &fakeRescanner{present: true}
	publisher := &recordingPublisher{}
	h := newFixHarness(t, planner, rescanner, publisher, scanner)

	scan := h.scanAndWait(t, repo, []string{"alpha"})
	rep := h.report(t, scan.TaskID, nil)
	before := headOf(t, repo)

	start := call[api.FixOutput](t, h, "fix_vulnerability", h.fixInput(t, repo, rep.Items[0].VulnID))
	if !start.Success {
		t.Fatalf("fix did not start: %+v", start.Error)
	}

	st := h.waitForTerminal(t, start.TaskID)
	if st.State != "need_human" {
		t.Fatalf("state = %s, want need_human — an unverified fix must not claim success", st.State)
	}
	if st.Result != nil && st.Result.Patched {
		t.Error("result claims a patch, but the vulnerability is still there")
	}
	if publisher.calls != 0 {
		t.Errorf("published %d times despite an unsuccessful fix", publisher.calls)
	}
	if after := headOf(t, repo); after != before {
		t.Errorf("repository head moved from %s to %s during a failed fix", before, after)
	}
}

func TestFixWorkflowNeedsACommitSHA(t *testing.T) {
	repo := makeRepo(t)
	scanner := &mock.Engine{ID: "alpha", Findings: []vuln.Raw{
		raw("alpha", "CWE-89", "src/main/java/demo/UserService.java", "UserService.f", vuln.SeverityHigh, 2),
	}}
	h := newFixHarness(t, &scriptedPlanner{}, &fakeRescanner{}, &recordingPublisher{}, scanner)

	scan := h.scanAndWait(t, repo, []string{"alpha"})
	rep := h.report(t, scan.TaskID, nil)

	in := h.fixInput(t, repo, rep.Items[0].VulnID)
	in["ref"] = "main"
	out := call[api.FixOutput](t, h, "fix_vulnerability", in)
	if out.Success || out.Error == nil || out.Error.Code != "REF_NOT_FOUND" {
		t.Fatalf("a branch name must be rejected before any work starts: %+v", out.Error)
	}
}

func TestFixWorkflowUsesTheConfiguredDefaultVerifyCommands(t *testing.T) {
	repo := makeRepo(t)
	scanner := &mock.Engine{ID: "alpha", Findings: []vuln.Raw{
		raw("alpha", "CWE-89", "src/main/java/demo/UserService.java", "UserService.f", vuln.SeverityHigh, 2),
	}}
	// The repository has no pom.xml, so the compile default would fail. A clean
	// run therefore proves the configured command was used instead.
	h := newFixHarnessWithVerify(t, []string{verifyNoop},
		&scriptedPlanner{diffs: []string{patchedDiff}}, &fakeRescanner{}, &recordingPublisher{}, scanner)

	scan := h.scanAndWait(t, repo, []string{"alpha"})
	rep := h.report(t, scan.TaskID, nil)

	in := map[string]any{
		"vuln_id":  rep.Items[0].VulnID,
		"repo_url": repo,
		"ref":      headOf(t, repo),
	}
	out := call[api.FixOutput](t, h, "fix_vulnerability", in)
	if !out.Success {
		t.Fatalf("fix did not start: %+v", out.Error)
	}
	if st := h.waitForTerminal(t, out.TaskID); st.State != "completed" {
		t.Fatalf("state = %s (%s)", st.State, st.ErrorMsg)
	}
}
