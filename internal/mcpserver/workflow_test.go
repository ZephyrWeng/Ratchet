package mcpserver_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"ratchet/internal/api"
	"ratchet/internal/core/scope"
	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
	"ratchet/internal/engine/mock"
	"ratchet/internal/mcpserver"
	"ratchet/internal/scan"
	"ratchet/internal/task"
)

// These tests drive the five tools end to end over a real MCP session, with
// engines that report exactly what they are told. The point is the workflow —
// state machine, dedup, baseline, coverage, error codes — not any particular
// scanner: swapping semgrep for a customer's engine must not change any
// assertion here.

var errEngineDown = errors.New("engine is down")

func raw(engineID, cwe, path, symbol string, sev vuln.Severity, line int) vuln.Raw {
	return vuln.Raw{
		Engine:   engineID,
		RuleID:   cwe + "-rule",
		CWE:      cwe,
		Severity: sev,
		Path:     path,
		Symbol:   symbol,
		Line:     line,
	}
}

func newWorkflowHarness(t *testing.T, engines ...engine.Adapter) *harness {
	t.Helper()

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

	return serveHarness(t, store, reg, mgr)
}

func runScan(ctx context.Context, tk *task.Task, reg *engine.Registry, store *task.FileStore) error {
	return scan.Run(ctx, tk, scan.Deps{
		Git: scope.ExecGit{}, Registry: reg, Store: store, Save: store.Save,
		Extensions: []string{".java"},
	})
}

// serveHarness wires the manager behind a real MCP session over an in-memory
// transport, so tests call the same tools a platform would.
func serveHarness(t *testing.T, store task.Store, reg *engine.Registry, mgr *task.Manager) *harness {
	t.Helper()
	return serveHarnessWith(t, store, reg, mgr, nil)
}

func serveHarnessWith(t *testing.T, store task.Store, reg *engine.Registry, mgr *task.Manager, verify []string) *harness {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go mgr.Run(ctx, 1)

	server := mcpserver.New(mcpserver.Config{
		Manager: mgr, Registry: reg, Store: store, Version: "test",
		VerifyCommands: verify,
	})
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	go func() { _ = server.Run(ctx, serverTransport) }()

	client := mcp.NewClient(&mcp.Implementation{Name: "workflow-test", Version: "0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	return &harness{session: session, ctx: ctx}
}

func isTerminal(state string) bool {
	switch state {
	case "completed", "partial", "failed", "skipped", "cancelled", "need_human":
		return true
	}
	return false
}

func (h *harness) status(t *testing.T, taskID string) api.StatusOutput {
	t.Helper()
	return call[api.StatusOutput](t, h, "get_task_status", map[string]any{"task_id": taskID})
}

func (h *harness) waitForTerminal(t *testing.T, taskID string) api.StatusOutput {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st := h.status(t, taskID)
		if isTerminal(st.State) {
			return st
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("task %s never reached a terminal state", taskID)
	return api.StatusOutput{}
}

func (h *harness) scan(t *testing.T, repo string, engines []string) api.ScanOutput {
	t.Helper()
	args := map[string]any{"repo_url": repo, "head_ref": "HEAD"}
	if len(engines) > 0 {
		args["engines"] = engines
	}
	return call[api.ScanOutput](t, h, "scan_incremental", args)
}

func (h *harness) scanAndWait(t *testing.T, repo string, engines []string) api.StatusOutput {
	t.Helper()
	out := h.scan(t, repo, engines)
	if !out.Success || out.TaskID == "" {
		t.Fatalf("scan did not start: %+v", out)
	}
	return h.waitForTerminal(t, out.TaskID)
}

func (h *harness) report(t *testing.T, taskID string, extra map[string]any) api.ReportOutput {
	t.Helper()
	args := map[string]any{"task_id": taskID}
	for k, v := range extra {
		args[k] = v
	}
	return call[api.ReportOutput](t, h, "get_scan_report", args)
}

func TestWorkflowScanIsAsyncAndEndsCompleted(t *testing.T) {
	repo := makeRepo(t)
	a := &mock.Engine{ID: "alpha", Findings: []vuln.Raw{
		raw("alpha", "CWE-89", "src/main/java/demo/UserService.java", "UserService.f", vuln.SeverityHigh, 3),
	}}
	h := newWorkflowHarness(t, a)

	out := h.scan(t, repo, []string{"alpha"})
	if !out.Success {
		t.Fatalf("scan failed: %+v", out.Error)
	}
	if out.TaskID == "" {
		t.Fatal("scan_incremental returned no task id — the call must not block until the scan finishes")
	}
	if isTerminal(out.State) && out.State != "completed" {
		t.Fatalf("initial state = %s", out.State)
	}

	st := h.waitForTerminal(t, out.TaskID)
	if st.State != "completed" {
		t.Fatalf("state = %s (%s)", st.State, st.ErrorMsg)
	}
	if st.FindingsTotal == 0 {
		t.Error("completed task reports zero findings, expected one")
	}
	if len(st.Logs) == 0 {
		t.Error("audit log is empty; every state change should leave a trail")
	}
}

func TestWorkflowReportPaginatesAndFilters(t *testing.T) {
	repo := makeRepo(t)
	a := &mock.Engine{ID: "alpha", Findings: []vuln.Raw{
		raw("alpha", "CWE-89", "src/main/java/demo/A.java", "A.f", vuln.SeverityHigh, 3),
		raw("alpha", "CWE-78", "src/main/java/demo/B.java", "B.f", vuln.SeverityCritical, 4),
		raw("alpha", "CWE-79", "src/main/java/demo/C.java", "C.f", vuln.SeverityLow, 5),
	}}
	h := newWorkflowHarness(t, a)
	st := h.scanAndWait(t, repo, []string{"alpha"})

	page1 := h.report(t, st.TaskID, map[string]any{"limit": 2})
	if page1.Total != 3 {
		t.Fatalf("total = %d, want 3", page1.Total)
	}
	if len(page1.Items) != 2 {
		t.Fatalf("page1 items = %d, want 2", len(page1.Items))
	}
	page2 := h.report(t, st.TaskID, map[string]any{"limit": 2, "offset": 2})
	if len(page2.Items) != 1 {
		t.Fatalf("page2 items = %d, want 1", len(page2.Items))
	}
	if page2.Items[0].VulnID == page1.Items[0].VulnID || page2.Items[0].VulnID == page1.Items[1].VulnID {
		t.Error("pages overlap; offset is not applied")
	}

	high := h.report(t, st.TaskID, map[string]any{"severity": []string{"high"}})
	if high.Total != 1 || len(high.Items) != 1 {
		t.Fatalf("severity filter returned %d items", len(high.Items))
	}
	if high.Items[0].Severity != vuln.SeverityHigh {
		t.Errorf("filter leaked severity %s", high.Items[0].Severity)
	}
}

func TestWorkflowDedupMergesTheSameDefectAcrossEngines(t *testing.T) {
	repo := makeRepo(t)
	sast := &mock.Engine{ID: "alpha", Findings: []vuln.Raw{
		raw("alpha", "CWE-89", "src/main/java/demo/UserService.java", "UserService.f", vuln.SeverityHigh, 3),
	}}
	// Same rule family, path and symbol, reported a few lines apart by a second
	// engine — this is the case that must collapse into one work item.
	sca := &mock.Engine{ID: "beta", Findings: []vuln.Raw{
		raw("beta", "CWE-89", "src/main/java/demo/UserService.java", "UserService.f", vuln.SeverityMedium, 7),
	}}
	h := newWorkflowHarness(t, sast, sca)
	st := h.scanAndWait(t, repo, []string{"alpha", "beta"})

	rep := h.report(t, st.TaskID, nil)
	if rep.Total != 1 {
		t.Fatalf("total = %d, want 1 merged finding (engine names must not split identity)", rep.Total)
	}
	f := rep.Items[0]
	if len(f.Sources) != 2 {
		t.Fatalf("sources = %d, want both engine assertions preserved", len(f.Sources))
	}
	if f.Severity != vuln.SeverityHigh {
		t.Errorf("severity = %s, want the highest of the two", f.Severity)
	}

	detail := call[api.DetailOutput](t, h, "get_vulnerability_detail", map[string]any{"vuln_id": f.VulnID, "task_id": st.TaskID})
	if !detail.Success || detail.Finding == nil {
		t.Fatalf("detail failed: %+v", detail.Error)
	}
	engines := map[string]bool{}
	for _, s := range detail.Finding.Sources {
		engines[s.Engine] = true
	}
	if !engines["alpha"] || !engines["beta"] {
		t.Errorf("detail lost an engine assertion: %v", engines)
	}
}

func TestWorkflowBaselineWalksNewExistingFixedReopened(t *testing.T) {
	repo := makeRepo(t)
	a := &mock.Engine{ID: "alpha", Findings: []vuln.Raw{
		raw("alpha", "CWE-89", "src/main/java/demo/A.java", "A.f", vuln.SeverityHigh, 3),
		raw("alpha", "CWE-78", "src/main/java/demo/B.java", "B.f", vuln.SeverityHigh, 4),
	}}
	h := newWorkflowHarness(t, a)

	first := h.scanAndWait(t, repo, []string{"alpha"})
	rep1 := h.report(t, first.TaskID, nil)
	for _, f := range rep1.Items {
		if f.Status != "new" {
			t.Errorf("first scan status = %s, want new", f.Status)
		}
	}

	// One defect disappears: same engine, fewer findings.
	a.Findings = []vuln.Raw{
		raw("alpha", "CWE-78", "src/main/java/demo/B.java", "B.f", vuln.SeverityHigh, 4),
	}
	second := h.scanAndWait(t, repo, []string{"alpha"})
	rep2 := h.report(t, second.TaskID, nil)

	statusByPath := map[string]string{}
	for _, f := range rep2.Items {
		statusByPath[f.Path] = string(f.Status)
	}
	if statusByPath["src/main/java/demo/B.java"] != "existing" {
		t.Errorf("surviving defect = %q, want existing", statusByPath["src/main/java/demo/B.java"])
	}
	if statusByPath["src/main/java/demo/A.java"] != "fixed" {
		t.Errorf("vanished defect = %q, want fixed", statusByPath["src/main/java/demo/A.java"])
	}

	// It comes back.
	a.Findings = []vuln.Raw{
		raw("alpha", "CWE-89", "src/main/java/demo/A.java", "A.f", vuln.SeverityHigh, 3),
		raw("alpha", "CWE-78", "src/main/java/demo/B.java", "B.f", vuln.SeverityHigh, 4),
	}
	third := h.scanAndWait(t, repo, []string{"alpha"})
	rep3 := h.report(t, third.TaskID, nil)
	for _, f := range rep3.Items {
		if f.Path == "src/main/java/demo/A.java" && f.Status != "reopened" {
			t.Errorf("returning defect = %q, want reopened", f.Status)
		}
	}
}

func TestWorkflowPartialCoverageIsNeverCompleted(t *testing.T) {
	repo := makeRepo(t)
	ok := &mock.Engine{ID: "alpha", Findings: []vuln.Raw{
		raw("alpha", "CWE-89", "src/main/java/demo/A.java", "A.f", vuln.SeverityHigh, 3),
	}}
	broken := &mock.Engine{ID: "beta", FailWith: errEngineDown}

	h := newWorkflowHarness(t, ok, broken)
	st := h.scanAndWait(t, repo, []string{"alpha", "beta"})

	if st.State != "partial" {
		t.Fatalf("state = %s, want partial — a broken engine must not yield completed", st.State)
	}
	rep := h.report(t, st.TaskID, nil)
	if rep.Total != 1 {
		t.Errorf("healthy engine's finding was dropped: total = %d", rep.Total)
	}
	if rep.Coverage == nil || len(rep.Coverage.EnginesFailed) == 0 {
		t.Errorf("coverage does not name the failed engine: %+v", rep.Coverage)
	}
}

func TestWorkflowAllEnginesFailingFailsTheTask(t *testing.T) {
	repo := makeRepo(t)
	broken := &mock.Engine{ID: "alpha", FailWith: errEngineDown}
	h := newWorkflowHarness(t, broken)

	st := h.scanAndWait(t, repo, []string{"alpha"})
	if st.State != "failed" {
		t.Fatalf("state = %s, want failed", st.State)
	}
	if st.ErrorCode == "" {
		t.Error("failed task carries no error code")
	}
}

func TestWorkflowErrorCodesAreStable(t *testing.T) {
	a := &mock.Engine{ID: "alpha", Findings: []vuln.Raw{
		raw("alpha", "CWE-89", "src/main/java/demo/A.java", "A.f", vuln.SeverityHigh, 3),
	}}
	h := newWorkflowHarness(t, a)

	missing := h.scan(t, "/nonexistent/repo", []string{"alpha"})
	if missing.Success || missing.Error == nil || missing.Error.Code != "REPO_NOT_FOUND" {
		t.Errorf("missing repo: %+v", missing.Error)
	}

	noTask := h.report(t, "scn_does_not_exist", nil)
	if noTask.Error == nil || noTask.Error.Code != "TASK_NOT_FOUND" {
		t.Errorf("unknown task: %+v", noTask.Error)
	}

	noVuln := call[api.DetailOutput](t, h, "get_vulnerability_detail", map[string]any{
		"vuln_id": "vuln_does_not_exist", "task_id": "scn_does_not_exist",
	})
	if noVuln.Error == nil || (noVuln.Error.Code != "VULN_NOT_FOUND" && noVuln.Error.Code != "TASK_NOT_FOUND") {
		t.Errorf("unknown vulnerability: %+v", noVuln.Error)
	}
}

func TestWorkflowPartialScanDoesNotAdvanceBaseline(t *testing.T) {
	repo := makeRepo(t)
	alpha := &mock.Engine{ID: "alpha", Findings: []vuln.Raw{
		raw("alpha", "CWE-89", "src/main/java/demo/A.java", "A.f", vuln.SeverityHigh, 3),
		raw("alpha", "CWE-78", "src/main/java/demo/B.java", "B.f", vuln.SeverityHigh, 4),
	}}
	beta := &mock.Engine{ID: "beta", Findings: []vuln.Raw{
		raw("beta", "CWE-79", "src/main/java/demo/C.java", "C.f", vuln.SeverityLow, 5),
	}}
	h := newWorkflowHarness(t, alpha, beta)

	first := h.scanAndWait(t, repo, []string{"alpha"})
	if got := h.report(t, first.TaskID, nil).Total; got != 2 {
		t.Fatalf("first scan total = %d, want 2", got)
	}

	// beta is unreachable: the run is incomplete and must not become the baseline.
	beta.FailWith = errEngineDown
	second := h.scanAndWait(t, repo, []string{"alpha", "beta"})
	if second.State != "partial" {
		t.Fatalf("state = %s, want partial", second.State)
	}

	// beta recovers with an additional finding. Everything alpha reported before
	// must stay "existing": an outage is not two dozen new vulnerabilities.
	beta.FailWith = nil
	third := h.scanAndWait(t, repo, []string{"alpha", "beta"})
	rep := h.report(t, third.TaskID, nil)

	newCount := 0
	for _, f := range rep.Items {
		if f.Status == "new" {
			newCount++
		}
	}
	if newCount != 1 {
		t.Fatalf("new = %d, want only beta's genuinely new finding; a partial scan leaked into the baseline", newCount)
	}
}

func TestWorkflowMissingEngineIsNotEvidenceOfAFix(t *testing.T) {
	repo := makeRepo(t)
	alpha := &mock.Engine{ID: "alpha", Findings: []vuln.Raw{
		raw("alpha", "CWE-89", "src/main/java/demo/A.java", "A.f", vuln.SeverityHigh, 3),
	}}
	beta := &mock.Engine{ID: "beta", Findings: []vuln.Raw{
		raw("beta", "CWE-79", "src/main/java/demo/C.java", "C.f", vuln.SeverityLow, 5),
	}}
	h := newWorkflowHarness(t, alpha, beta)

	first := h.scanAndWait(t, repo, []string{"alpha", "beta"})
	if got := h.report(t, first.TaskID, nil).Total; got != 2 {
		t.Fatalf("first total = %d", got)
	}

	beta.FailWith = errEngineDown
	second := h.scanAndWait(t, repo, []string{"alpha", "beta"})
	if second.State != "partial" {
		t.Fatalf("state = %s", second.State)
	}

	rep := h.report(t, second.TaskID, nil)
	for _, f := range rep.Items {
		if f.Status == "fixed" {
			t.Fatalf("%s (%s) was reported fixed, but its engine never ran", f.Path, f.CWE)
		}
	}
}
