package mcpserver_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"ratchet/internal/api"
	"ratchet/internal/core/scope"
	"ratchet/internal/engine"
	"ratchet/internal/engine/mock"
	"ratchet/internal/mcpserver"
	"ratchet/internal/scan"
	"ratchet/internal/task"
)

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func makeRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q")
	src := filepath.Join(dir, "src", "main", "java", "demo")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "UserService.java"),
		[]byte("package demo;\nclass UserService { void f(String n) { } }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-q", "-m", "init")
	return dir
}

type harness struct {
	session *mcp.ClientSession
	ctx     context.Context
}

func newHarness(t *testing.T, repo string) *harness {
	t.Helper()

	store, err := task.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	reg := engine.NewRegistry()
	reg.Register(mock.NewDemo("mock"))

	mgr := task.NewManager(store, 16)
	mgr.Register(task.TypeScan, func(ctx context.Context, tk *task.Task) error {
		return scan.Run(ctx, tk, scan.Deps{
			Git: scope.ExecGit{}, Registry: reg, Store: store, Save: store.Save,
			Extensions: []string{".java"},
		})
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go mgr.Run(ctx, 1)

	server := mcpserver.New(mcpserver.Config{
		Manager: mgr, Registry: reg, Store: store, RepoRoot: "", Version: "test",
	})

	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	go func() { _ = server.Run(ctx, serverTransport) }()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	return &harness{session: session, ctx: ctx}
}

func call[T any](t *testing.T, h *harness, name string, args map[string]any) T {
	t.Helper()
	res, err := h.session.CallTool(h.ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("%s: marshal output: %v", name, err)
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%s: decode output: %v\n%s", name, err, raw)
	}
	return out
}

func TestServerExposesFiveTools(t *testing.T) {
	repo := makeRepo(t)
	h := newHarness(t, repo)

	res, err := h.session.ListTools(h.ctx, nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	want := map[string]bool{
		"scan_incremental": false, "get_scan_report": false, "get_vulnerability_detail": false,
		"fix_vulnerability": false, "get_task_status": false,
	}
	for _, tool := range res.Tools {
		if _, ok := want[tool.Name]; ok {
			want[tool.Name] = true
		}
	}
	for name, seen := range want {
		if !seen {
			t.Errorf("tool %s is not exposed", name)
		}
	}
}

func TestScanLifecycleOverMCP(t *testing.T) {
	repo := makeRepo(t)
	h := newHarness(t, repo)

	scanOut := call[api.ScanOutput](t, h, "scan_incremental", map[string]any{
		"repo_url": repo, "head_ref": "HEAD", "engines": []string{"mock"},
	})
	if !scanOut.Success || scanOut.TaskID == "" {
		t.Fatalf("scan rejected: %+v", scanOut)
	}

	state := waitTerminal(t, h, scanOut.TaskID)

	rep := call[api.ReportOutput](t, h, "get_scan_report", map[string]any{
		"task_id": scanOut.TaskID, "limit": 10,
	})
	if !rep.Success {
		t.Fatalf("report failed: %+v", rep)
	}
	if rep.State != string(task.StateCompleted) {
		t.Errorf("state = %s, want completed (engine OK)", rep.State)
	}
	if rep.Total != 2 {
		t.Fatalf("expected 2 findings from the mock engine, got %d", rep.Total)
	}
	if rep.Summary.New != 2 {
		t.Errorf("first scan should mark everything new, got %+v", rep.Summary)
	}
	if rep.Coverage == nil || !rep.Coverage.Complete() {
		t.Errorf("coverage should be complete: %+v", rep.Coverage)
	}

	detail := call[api.DetailOutput](t, h, "get_vulnerability_detail", map[string]any{
		"task_id": scanOut.TaskID, "vuln_id": rep.Items[0].VulnID,
	})
	if !detail.Success || detail.Finding == nil {
		t.Fatalf("detail failed: %+v", detail)
	}
	if len(detail.Finding.Sources) == 0 {
		t.Errorf("detail must carry engine sources")
	}

	if state != string(task.StateCompleted) {
		t.Errorf("polled state = %s", state)
	}
}

func TestUnknownTaskIsABusinessError(t *testing.T) {
	repo := makeRepo(t)
	h := newHarness(t, repo)

	out := call[api.StatusOutput](t, h, "get_task_status", map[string]any{"task_id": "nope"})
	if out.Success {
		t.Fatal("unknown task must not report success")
	}
	if out.Error == nil || out.Error.Code != string(task.CodeTaskNotFound) {
		t.Fatalf("expected TASK_NOT_FOUND, got %+v", out.Error)
	}
}

func TestFixRejectsBranchNameAsRef(t *testing.T) {
	repo := makeRepo(t)
	h := newHarness(t, repo)

	scanOut := call[api.ScanOutput](t, h, "scan_incremental", map[string]any{
		"repo_url": repo, "head_ref": "HEAD", "engines": []string{"mock"},
	})
	waitTerminal(t, h, scanOut.TaskID)

	rep := call[api.ReportOutput](t, h, "get_scan_report", map[string]any{"task_id": scanOut.TaskID})
	vid := rep.Items[0].VulnID

	out := call[api.FixOutput](t, h, "fix_vulnerability", map[string]any{
		"vuln_id": vid, "repo_url": repo, "ref": "main",
	})
	if out.Success {
		t.Fatal("a branch name must be rejected: it can move under the fix")
	}
	if out.Error == nil || out.Error.Code != string(task.CodeRefNotFound) {
		t.Fatalf("expected REF_NOT_FOUND, got %+v", out.Error)
	}
}

func TestFixRejectsUnlistedVerifyCommand(t *testing.T) {
	repo := makeRepo(t)
	h := newHarness(t, repo)

	scanOut := call[api.ScanOutput](t, h, "scan_incremental", map[string]any{
		"repo_url": repo, "head_ref": "HEAD", "engines": []string{"mock"},
	})
	waitTerminal(t, h, scanOut.TaskID)
	rep := call[api.ReportOutput](t, h, "get_scan_report", map[string]any{"task_id": scanOut.TaskID})

	shaOut, _ := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	sha := string(shaOut[:len(shaOut)-1])

	out := call[api.FixOutput](t, h, "fix_vulnerability", map[string]any{
		"vuln_id": rep.Items[0].VulnID, "repo_url": repo, "ref": sha,
		"verify_commands": []string{"rm -rf /"},
	})
	if out.Success {
		t.Fatal("arbitrary commands must never reach the sandbox")
	}
	if out.Error == nil || out.Error.Code != string(task.CodeVerifyFailed) {
		t.Fatalf("expected VERIFY_FAILED, got %+v", out.Error)
	}
}

func waitTerminal(t *testing.T, h *harness, taskID string) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		out := call[api.StatusOutput](t, h, "get_task_status", map[string]any{"task_id": taskID})
		if !out.Success {
			t.Fatalf("status failed: %+v", out)
		}
		if out.State == string(task.StateCompleted) || out.State == string(task.StatePartial) ||
			out.State == string(task.StateFailed) || out.State == string(task.StateSkipped) {
			return out.State
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("task %s did not reach a terminal state", taskID)
	return ""
}
