package fix_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ratchet/internal/core/scope"
	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
	"ratchet/internal/engine/external"
	"ratchet/internal/fix"
	"ratchet/internal/rescan"
	"ratchet/internal/sandbox"
	"ratchet/internal/task"
	"ratchet/internal/vcs/gitlab"
)

// The unit tests prove the publisher talks to GitLab correctly; this one proves
// the whole chain does — the branch really lands on a remote, and the merge
// request carries the branch that was pushed.
func TestFixPushesBranchAndOpensMergeRequest(t *testing.T) {
	requireGit(t)

	repo, sha := makeVulnerableRepo(t)

	remote := filepath.Join(t.TempDir(), "remote.git")
	if out, err := exec.Command("git", "init", "--bare", "--quiet", remote).CombinedOutput(); err != nil {
		t.Fatalf("init bare: %v\n%s", err, out)
	}

	var mu sync.Mutex
	var form url.Values
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		form = r.PostForm
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"web_url": "https://gitlab.example.com/grp/proj/-/merge_requests/7",
		})
	}))
	defer api.Close()

	scanner := &external.Engine{
		NameStr: "scanner", Argv: []string{"scanner", "{out}", "{dir}"},
		OutName: "scan.sarif", Runner: contentScanner{},
	}
	artifact, err := scanner.Scan(context.Background(), engine.Request{RepoDir: repo})
	if err != nil {
		t.Fatal(err)
	}
	raws, err := scanner.Normalize(artifact)
	if err != nil {
		t.Fatal(err)
	}
	id, fp, quality := vuln.BuildIdentity(raws[0])
	target := vuln.Finding{
		VulnID: id, ContentFP: fp, CWE: "CWE-89", Severity: vuln.SeverityHigh,
		Path: "src/A.java", Symbol: "A#f()", IdentityQuality: quality,
	}

	tk := &task.Task{
		ID: "fix_publish", Type: task.TypeFix, RepoDir: repo, Ref: sha,
		VulnID: id, Target: &target, MaxIterations: 2, CommitMode: "branch",
		VerifyCommands: []string{"git_rev_parse"},
		PRTargetBranch: "main",
	}

	publisher := gitlab.FixPublisher{P: &gitlab.Publisher{
		BaseURL: api.URL, ProjectID: "grp/proj", RemoteURL: remote,
	}}
	if err := fix.Run(context.Background(), tk, fix.Deps{
		Sandbox:   sandbox.Local{},
		Planner:   patchPlanner{},
		Rescanner: &rescan.Scanner{Adapter: scanner, Baseline: []vuln.Finding{target}},
		Publisher: publisher,
		Git:       scope.ExecGit{},
	}); err != nil {
		t.Fatalf("fix: %v", err)
	}

	if tk.State != task.StateCompleted {
		t.Fatalf("state = %s (%s: %s)", tk.State, tk.ErrorCode, tk.ErrorMsg)
	}
	if tk.Result == nil || tk.Result.PRURL == "" {
		t.Fatalf("merge request url not recorded: %+v", tk.Result)
	}
	if !strings.HasSuffix(tk.Result.PRURL, "/merge_requests/7") {
		t.Errorf("PRURL = %q", tk.Result.PRURL)
	}

	// The branch must exist on the remote, not merely locally in the sandbox.
	out, err := exec.Command("git", "-C", remote, "rev-parse", "--verify", "refs/heads/"+tk.Result.Branch).CombinedOutput()
	if err != nil {
		t.Fatalf("branch %s was not pushed: %v\n%s", tk.Result.Branch, err, out)
	}
	if got := strings.TrimSpace(string(out)); got != tk.Result.CommitSHA {
		t.Errorf("remote head %s, task reports %s", got, tk.Result.CommitSHA)
	}

	mu.Lock()
	defer mu.Unlock()
	if form.Get("source_branch") != tk.Result.Branch {
		t.Errorf("source_branch = %q, want %q", form.Get("source_branch"), tk.Result.Branch)
	}
	if form.Get("target_branch") != "main" {
		t.Errorf("target_branch = %q", form.Get("target_branch"))
	}
	if form.Get("title") == "" {
		t.Error("merge request has no title")
	}
	if !strings.Contains(form.Get("description"), target.VulnID) {
		t.Errorf("merge request body lacks the vulnerability id: %q", form.Get("description"))
	}
}
