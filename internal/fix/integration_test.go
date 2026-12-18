package fix_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ratchet/internal/core/scope"
	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
	"ratchet/internal/engine/external"
	"ratchet/internal/fix"
	"ratchet/internal/rescan"
	"ratchet/internal/sandbox"
	"ratchet/internal/task"
)

const vulnerableFile = `class A {
    void f(String n) {
        st.execute("q" + n);
    }
}
`

const patchedFile = `class A {
    void f(String n) {
        st.execute("q ?", n);
    }
}
`

// requireGit also pins the committer identity into the process environment:
// sandbox commands inherit os.Environ(), so this is what lets the sandbox commit.
func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is required for this test")
	}
	for _, kv := range [][2]string{
		{"GIT_AUTHOR_NAME", "t"}, {"GIT_AUTHOR_EMAIL", "t@example.com"},
		{"GIT_COMMITTER_NAME", "t"}, {"GIT_COMMITTER_EMAIL", "t@example.com"},
	} {
		t.Setenv(kv[0], kv[1])
	}
}

func gitT(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func makeVulnerableRepo(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "A.java"), []byte(vulnerableFile), 0o644); err != nil {
		t.Fatal(err)
	}
	gitT(t, dir, "init", "-q")
	gitT(t, dir, "add", ".")
	gitT(t, dir, "commit", "-q", "-m", "init")
	return dir, gitT(t, dir, "rev-parse", "HEAD")
}

// contentScanner behaves like a real engine: it looks at the code in front of it
// and reports only what is still there. That is what makes the rescan meaningful.
type contentScanner struct{}

func (contentScanner) Run(_ context.Context, dir string, argv []string, _ []string, _ time.Duration) (string, error) {
	var out string
	for _, a := range argv {
		if strings.HasSuffix(a, ".sarif") {
			out = a
		}
	}
	data, _ := os.ReadFile(filepath.Join(dir, "src", "A.java"))

	results := []map[string]any{}
	if strings.Contains(string(data), `"q" + n`) {
		results = append(results, map[string]any{
			"ruleId": "sqli", "ruleIndex": 0, "level": "error",
			"message": map[string]any{"text": "SQL built from input"},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": "src/A.java"},
					"region":           map[string]any{"startLine": 3, "snippet": map[string]any{"text": `st.execute("q" + n);`}},
				},
				"logicalLocations": []map[string]any{{"fullyQualifiedName": "A#f()"}},
			}},
		})
	}

	doc := map[string]any{
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{"driver": map[string]any{
				"name": "scanner",
				"rules": []map[string]any{{
					"id": "sqli", "properties": map[string]any{"tags": []string{"CWE-89"}, "security-severity": "8.8"},
				}},
			}},
			"results": results,
		}},
	}
	body, _ := json.Marshal(doc)
	return "", os.WriteFile(out, body, 0o644)
}

type fakePublisher struct {
	got fix.PublishRequest
	url string
	err error
}

func (f *fakePublisher) Publish(_ context.Context, req fix.PublishRequest) (fix.PublishResult, error) {
	f.got = req
	if f.err != nil {
		return fix.PublishResult{Pushed: true}, f.err
	}
	return fix.PublishResult{Pushed: true, MRURL: f.url}, nil
}

type patchPlanner struct{}

func (patchPlanner) Plan(context.Context, fix.PlanRequest) (fix.Patch, error) {
	return fix.Patch{
		Diff: "--- a/src/A.java\n+++ b/src/A.java\n@@ -1,5 +1,5 @@\n class A {\n" +
			"     void f(String n) {\n-        st.execute(\"q\" + n);\n+        st.execute(\"q ?\", n);\n     }\n }\n",
		Explanation: "use a bind parameter",
	}, nil
}

func TestEndToEndFixClosesTheLoop(t *testing.T) {
	requireGit(t)

	repo, sha := makeVulnerableRepo(t)
	scanner := &external.Engine{
		NameStr: "scanner", Argv: []string{"scanner", "{out}", "{dir}"},
		OutName: "scan.sarif", Runner: contentScanner{},
	}

	// The target must be exactly what the scanner reports for the current code.
	artifact, err := scanner.Scan(context.Background(), engine.Request{RepoDir: repo})
	if err != nil {
		t.Fatalf("initial scan: %v", err)
	}
	raws, err := scanner.Normalize(artifact)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if len(raws) != 1 {
		t.Fatalf("expected one finding before the fix, got %d", len(raws))
	}
	id, fp, quality := vuln.BuildIdentity(raws[0])
	target := vuln.Finding{
		VulnID: id, ContentFP: fp, CWE: "CWE-89", Severity: vuln.SeverityHigh,
		Path: "src/A.java", Symbol: "A#f()", IdentityQuality: quality,
	}

	tk := &task.Task{
		ID: "fix_e2e", Type: task.TypeFix, RepoDir: repo, Ref: sha,
		VulnID: id, Target: &target, MaxIterations: 2, CommitMode: "branch",
		VerifyCommands: []string{"git_rev_parse"},
	}

	pub := &fakePublisher{url: "https://gitlab.example.com/grp/proj/-/merge_requests/1"}
	err = fix.Run(context.Background(), tk, fix.Deps{
		Sandbox:   sandbox.Local{},
		Planner:   patchPlanner{},
		Rescanner: &rescan.Scanner{Adapter: scanner, Baseline: []vuln.Finding{target}},
		Publisher: pub,
		Git:       scope.ExecGit{},
	})
	if err != nil {
		t.Fatalf("fix: %v", err)
	}

	if tk.State != task.StateCompleted {
		t.Fatalf("state = %s (%s: %s), result=%+v", tk.State, tk.ErrorCode, tk.ErrorMsg, tk.Result)
	}
	if tk.Result == nil || !tk.Result.Patched || tk.Result.CommitSHA == "" {
		t.Fatalf("fix did not commit: %+v", tk.Result)
	}
	if !strings.HasPrefix(tk.Result.Branch, "fix/") {
		t.Errorf("branch = %q", tk.Result.Branch)
	}
	if tk.Result.PRURL == "" {
		t.Errorf("publisher result was discarded: %+v", tk.Result)
	}
	if pub.got.Branch != tk.Result.Branch || pub.got.Dir == "" {
		t.Errorf("publisher received the wrong request: %+v", pub.got)
	}
	if !strings.Contains(pub.got.Description, target.VulnID) {
		t.Errorf("MR body must carry the evidence: %s", pub.got.Description)
	}

	// The command audit table must hold what the real sandbox printed.
	var sawRevParse, sawVerify bool
	for _, c := range tk.Commands {
		if c.Kind == string(sandbox.CmdGitRevParse) && c.ExitCode == 0 && strings.TrimSpace(c.Stdout) != "" {
			if c.Stage == "verifying" {
				sawVerify = true
			}
			if c.Stage == "committing" {
				sawRevParse = true
			}
		}
	}
	if len(tk.Commands) == 0 || !sawRevParse || !sawVerify {
		t.Errorf("command audit table is missing sandbox output: %+v", tk.Commands)
	}

	// The patch must have been reverted in the source repo: the sandbox is a
	// clone, so the real checkout stays untouched until a human merges the MR.
	original, _ := os.ReadFile(filepath.Join(repo, "src", "A.java"))
	if string(original) != vulnerableFile {
		t.Errorf("source repository was modified by the fix")
	}
}

func TestEndToEndFixRefusesPatchThatDoesNotHelp(t *testing.T) {
	requireGit(t)

	repo, sha := makeVulnerableRepo(t)
	scanner := &external.Engine{
		NameStr: "scanner", Argv: []string{"scanner", "{out}", "{dir}"},
		OutName: "scan.sarif", Runner: contentScanner{},
	}

	artifact, err := scanner.Scan(context.Background(), engine.Request{RepoDir: repo})
	if err != nil {
		t.Fatalf("initial scan: %v", err)
	}
	raws, err := scanner.Normalize(artifact)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	id, fp, quality := vuln.BuildIdentity(raws[0])
	target := vuln.Finding{
		VulnID: id, ContentFP: fp, CWE: "CWE-89", Severity: vuln.SeverityHigh,
		Path: "src/A.java", Symbol: "A#f()", IdentityQuality: quality,
	}

	tk := &task.Task{
		ID: "fix_noop", Type: task.TypeFix, RepoDir: repo, Ref: sha,
		VulnID: id, MaxIterations: 2, CommitMode: "branch",
		VerifyCommands: []string{"git_rev_parse"}, Target: &target,
	}

	// The planner returns a patch that changes nothing relevant, so the scanner
	// still reports the finding and the loop must revert and escalate.
	err = fix.Run(context.Background(), tk, fix.Deps{
		Sandbox:   sandbox.Local{},
		Planner:   noopPlanner{},
		Rescanner: &rescan.Scanner{Adapter: scanner},
		Git:       scope.ExecGit{},
	})
	if err != nil {
		t.Fatalf("fix: %v", err)
	}
	if tk.State != task.StateNeedHuman {
		t.Fatalf("state = %s, want need_human", tk.State)
	}
	if tk.Result == nil || !strings.Contains(tk.Result.Reason, "still present") {
		t.Fatalf("unhelpful patch must be reported, got %+v", tk.Result)
	}
}

type noopPlanner struct{}

func (noopPlanner) Plan(context.Context, fix.PlanRequest) (fix.Patch, error) {
	return fix.Patch{
		Diff: "--- a/src/A.java\n+++ b/src/A.java\n@@ -1,5 +1,5 @@\n class A {\n" +
			"     void f(String n) {\n-        st.execute(\"q\" + n);\n+        st.execute(\"q\" + n); // touched\n     }\n }\n",
	}, nil
}
