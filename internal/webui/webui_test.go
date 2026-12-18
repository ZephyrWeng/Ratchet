package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ratchet/internal/core/vuln"
	"ratchet/internal/task"
)

func seedStore(t *testing.T) task.Store {
	t.Helper()
	store, err := task.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	fixed := &task.Task{
		ID: "fix_done", Type: task.TypeFix, State: task.StateCompleted,
		RepoURL: "/srv/repos/webgoat", Ref: "abc123", Iteration: 1, MaxIterations: 3,
		Target:    &vuln.Finding{VulnID: "v1", CWE: "CWE-89", Severity: vuln.SeverityHigh, Path: "src/Lesson5a.java", StartLine: 52},
		CreatedAt: now.Add(-3 * time.Minute),
		Logs: []task.LogEntry{
			{At: now.Add(-2 * time.Minute), Level: "info", Stage: "preparing", Message: "sandbox at abc123"},
			{At: now.Add(-110 * time.Second), Level: "info", Stage: "editing", Message: "edited [src/Lesson5a.java]"},
			{At: now.Add(-60 * time.Second), Level: "info", Stage: "verifying", Message: "mvn_offline_compile exit 0 in 39.0s"},
			{At: now.Add(-20 * time.Second), Level: "info", Stage: "committing", Message: "commit deadbeef"},
		},
		Result: &task.FixResult{Patched: true, Branch: "fix/CWE-89-abc", CommitSHA: "deadbeefdeadbeef", Diff: "+a\n-b\n"},
	}
	blocked := &task.Task{
		ID: "fix_human", Type: task.TypeFix, State: task.StateNeedHuman,
		RepoURL: "grp/repo-b", Ref: "def456", Iteration: 1, MaxIterations: 2,
		Target:    &vuln.Finding{VulnID: "v2", CWE: "CWE-79", Severity: vuln.SeverityMedium, Path: "src/X.java", StartLine: 7},
		CreatedAt: now.Add(-1 * time.Minute),
		Result:    &task.FixResult{Reason: "verification failed (mvn_offline_test): boom"},
	}
	scan := &task.Task{
		ID: "scan_one", Type: task.TypeScan, State: task.StateCompleted,
		RepoURL: "/srv/repos/dvja", CreatedAt: now,
		Findings: []vuln.Finding{{VulnID: "f1", CWE: "CWE-89", Severity: vuln.SeverityHigh, Path: "a.java"}},
	}
	for _, tk := range []*task.Task{fixed, blocked, scan} {
		if err := store.Save(tk); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

func do(t *testing.T, h http.Handler, method, path, user, pass string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if pass != "" {
		req.SetBasicAuth(user, pass)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestAuthIsRequiredWhenPasswordIsSet(t *testing.T) {
	h := Handler(seedStore(t), Options{Password: "secret"})

	rr := do(t, h, "GET", "/api/tasks", "", "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("no credentials: status %d, want 401", rr.Code)
	}
	if rr.Header().Get("WWW-Authenticate") == "" {
		t.Error("401 must challenge with WWW-Authenticate so a browser can prompt")
	}
	if rr := do(t, h, "GET", "/api/tasks", "any", "wrong"); rr.Code != http.StatusUnauthorized {
		t.Errorf("wrong password: status %d", rr.Code)
	}
	if rr := do(t, h, "GET", "/api/tasks", "any", "secret"); rr.Code != http.StatusOK {
		t.Errorf("correct password: status %d", rr.Code)
	}
}

func TestTasksAreListedNewestFirstWithSummaries(t *testing.T) {
	h := Handler(seedStore(t), Options{Password: "pw"})
	rr := do(t, h, "GET", "/api/tasks", "u", "pw")
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d", rr.Code)
	}
	var body struct {
		Tasks []summary `json:"tasks"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Tasks) != 3 {
		t.Fatalf("tasks = %d, want 3", len(body.Tasks))
	}
	if body.Tasks[0].ID != "scan_one" || body.Tasks[2].ID != "fix_done" {
		t.Fatalf("order = %s, %s, %s", body.Tasks[0].ID, body.Tasks[1].ID, body.Tasks[2].ID)
	}
	fixed := body.Tasks[2]
	if fixed.Repo != "webgoat" || fixed.CWE != "CWE-89" || fixed.Branch != "fix/CWE-89-abc" || !fixed.Patched {
		t.Errorf("summary fields wrong: %+v", fixed)
	}
	human := body.Tasks[1]
	if human.State != "need_human" || !strings.Contains(human.Reason, "verification failed") {
		t.Errorf("need_human summary loses the reason: %+v", human)
	}
}

func TestTaskDetailCarriesLogsAndDiff(t *testing.T) {
	h := Handler(seedStore(t), Options{})
	rr := do(t, h, "GET", "/api/tasks/fix_done", "", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d", rr.Code)
	}
	var got task.Task
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Logs) != 4 || got.Result == nil || got.Result.Diff == "" {
		t.Fatalf("detail is missing evidence: logs=%d result=%+v", len(got.Logs), got.Result)
	}
	if got.Logs[0].Stage != "preparing" {
		t.Errorf("first log stage = %q", got.Logs[0].Stage)
	}
}

func TestUnknownTaskIsNotFound(t *testing.T) {
	h := Handler(seedStore(t), Options{})
	if rr := do(t, h, "GET", "/api/tasks/nope", "", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", rr.Code)
	}
}

func TestStaticPageAndSecurityHeadersAreServed(t *testing.T) {
	h := Handler(seedStore(t), Options{})
	rr := do(t, h, "GET", "/", "", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d", rr.Code)
	}
	if !strings.Contains(strings.ToLower(rr.Header().Get("Content-Type")), "text/html") {
		t.Errorf("content-type = %q", rr.Header().Get("Content-Type"))
	}
	if !strings.Contains(rr.Body.String(), "Ratchet") {
		t.Error("index page does not look like the audit UI")
	}
	if csp := rr.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("CSP missing: %q", csp)
	}
	if js := do(t, h, "GET", "/app.js", "", ""); js.Code != http.StatusOK || !strings.Contains(js.Body.String(), "/api/tasks") {
		t.Errorf("app.js not served as expected (status %d)", js.Code)
	}
}

func TestTaskDetailRejectsPathTraversalStyleIds(t *testing.T) {
	h := Handler(seedStore(t), Options{})
	if rr := do(t, h, "GET", "/api/tasks/..%2F..%2Fetc%2Fpasswd", "", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("status %d", rr.Code)
	}
}
