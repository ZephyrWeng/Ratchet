package gateway

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeRunner struct {
	findings  map[string]int
	fail      map[string]bool
	calls     int
	lastFiles []string
}

func (f *fakeRunner) Run(ctx context.Context, dir, engine, out string, files []string) (RunResult, error) {
	f.calls++
	f.lastFiles = files
	if f.fail[engine] {
		return RunResult{}, errors.New("engine exploded")
	}
	n := f.findings[engine]
	results := make([]string, n)
	for i := range results {
		results[i] = "{}"
	}
	body := `{"runs":[{"results":[` + strings.Join(results, ",") + `]}]}`
	if err := os.WriteFile(out, []byte(body), 0o644); err != nil {
		return RunResult{}, err
	}
	return RunResult{Findings: n}, nil
}

func waitFor(t *testing.T, m *Manager, id string) *Job {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		job, ok := m.Get(id)
		if !ok {
			t.Fatalf("job %s vanished", id)
		}
		if job.Status != StatusQueued && job.Status != StatusRunning {
			return job
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("job %s did not finish", id)
	return nil
}

func TestSubmitDefaultsToBothEngines(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(Config{WorkDir: dir, AllowRoots: []string{dir}}, &fakeRunner{})

	job, err := m.Submit(Request{Source: Source{Kind: "path", Path: dir}})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if got := strings.Join(job.Request.Engines, ","); got != "semgrep,trivy" {
		t.Errorf("engines = %s", got)
	}
}

func TestUnknownEngineIsRejectedAtSubmit(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(Config{WorkDir: dir, AllowRoots: []string{dir}}, &fakeRunner{})

	_, err := m.Submit(Request{Source: Source{Kind: "path", Path: dir}, Engines: []string{"codeql"}})
	if !errors.Is(err, ErrUnknownEngine) {
		t.Fatalf("err = %v, want ErrUnknownEngine", err)
	}
}

func TestPathOutsideAllowRootsIsRejected(t *testing.T) {
	allowed := t.TempDir()
	outside := t.TempDir()
	m := NewManager(Config{WorkDir: t.TempDir(), AllowRoots: []string{allowed}}, &fakeRunner{})

	_, err := m.Submit(Request{Source: Source{Kind: "path", Path: outside}})
	if !errors.Is(err, ErrPathDenied) {
		t.Fatalf("err = %v, want ErrPathDenied", err)
	}
}

func TestQueueFullIsReportedNotDropped(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(Config{WorkDir: dir, MaxQueued: 1, AllowRoots: []string{dir}}, &fakeRunner{})

	if _, err := m.Submit(Request{Source: Source{Kind: "path", Path: dir}}); err != nil {
		t.Fatalf("first submit: %v", err)
	}
	_, err := m.Submit(Request{Source: Source{Kind: "path", Path: dir}})
	if !errors.Is(err, ErrQueueFull) {
		t.Fatalf("err = %v, want ErrQueueFull", err)
	}
}

func TestScanProducesFindingsAndReports(t *testing.T) {
	dir := t.TempDir()
	runner := &fakeRunner{findings: map[string]int{"semgrep": 3, "trivy": 9}}
	m := NewManager(Config{WorkDir: dir, AllowRoots: []string{dir}}, runner)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)

	job, err := m.Submit(Request{Source: Source{Kind: "path", Path: dir}, Engines: []string{"semgrep", "trivy"}})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	done := waitFor(t, m, job.ID)

	if done.Status != StatusSucceeded {
		t.Fatalf("status = %s (%s)", done.Status, done.Error)
	}
	if len(done.Results) != 2 {
		t.Fatalf("results = %+v", done.Results)
	}
	if done.Results[0].Findings != 3 || done.Results[1].Findings != 9 {
		t.Errorf("findings = %+v", done.Results)
	}
	if _, ok := m.SARIFPath(job.ID, "semgrep"); !ok {
		t.Error("semgrep report path not resolvable")
	}
}

func TestOneFailedEngineStillReturnsTheOther(t *testing.T) {
	dir := t.TempDir()
	runner := &fakeRunner{
		findings: map[string]int{"semgrep": 2},
		fail:     map[string]bool{"trivy": true},
	}
	m := NewManager(Config{WorkDir: dir, AllowRoots: []string{dir}}, runner)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)

	job, _ := m.Submit(Request{Source: Source{Kind: "path", Path: dir}})
	done := waitFor(t, m, job.ID)

	// Half a report is still worth having, but the failure must be visible.
	if done.Status != StatusSucceeded {
		t.Fatalf("status = %s", done.Status)
	}
	if !strings.Contains(done.Error, "1 of 2") {
		t.Errorf("partial failure not reported: %q", done.Error)
	}
	if done.Results[1].Error == "" {
		t.Error("failed engine carries no error")
	}
}

func TestEveryEngineFailingIsAFailure(t *testing.T) {
	dir := t.TempDir()
	runner := &fakeRunner{fail: map[string]bool{"semgrep": true, "trivy": true}}
	m := NewManager(Config{WorkDir: dir, AllowRoots: []string{dir}}, runner)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)

	job, _ := m.Submit(Request{Source: Source{Kind: "path", Path: dir}})
	if done := waitFor(t, m, job.ID); done.Status != StatusFailed {
		t.Fatalf("status = %s", done.Status)
	}
}

func TestCancelBeforeStart(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(Config{WorkDir: dir, MaxQueued: 4, AllowRoots: []string{dir}}, &fakeRunner{})

	job, _ := m.Submit(Request{Source: Source{Kind: "path", Path: dir}})
	if !m.Cancel(job.ID) {
		t.Fatal("cancel returned false for a queued job")
	}
	if got, _ := m.Get(job.ID); got.Status != StatusCanceled {
		t.Fatalf("status = %s", got.Status)
	}
}

func TestGitHostAllowlist(t *testing.T) {
	cases := []struct {
		url     string
		allowed []string
		ok      bool
	}{
		{"https://github.com/a/b.git", []string{"github.com"}, true},
		{"https://gitee.com/a/b.git", []string{"github.com"}, false},
		{"git@github.com:a/b.git", []string{"github.com"}, true},
		{"http://169.254.169.254/latest", []string{"github.com"}, false},
		{"file:///etc/passwd", nil, false},
	}
	for _, c := range cases {
		err := checkGitURL(c.url, c.allowed)
		if c.ok && err != nil {
			t.Errorf("%s: unexpected error %v", c.url, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%s: expected rejection", c.url)
		}
	}
}

func TestCountSARIF(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "r.sarif")
	body := `{"runs":[{"results":[{},{}]},{"results":[{}]}]}`
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	n, err := countSARIF(p)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 3 {
		t.Errorf("count = %d, want 3", n)
	}
}

type dirRecorder struct {
	dir string
}

func (d *dirRecorder) Run(ctx context.Context, dir, engine, out string, files []string) (RunResult, error) {
	d.dir = dir
	return RunResult{}, os.WriteFile(out, []byte(`{"runs":[]}`), 0o644)
}

// A path source must be scanned where it lives. Running the engines in the job
// workspace instead produces a clean report from an empty directory, which looks
// exactly like a repository with no findings.
func TestPathSourceScansTheGivenDirectory(t *testing.T) {
	target := t.TempDir()
	work := t.TempDir()
	rec := &dirRecorder{}

	m := NewManager(Config{WorkDir: work, AllowRoots: []string{target}}, rec)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)

	job, err := m.Submit(Request{Source: Source{Kind: "path", Path: target}, Engines: []string{"semgrep"}})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	waitFor(t, m, job.ID)

	want, _ := filepath.EvalSymlinks(target)
	if rec.dir != want {
		t.Fatalf("engines ran in %q, want %q", rec.dir, want)
	}
}

func TestNormalizeFiles(t *testing.T) {
	ok := []string{"src/A.java", "./src/B.java", "src/../src/C.java"}
	got, err := normalizeFiles(ok)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 3 || got[1] != "src/B.java" || got[2] != "src/C.java" {
		t.Fatalf("normalized = %v", got)
	}

	bad := [][]string{
		{"../outside.java"},
		{"/etc/passwd"},
		{"-rf"},
		{"src/../../escape.java"},
	}
	for _, in := range bad {
		if _, err := normalizeFiles(in); !errors.Is(err, ErrBadFile) {
			t.Errorf("%v: expected ErrBadFile, got %v", in, err)
		}
	}
}

func TestFilesReachTheRunner(t *testing.T) {
	dir := t.TempDir()
	runner := &fakeRunner{findings: map[string]int{"semgrep": 1}}
	m := NewManager(Config{WorkDir: dir, AllowRoots: []string{dir}}, runner)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)

	job, err := m.Submit(Request{
		Source:  Source{Kind: "path", Path: dir},
		Engines: []string{"semgrep"},
		Files:   []string{"src/A.java"},
	})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	waitFor(t, m, job.ID)

	if len(runner.lastFiles) != 1 || runner.lastFiles[0] != "src/A.java" {
		t.Fatalf("runner saw %v", runner.lastFiles)
	}
}
