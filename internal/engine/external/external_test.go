package external

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ratchet/internal/engine"
)

const sarifFixture = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep","rules":[
{"id":"r1","properties":{"tags":["CWE-89"],"security-severity":"8.8"}}]}},
"results":[{"ruleId":"r1","ruleIndex":0,"level":"error","message":{"text":"sqli"},
"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/A.java"},
"region":{"startLine":7,"snippet":{"text":"execute(q)"}}},
"logicalLocations":[{"fullyQualifiedName":"A#f()"}]}]}]}]}`

type fakeRunner struct {
	write    bool
	body     string
	failWith error
	lastArgv []string
	lastDir  string
}

func (f *fakeRunner) Run(_ context.Context, dir string, argv []string, _ []string, _ time.Duration) (string, error) {
	f.lastArgv = argv
	f.lastDir = dir
	if f.failWith != nil {
		return "scanner exploded", f.failWith
	}
	if f.write {
		for _, a := range argv {
			if strings.HasSuffix(a, ".sarif") {
				if err := os.WriteFile(a, []byte(f.body), 0o644); err != nil {
					return "", err
				}
			}
		}
	}
	return "ok", nil
}

func newEngine(r Runner) *Engine {
	return &Engine{
		NameStr: "semgrep", Argv: []string{"semgrep", "--sarif", "{out}", "{dir}"},
		OutName: "report.sarif", Runner: r,
	}
}

func TestScanNormalizesProducedReport(t *testing.T) {
	dir := t.TempDir()
	r := &fakeRunner{write: true, body: sarifFixture}
	e := newEngine(r)

	artifact, err := e.Scan(context.Background(), engine.Request{RepoDir: dir})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	raws, err := e.Normalize(artifact)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if len(raws) != 1 || raws[0].CWE != "CWE-89" || raws[0].Engine != "semgrep" {
		t.Fatalf("unexpected raws: %+v", raws)
	}

	// The report is consumed into memory and removed, so scanning does not
	// litter the working tree.
	if _, err := os.Stat(filepath.Join(dir, "report.sarif")); !os.IsNotExist(err) {
		t.Errorf("report should be cleaned up after ingestion")
	}
}

func TestPlaceholdersAreExpanded(t *testing.T) {
	dir := t.TempDir()
	r := &fakeRunner{write: true, body: sarifFixture}
	e := newEngine(r)

	if _, err := e.Scan(context.Background(), engine.Request{RepoDir: dir}); err != nil {
		t.Fatalf("scan: %v", err)
	}
	joined := strings.Join(r.lastArgv, " ")
	if !strings.Contains(joined, filepath.ToSlash(dir)) {
		t.Errorf("{dir} not expanded: %v", r.lastArgv)
	}
	if !strings.Contains(joined, "report.sarif") {
		t.Errorf("{out} not expanded: %v", r.lastArgv)
	}
}

func TestRunnerFailureIsReported(t *testing.T) {
	e := newEngine(&fakeRunner{failWith: errors.New("exit 2")})

	_, err := e.Scan(context.Background(), engine.Request{RepoDir: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("expected failure, got %v", err)
	}
}

// The important one: a stale report from an earlier run must never be mistaken
// for this run's output.
func TestStaleReportIsNeverReused(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, "report.sarif")
	if err := os.WriteFile(stale, []byte(sarifFixture), 0o644); err != nil {
		t.Fatal(err)
	}

	e := newEngine(&fakeRunner{write: false})
	if _, err := e.Scan(context.Background(), engine.Request{RepoDir: dir}); err == nil {
		t.Fatal("a missing report must be an error even when a stale one exists")
	}
}

func TestInvalidSarifIsRejected(t *testing.T) {
	dir := t.TempDir()
	e := newEngine(&fakeRunner{write: true, body: "not json"})

	artifact, err := e.Scan(context.Background(), engine.Request{RepoDir: dir})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if _, err := e.Normalize(artifact); err == nil {
		t.Fatal("invalid SARIF must be rejected, not silently empty")
	}
}

func TestEmptyArgvFails(t *testing.T) {
	e := &Engine{NameStr: "x"}
	if _, err := e.Scan(context.Background(), engine.Request{RepoDir: t.TempDir()}); err == nil {
		t.Fatal("engine without argv must fail")
	}
}

func TestExpandedPathsUseForwardSlashes(t *testing.T) {
	dir := t.TempDir()
	r := &fakeRunner{write: true, body: sarifFixture}
	e := newEngine(r)

	if _, err := e.Scan(context.Background(), engine.Request{RepoDir: dir}); err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, a := range r.lastArgv {
		if strings.Contains(a, `\`) {
			t.Errorf("a bind-mount path kept backslashes: %q", a)
		}
	}
}
