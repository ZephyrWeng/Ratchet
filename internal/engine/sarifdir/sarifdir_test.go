package sarifdir

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"ratchet/internal/engine"
)

const sample = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep","rules":[
{"id":"r1","properties":{"tags":["CWE-89"],"security-severity":"8.8"}}]}},
"results":[{"ruleId":"r1","ruleIndex":0,"level":"error","message":{"text":"sqli"},
"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/A.java"},
"region":{"startLine":4,"snippet":{"text":"execute(q)"}}},
"logicalLocations":[{"fullyQualifiedName":"A#f()"}]}]}]}]}`

func TestScanAndNormalizeDirectory(t *testing.T) {
	dir := t.TempDir()
	reports := filepath.Join(dir, ".ratchet", "reports")
	if err := os.MkdirAll(reports, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reports, "semgrep.sarif"), []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}

	e := New("sarif", "")
	artifact, err := e.Scan(context.Background(), engine.Request{RepoDir: dir})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	raws, err := e.Normalize(artifact)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if len(raws) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(raws))
	}
	if raws[0].Engine != "sarif" || raws[0].CWE != "CWE-89" {
		t.Errorf("unexpected raw: %+v", raws[0])
	}
}

func TestMissingReportDirectoryIsALoudFailure(t *testing.T) {
	e := New("sarif", "")
	if _, err := e.Scan(context.Background(), engine.Request{RepoDir: t.TempDir()}); err == nil {
		t.Fatal("an empty report directory must not look like a clean scan")
	}
}

func TestEmptyDirectoryIsALoudFailure(t *testing.T) {
	dir := t.TempDir()
	reports := filepath.Join(dir, ".ratchet", "reports")
	if err := os.MkdirAll(reports, 0o755); err != nil {
		t.Fatal(err)
	}
	e := New("sarif", "")
	if _, err := e.Scan(context.Background(), engine.Request{RepoDir: dir}); err == nil {
		t.Fatal("a directory without .sarif files must not look like a clean scan")
	}
}
