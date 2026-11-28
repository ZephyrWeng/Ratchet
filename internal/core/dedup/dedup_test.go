package dedup

import (
	"testing"

	"ratchet/internal/core/vuln"
)

func TestCrossEngineAssertionsMergeIntoOneFinding(t *testing.T) {
	raws := []vuln.Raw{
		{Engine: "fortify", RuleID: "SQL_Injection", CWE: "CWE-89", Severity: vuln.SeverityHigh,
			Path: "src/A.java", Symbol: "A#f()", Line: 10, Sink: `execute("..."+x)`},
		{Engine: "semgrep", RuleID: "java.sql-string", CWE: "CWE-89", Severity: vuln.SeverityCritical,
			Path: "./src/A.java", Symbol: "A#f()", Line: 12, Sink: `execute("..."+x)`},
	}

	fs := Build(raws)
	if len(fs) != 1 {
		t.Fatalf("expected one merged finding, got %d", len(fs))
	}
	if len(fs[0].Sources) != 2 {
		t.Errorf("both engine assertions must be preserved, got %d", len(fs[0].Sources))
	}
	if fs[0].Severity != vuln.SeverityCritical {
		t.Errorf("merge must keep the highest severity, got %s", fs[0].Severity)
	}
	if fs[0].StartLine != 10 {
		t.Errorf("merge should keep the earliest line, got %d", fs[0].StartLine)
	}
}

func TestDifferentMethodsDoNotMerge(t *testing.T) {
	raws := []vuln.Raw{
		{CWE: "CWE-89", Path: "src/A.java", Symbol: "A#f()", Sink: "a"},
		{CWE: "CWE-89", Path: "src/A.java", Symbol: "A#g()", Sink: "b"},
	}
	if got := len(Build(raws)); got != 2 {
		t.Fatalf("expected 2 findings, got %d", got)
	}
}

func TestFindingsSortedBySeverityThenPath(t *testing.T) {
	raws := []vuln.Raw{
		{CWE: "CWE-1", Path: "z.java", Symbol: "z()", Severity: vuln.SeverityLow},
		{CWE: "CWE-2", Path: "a.java", Symbol: "a()", Severity: vuln.SeverityCritical},
	}
	fs := Build(raws)
	if fs[0].Severity != vuln.SeverityCritical {
		t.Fatalf("critical must come first, got %s", fs[0].Severity)
	}
}

func TestProducerFingerprintIsPreservedOnSource(t *testing.T) {
	raws := []vuln.Raw{{
		Engine: "semgrep", RuleID: "r", CWE: "CWE-89", Path: "src/A.java", Symbol: "A#f()",
		ProducerFP: "matchBasedId/v1=abc",
	}}
	fs := Build(raws)
	if len(fs) != 1 || len(fs[0].Sources) != 1 {
		t.Fatalf("unexpected result: %+v", fs)
	}
	if fs[0].Sources[0].ProducerFP != "matchBasedId/v1=abc" {
		t.Errorf("producer fingerprint lost during dedup: %+v", fs[0].Sources[0])
	}
}
