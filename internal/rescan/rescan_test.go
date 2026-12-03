package rescan

import (
	"context"
	"testing"

	"ratchet/internal/core/vuln"
	"ratchet/internal/engine"
	"ratchet/internal/engine/mock"
)

func rawOf(engineID, cwe, path, symbol, sink string, sev vuln.Severity) vuln.Raw {
	return vuln.Raw{Engine: engineID, RuleID: "r", CWE: cwe, Path: path, Symbol: symbol, Sink: sink, Severity: sev}
}

func targetFrom(r vuln.Raw) vuln.Finding {
	id, fp, q := vuln.BuildIdentity(r)
	return vuln.Finding{VulnID: id, ContentFP: fp, CWE: r.CWE, Path: r.Path, Symbol: r.Symbol,
		IdentityQuality: q, Severity: r.Severity}
}

func TestTargetStillPresent(t *testing.T) {
	raw := rawOf("mock", "CWE-89", "src/A.java", "A#f()", "execute(q)", vuln.SeverityHigh)
	e := &mock.Engine{ID: "mock", Findings: []vuln.Raw{raw}}
	s := &Scanner{Adapter: e}

	res, err := s.Rescan(context.Background(), "/tmp", targetFrom(raw))
	if err != nil {
		t.Fatalf("rescan: %v", err)
	}
	if !res.TargetPresent {
		t.Fatal("target should still be present")
	}
}

func TestTargetGoneAndNothingIntroduced(t *testing.T) {
	target := rawOf("mock", "CWE-89", "src/A.java", "A#f()", "execute(q)", vuln.SeverityHigh)
	e := &mock.Engine{ID: "mock", Findings: nil}
	s := &Scanner{Adapter: e, Baseline: []vuln.Finding{targetFrom(target)}}

	res, err := s.Rescan(context.Background(), "/tmp", targetFrom(target))
	if err != nil {
		t.Fatalf("rescan: %v", err)
	}
	if res.TargetPresent || len(res.Introduced) != 0 {
		t.Fatalf("expected a clean fix, got %+v", res)
	}
}

func TestNewHighFindingIsARegression(t *testing.T) {
	target := rawOf("mock", "CWE-89", "src/A.java", "A#f()", "execute(q)", vuln.SeverityHigh)
	regression := rawOf("mock", "CWE-78", "src/A.java", "A#g()", "Runtime.exec(cmd)", vuln.SeverityCritical)

	e := &mock.Engine{ID: "mock", Findings: []vuln.Raw{regression}}
	s := &Scanner{Adapter: e, Baseline: []vuln.Finding{targetFrom(target)}}

	res, err := s.Rescan(context.Background(), "/tmp", targetFrom(target))
	if err != nil {
		t.Fatalf("rescan: %v", err)
	}
	if len(res.Introduced) != 1 || res.Introduced[0].CWE != "CWE-78" {
		t.Fatalf("regression not detected: %+v", res)
	}
}

func TestKnownFindingIsNotARegression(t *testing.T) {
	target := rawOf("mock", "CWE-89", "src/A.java", "A#f()", "execute(q)", vuln.SeverityHigh)
	preExisting := rawOf("mock", "CWE-798", "src/B.java", "B#g()", `pwd="x"`, vuln.SeverityHigh)

	e := &mock.Engine{ID: "mock", Findings: []vuln.Raw{preExisting}}
	s := &Scanner{Adapter: e, Baseline: []vuln.Finding{targetFrom(target), targetFrom(preExisting)}}

	res, err := s.Rescan(context.Background(), "/tmp", targetFrom(target))
	if err != nil {
		t.Fatalf("rescan: %v", err)
	}
	if len(res.Introduced) != 0 {
		t.Fatalf("pre-existing findings must not block a fix: %+v", res.Introduced)
	}
}

func TestNilAdapterFailsLoudly(t *testing.T) {
	s := &Scanner{}
	if _, err := s.Rescan(context.Background(), "/tmp", vuln.Finding{}); err == nil {
		t.Fatal("missing adapter must be an error, not a clean result")
	}
}

func TestScannerUsesTheAdapterOfTheProducingEngine(t *testing.T) {
	raw := rawOf("trivy", "", "pom.xml", "", "", vuln.SeverityHigh)
	target := targetFrom(raw)
	target.Sources = []vuln.Source{{Engine: "trivy"}}

	sast := &mock.Engine{ID: "sast-local"}
	sca := &mock.Engine{ID: "sca-local", Findings: []vuln.Raw{raw}}
	s := &Scanner{Adapters: map[string]engine.Adapter{"semgrep": sast, "trivy": sca}}

	res, err := s.Rescan(context.Background(), "/tmp", target)
	if err != nil {
		t.Fatalf("rescan: %v", err)
	}
	// The SAST adapter reports nothing, so using it would have "cleared" a
	// dependency finding it cannot see.
	if !res.TargetPresent {
		t.Fatal("an SCA target must be rechecked by the SCA engine")
	}
}

func TestScannerRefusesWhenNoAdapterMatchesTheProducingEngine(t *testing.T) {
	raw := rawOf("trivy", "", "pom.xml", "", "", vuln.SeverityHigh)
	target := targetFrom(raw)
	target.Sources = []vuln.Source{{Engine: "trivy"}}

	s := &Scanner{Adapters: map[string]engine.Adapter{"semgrep": &mock.Engine{ID: "sast-local"}}}
	if _, err := s.Rescan(context.Background(), "/tmp", target); err == nil {
		t.Fatal("expected an error rather than a silent 'fixed' verdict")
	}
}

func TestAbsolutePathsAreNormalizedBeforeIdentity(t *testing.T) {
	dir := "/tmp/ratchet-fix-1234"
	raw := rawOf("semgrep-local", "CWE-89", dir+"/src/A.java", "A#f()", "execute(q)", vuln.SeverityHigh)
	base := rawOf("semgrep", "CWE-89", "src/A.java", "A#f()", "execute(q)", vuln.SeverityHigh)

	// The engine sees the sandbox copy, so its URI carries the workspace prefix.
	engineOut := &mock.Engine{ID: "semgrep-local", Findings: []vuln.Raw{raw}}
	s := &Scanner{Adapter: engineOut, Baseline: []vuln.Finding{targetFrom(base)}}

	res, err := s.Rescan(context.Background(), dir, targetFrom(base))
	if err != nil {
		t.Fatalf("rescan: %v", err)
	}
	if !res.TargetPresent {
		t.Fatal("target not recognised after path normalization; the leaf path is identical")
	}
	if len(res.Introduced) != 0 {
		t.Fatalf("pre-existing finding counted as introduced: %+v", res.Introduced)
	}
}
