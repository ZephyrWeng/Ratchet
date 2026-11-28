package sarif

import (
	"strings"
	"testing"

	"ratchet/internal/core/vuln"
)

func TestNormalizeSample(t *testing.T) {
	log, err := ParseFile("testdata/sample.sarif")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	raws := Normalize(log, "", "testdata/sample.sarif")
	if len(raws) != 3 {
		t.Fatalf("expected 3 raw findings, got %d", len(raws))
	}

	sql := raws[0]
	if sql.CWE != "CWE-89" {
		t.Errorf("CWE = %q, want CWE-89", sql.CWE)
	}
	if sql.Severity != vuln.SeverityHigh {
		t.Errorf("severity = %q, want high (security-severity 8.8)", sql.Severity)
	}
	if sql.Path != "src/main/java/demo/UserService.java" {
		t.Errorf("path = %q, want normalized path", sql.Path)
	}
	if sql.Symbol != "demo.UserService#findByName(String)" {
		t.Errorf("symbol = %q", sql.Symbol)
	}
	if sql.Line != 14 {
		t.Errorf("line = %d, want 14", sql.Line)
	}
	if sql.Sink == "" {
		t.Errorf("sink must come from region.snippet")
	}
	if sql.ProducerFP != "matchBasedId/v1=d41d8cd98f00b204" {
		t.Errorf("producer fingerprint not preserved: %q", sql.ProducerFP)
	}

	weakPwd := raws[1]
	if weakPwd.CWE != "CWE-798" {
		t.Errorf("cwe-0798 should normalize to CWE-798, got %q", weakPwd.CWE)
	}
	if weakPwd.Path != "src/main/java/demo/UserController.java" {
		t.Errorf("./ prefix not stripped: %q", weakPwd.Path)
	}
}

func TestTwoFindingsInOneFileStaySeparate(t *testing.T) {
	log, err := ParseFile("testdata/sample.sarif")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	raws := Normalize(log, "", "ref")

	first, _, _ := vuln.BuildIdentity(raws[0])
	second, _, _ := vuln.BuildIdentity(raws[2])

	if first == second {
		t.Fatalf("two SQL injections in different methods collapsed into one id")
	}
}

func TestSeverityFallsBackToLevel(t *testing.T) {
	if got := severityOf("error", "", nil); got != vuln.SeverityHigh {
		t.Errorf("error level = %q, want high", got)
	}
	if severityOf("note", "", nil) != vuln.SeverityLow {
		t.Errorf("note level should map to low")
	}
	if severityOf("warning", "", map[string]any{"security-severity": "9.4"}) != vuln.SeverityCritical {
		t.Errorf("security-severity 9.4 should map to critical")
	}
	// semgrep declares severity once per rule and omits it on each result.
	if got := severityOf("", "error", nil); got != vuln.SeverityHigh {
		t.Errorf("rule-level severity ignored: %q", got)
	}
}

// Producers that omit ruleIndex must be resolved by ruleId. Reading the zero
// value as index 0 silently attributes every finding to the first rule in the
// file, which is how a command injection ends up labelled CWE-798.
func TestMissingRuleIndexResolvesByRuleID(t *testing.T) {
	const doc = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"semgrep","rules":[
	  {"id":"r.first","properties":{"tags":["CWE-798"]},"defaultConfiguration":{"level":"warning"}},
	  {"id":"r.second","properties":{"tags":["CWE-78: OS Command Injection"]},"defaultConfiguration":{"level":"error"}}
	]}},"results":[{"ruleId":"r.second","message":{"text":"cmd injection"},
	  "locations":[{"physicalLocation":{"artifactLocation":{"uri":"A.java"},"region":{"startLine":3,"snippet":{"text":"exec(x)"}}}}]}]}]}`

	log, err := Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	raws := Normalize(log, "", "ref")
	if len(raws) != 1 {
		t.Fatalf("got %d raws", len(raws))
	}
	if raws[0].CWE != "CWE-78" {
		t.Errorf("CWE = %q, want CWE-78 (resolved by ruleId, not index 0)", raws[0].CWE)
	}
	if raws[0].Severity != vuln.SeverityHigh {
		t.Errorf("severity = %q, want high from the rule's defaultConfiguration", raws[0].Severity)
	}
}
