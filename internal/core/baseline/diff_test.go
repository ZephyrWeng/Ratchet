package baseline

import (
	"testing"

	"ratchet/internal/core/vuln"
)

func finding(id, fp string, st vuln.Status) vuln.Finding {
	return vuln.Finding{VulnID: id, ContentFP: fp, Status: st, Path: "A.java"}
}

func TestClassifiesNewExistingAndChanged(t *testing.T) {
	prev := []vuln.Finding{
		finding("a", "fp-a", vuln.StatusNew),
		finding("b", "fp-b", vuln.StatusFixed),
	}
	cur := []vuln.Finding{
		finding("a", "fp-a2", ""),
		finding("c", "fp-c", ""),
	}

	res, stamped := Apply(prev, cur)

	if len(res.New) != 1 || res.New[0].VulnID != "c" {
		t.Fatalf("expected c to be new, got %+v", res.New)
	}
	if len(res.Existing) != 1 || res.Existing[0].VulnID != "a" {
		t.Fatalf("expected a to be existing, got %+v", res.Existing)
	}
	if len(res.Changed) != 1 || res.Changed[0].VulnID != "a" {
		t.Fatalf("expected a to be reported as changed, got %+v", res.Changed)
	}
	if stamped[0].Status != vuln.StatusExisting || !stamped[0].Changed {
		t.Fatalf("stamped finding not marked existing/changed: %+v", stamped[0])
	}
	if len(res.Fixed) != 0 {
		t.Fatalf("a finding already marked fixed must not be reported fixed twice: %+v", res.Fixed)
	}
}

func TestAbsentFindingBecomesFixed(t *testing.T) {
	prev := []vuln.Finding{finding("x", "fp-x", vuln.StatusExisting)}
	res, _ := Apply(prev, nil)

	if len(res.Fixed) != 1 || res.Fixed[0].VulnID != "x" {
		t.Fatalf("expected x to be fixed, got %+v", res.Fixed)
	}
}

func TestReintroducedFindingIsReopened(t *testing.T) {
	prev := []vuln.Finding{finding("x", "fp-x", vuln.StatusFixed)}
	cur := []vuln.Finding{finding("x", "fp-x", "")}

	res, _ := Apply(prev, cur)

	if len(res.Reopened) != 1 {
		t.Fatalf("expected reopened, got %+v", res)
	}
	if len(res.New) != 0 {
		t.Fatalf("a reopened finding must not also count as new")
	}
}

func TestMergeKeepsFixedHistoryForNextRun(t *testing.T) {
	cur := []vuln.Finding{finding("a", "fp", vuln.StatusExisting)}
	fixed := []vuln.Finding{finding("b", "fp-b", vuln.StatusFixed)}

	merged := Merge(cur, fixed)

	if len(merged) != 2 {
		t.Fatalf("merged baseline must keep fixed history, got %d", len(merged))
	}
}

func withFP(f vuln.Finding, fp string) vuln.Finding {
	f.Sources = append(f.Sources, vuln.Source{Engine: "e", ProducerFP: fp})
	return f
}

func TestProducerFingerprintRescuesADegradedIdentity(t *testing.T) {
	prev := []vuln.Finding{withFP(finding("v1", "fp-old", vuln.StatusExisting), "matchBasedId/v1=abc")}
	// Our identity shifted (symbol went missing), but the engine still says it is
	// the same finding. It must not be reported as newly introduced.
	cur := []vuln.Finding{withFP(finding("v2", "fp-new", ""), "matchBasedId/v1=abc")}

	res, stamped := Apply(prev, cur)

	if len(res.New) != 0 {
		t.Fatalf("producer fingerprint should prevent a false new: %+v", res.New)
	}
	if len(res.Existing) != 1 {
		t.Fatalf("expected the finding to be existing, got %+v", res)
	}
	if stamped[0].MatchedBy != "producer_fingerprint" {
		t.Errorf("match source must be visible, got %q", stamped[0].MatchedBy)
	}
}

func TestExactIdentityWinsOverProducerFingerprint(t *testing.T) {
	prev := []vuln.Finding{
		withFP(finding("v1", "fp1", vuln.StatusExisting), "k=1"),
		withFP(finding("v2", "fp2", vuln.StatusExisting), "k=2"),
	}
	// Identity says v1, fingerprint says v2. Identity must win.
	cur := []vuln.Finding{withFP(finding("v1", "fp1", ""), "k=2")}

	_, stamped := Apply(prev, cur)

	if stamped[0].MatchedBy != "" {
		t.Errorf("identity match should not be reported as a fingerprint match: %q", stamped[0].MatchedBy)
	}
	if stamped[0].Status != vuln.StatusExisting {
		t.Errorf("status = %s", stamped[0].Status)
	}
}

func TestUnknownProducerFingerprintStaysNew(t *testing.T) {
	prev := []vuln.Finding{withFP(finding("v1", "fp", vuln.StatusExisting), "k=1")}
	cur := []vuln.Finding{withFP(finding("v9", "fp9", ""), "k=9")}

	res, _ := Apply(prev, cur)
	if len(res.New) != 1 {
		t.Fatalf("a different fingerprint must stay new: %+v", res)
	}
}
