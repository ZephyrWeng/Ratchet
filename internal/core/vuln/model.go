// Package vuln defines the unified vulnerability model every engine adapter
// normalizes into. Nothing in this package performs I/O: it is the part of the
// system that must stay pure so identity and dedup can be unit-tested directly.
package vuln

// Severity is the normalized five-level scale. Engine-specific scales (Fortify
// numeric 0-5, CVSS 0-10, vendor strings) are mapped into it by each adapter.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Status is a finding's relationship to the baseline it was compared against.
type Status string

const (
	StatusNew      Status = "new"
	StatusExisting Status = "existing"
	StatusReopened Status = "reopened"
	StatusFixed    Status = "fixed"
)

// Source is one engine's original assertion about a finding. A finding hit by
// several engines keeps every source: dedup merges the finding, never the
// evidence, because audit needs to know who claimed what.
type Source struct {
	Engine         string `json:"engine"`
	EngineRuleID   string `json:"engine_rule_id"`
	EngineSeverity string `json:"engine_severity,omitempty"`
	Line           int    `json:"line,omitempty"`
	RawRef         string `json:"raw_ref,omitempty"`
	// ProducerFP is the fingerprint the engine itself computed, kept verbatim.
	// It is not our identity: different engines use different namespaces. It is
	// used to cross-check a finding whose identity had to degrade.
	ProducerFP string `json:"producer_fp,omitempty"`
}

// Finding is one entry of the unified list.
type Finding struct {
	VulnID     string   `json:"vuln_id"`
	ContentFP  string   `json:"content_fp"`
	CWE        string   `json:"cwe,omitempty"`
	RuleFamily string   `json:"rule_family"`
	Severity   Severity `json:"severity"`
	Path       string   `json:"path"`
	Symbol     string   `json:"symbol,omitempty"`
	StartLine  int      `json:"start_line,omitempty"`
	Sink       string   `json:"sink,omitempty"`
	Status     Status   `json:"status,omitempty"`
	// Changed reports that VulnID stayed the same while ContentFP moved: the
	// finding is the same one, but its code was rewritten (or, for SCA, its
	// component version was bumped).
	Changed bool `json:"changed,omitempty"`
	// IdentityQuality is "strong" when a symbol was available and "weak" when
	// identity had to fall back to content. Weak entries can split or merge
	// incorrectly across scans; surface it rather than hide it.
	IdentityQuality string `json:"identity_quality"`
	// MatchedBy records when a baseline match came from the engine's own
	// fingerprint rather than our identity, so the difference stays visible.
	MatchedBy string   `json:"matched_by,omitempty"`
	Sources   []Source `json:"sources"`
}

// Raw is an adapter's normalized-but-not-yet-identified assertion. Adapters
// produce Raw; core assigns identity and fingerprints. Keeping the two steps
// apart is what lets every engine share one identity implementation.
type Raw struct {
	Engine   string
	RuleID   string
	RuleName string
	CWE      string
	Severity Severity
	Path     string
	Symbol   string
	Line     int
	Sink     string
	Message  string
	RawRef   string
	// ProducerFP is the engine's own fingerprint, kept separate from ours.
	ProducerFP string
}
